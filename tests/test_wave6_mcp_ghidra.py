"""Unit tests for Wave 6A: containerized stdio MCP, SSRF-hardened remote MCP,
outbound MCP server hardening, and zero-egress Ghidra REST sidecar."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import aiohttp.web
import pytest
import yaml
from pydantic import ValidationError

from clearwing.agent.tools.ops.ghidra_tools import (
    get_ghidra_tools,
    ghidra_analyze,
    ghidra_attack_surface,
    ghidra_decompile,
    ghidra_functions,
    ghidra_job,
    ghidra_status,
    ghidra_strings,
)
from clearwing.ghidra import (
    MAX_RESPONSE_BYTES as GHIDRA_MAX_RESPONSE_BYTES,
)
from clearwing.ghidra import (
    MAX_UPLOAD_BYTES as GHIDRA_MAX_UPLOAD_BYTES,
)
from clearwing.ghidra import (
    TOOL_OUTPUT_CLIP_BYTES,
    GhidraClient,
    GhidraError,
    GhidraResponseTooLargeError,
    GhidraValidationError,
    clip_tool_output,
    normalize_upload_response,
    validate_addr,
    validate_job_id,
)
from clearwing.mcp.container_bridge import (
    MAX_MCP_PROFILES,
    MCPBridgeError,
    MCPContainerBridge,
    MCPContainerProfile,
    MCPContainerResponseTooLargeError,
    MCPProfileError,
    build_mcp_container_spec,
    load_mcp_profiles,
)
from clearwing.mcp.container_bridge import (
    MAX_MCP_RESPONSE_BYTES as BRIDGE_MAX_RESPONSE_BYTES,
)
from clearwing.mcp.http_client import (
    MCPResponseTooLargeError,
    MCPSSRFError,
    RemoteMCPClient,
    check_mcp_ssrf,
    check_same_origin_redirect,
    parse_sse_events,
    validate_mcp_headers,
)
from clearwing.mcp.server import (
    MAX_JSONRPC_LINE_BYTES,
    MCPServer,
    _denied_tools,
    cap_mcp_response,
    validate_jsonrpc_line,
)
from clearwing.mcp.server import (
    MAX_MCP_RESPONSE_BYTES as SERVER_MAX_RESPONSE_BYTES,
)

# ---------------------------------------------------------------------------
# 1. Containerized Stdio MCP Bridge
# ---------------------------------------------------------------------------


class TestMCPContainerProfile:
    def test_valid_profile_and_deterministic_fingerprint(self) -> None:
        p1 = MCPContainerProfile(
            name="semgrep-mcp",
            image="ghcr.io/example/semgrep-mcp@sha256:abc",
            command="/usr/local/bin/semgrep-mcp",
            args=["--stdio"],
            env={"LOG_LEVEL": "info", "LANG": "C.UTF-8"},
        )
        p2 = MCPContainerProfile(
            name="semgrep-mcp",
            image="ghcr.io/example/semgrep-mcp@sha256:abc",
            command="/usr/local/bin/semgrep-mcp",
            args=["--stdio"],
            env={"LANG": "C.UTF-8", "LOG_LEVEL": "info"},
        )
        assert p1.memory_mib == 512
        assert p1.cpus == 1.0
        assert p1.config_fingerprint() == p2.config_fingerprint()
        assert len(p1.config_fingerprint()) == 64

        p3 = p1.model_copy(update={"memory_mib": 1024})
        assert p3.config_fingerprint() != p1.config_fingerprint()

    def test_forbids_extra_fields(self) -> None:
        with pytest.raises(ValidationError):
            MCPContainerProfile(
                name="test",
                image="alpine:3.20",
                command="/bin/mcp",
                privileged=True,  # type: ignore[call-arg]
            )

    def test_requires_absolute_command(self) -> None:
        with pytest.raises(ValidationError):
            MCPContainerProfile(name="test", image="alpine:3.20", command="python3")

    @pytest.mark.parametrize(
        "bad_env",
        [
            {"LD_PRELOAD": "/tmp/evil.so"},
            {"AWS_SECRET_ACCESS_KEY": "secret"},
            {"CLEARWING_API_KEY": "secret"},
            {"PYTHONPATH": "/workspace"},
            {"HTTP_PROXY": "http://127.0.0.1:8080"},
        ],
    )
    def test_rejects_forbidden_env_vars(self, bad_env: dict[str, str]) -> None:
        with pytest.raises(ValidationError):
            MCPContainerProfile(
                name="test",
                image="alpine:3.20",
                command="/usr/bin/mcp",
                env=bad_env,
            )


class TestLoadMCPProfiles:
    def test_loads_yaml_and_json(self, tmp_path: Path) -> None:
        admin_dir = tmp_path / "etc_clearwing"
        admin_dir.mkdir()
        yaml_file = admin_dir / "mcp.yaml"
        yaml_file.write_text(
            yaml.safe_dump(
                {
                    "profiles": [
                        {
                            "name": "srv1",
                            "image": "example/srv1:1",
                            "command": "/usr/bin/srv1",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        workspace = tmp_path / "workspace"
        workspace.mkdir()

        profiles = load_mcp_profiles(yaml_file, forbidden_roots=[workspace])
        assert list(profiles.keys()) == ["srv1"]

        json_file = admin_dir / "mcp.json"
        json_file.write_text(
            json.dumps(
                {
                    "srv2": {
                        "image": "example/srv2:1",
                        "command": "/usr/bin/srv2",
                    }
                }
            ),
            encoding="utf-8",
        )
        profiles_json = load_mcp_profiles(json_file, forbidden_roots=[workspace])
        assert list(profiles_json.keys()) == ["srv2"]

    def test_refuses_profile_inside_workspace(self, tmp_path: Path) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        evil = workspace / "mcp.yaml"
        evil.write_text("profiles: []\n", encoding="utf-8")

        with pytest.raises(MCPProfileError, match="forbidden workspace root"):
            load_mcp_profiles(evil, forbidden_roots=[workspace])

    def test_refuses_symlink_into_workspace(self, tmp_path: Path) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        target = workspace / "mcp.yaml"
        target.write_text("profiles: []\n", encoding="utf-8")
        link = tmp_path / "link.yaml"
        link.symlink_to(target)

        with pytest.raises(MCPProfileError, match="forbidden workspace root"):
            load_mcp_profiles(link, forbidden_roots=[workspace])

    def test_caps_at_16_profiles(self, tmp_path: Path) -> None:
        ok_entries = [
            {"name": f"srv{i}", "image": "example/mcp:1", "command": "/usr/bin/mcp"}
            for i in range(MAX_MCP_PROFILES)
        ]
        ok_file = tmp_path / "ok.json"
        ok_file.write_text(json.dumps(ok_entries), encoding="utf-8")
        assert len(load_mcp_profiles(ok_file)) == MAX_MCP_PROFILES

        too_many = ok_entries + [
            {"name": "srv16", "image": "example/mcp:1", "command": "/usr/bin/mcp"}
        ]
        bad_file = tmp_path / "bad.json"
        bad_file.write_text(json.dumps(too_many), encoding="utf-8")
        with pytest.raises(MCPProfileError, match="exceeds maximum"):
            load_mcp_profiles(bad_file)


class TestBuildMCPContainerSpec:
    def test_hardened_container_spec(self) -> None:
        profile = MCPContainerProfile(
            name="codeql",
            image="ghcr.io/example/codeql@sha256:deadbeef",
            command="/usr/local/bin/mcp",
            args=["--readonly"],
            env={"LOG_LEVEL": "warn"},
            memory_mib=768,
            cpus=1.5,
        )
        spec = build_mcp_container_spec("task-42", profile, workspace_mount="/workspace")
        assert spec["user"] == "10001:10001"
        assert spec["read_only"] is True
        assert spec["init"] is True
        assert spec["cap_drop"] == ["ALL"]
        assert spec["security_opt"] == ["no-new-privileges:true"]
        assert spec["pids_limit"] == 256
        assert spec["mem_limit"] == "768m"
        assert spec["memswap_limit"] == spec["mem_limit"]
        assert spec["nano_cpus"] == 1_500_000_000
        assert spec["tmpfs"] == {"/tmp": "rw,noexec,nosuid,size=128m"}
        assert spec["network"] == "clearwing-task-task-42"
        assert spec["labels"]["clearwing.mcp.fingerprint"] == profile.config_fingerprint()


class _FakeSession:
    def __init__(
        self,
        fingerprint: str,
        *,
        delay: float = 0.0,
        response_bytes: bytes | None = None,
        crash: bool = False,
    ) -> None:
        self.fingerprint = fingerprint
        self.delay = delay
        self.response_bytes = response_bytes
        self.crash = crash
        self.closed = False
        self.in_flight = 0
        self.max_in_flight = 0
        self.calls = 0

    async def send_and_receive(self, payload: bytes, *, timeout: float) -> bytes:
        self.calls += 1
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay > 0:
                await asyncio.sleep(self.delay)
            if self.crash:
                raise ConnectionResetError("container exited")
            if self.response_bytes is not None:
                return self.response_bytes
            req = json.loads(payload.decode("utf-8"))
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode(
                "utf-8"
            )
        finally:
            self.in_flight -= 1

    async def close(self) -> None:
        self.closed = True


class TestMCPContainerBridge:
    @pytest.mark.asyncio
    async def test_serializes_same_server_calls_and_isolates_reset(self) -> None:
        p_alpha = MCPContainerProfile(name="alpha", image="img:1", command="/bin/a")
        p_beta = MCPContainerProfile(name="beta", image="img:1", command="/bin/b")
        created: dict[str, list[_FakeSession]] = {"alpha": [], "beta": []}

        async def factory(
            task_id: str, profile: MCPContainerProfile, spec: dict[str, Any]
        ) -> _FakeSession:
            sess = _FakeSession(profile.config_fingerprint(), delay=0.03)
            created[profile.name].append(sess)
            return sess

        bridge = MCPContainerBridge({"alpha": p_alpha, "beta": p_beta}, session_factory=factory)

        # Two concurrent calls to alpha must be serialized (max_in_flight == 1)
        res1, res2, res_b = await asyncio.gather(
            bridge.call("t1", "alpha", "tools/list"),
            bridge.call("t1", "alpha", "tools/list"),
            bridge.call("t1", "beta", "tools/list"),
        )
        assert res1 == {"ok": True}
        assert res2 == {"ok": True}
        assert res_b == {"ok": True}
        assert created["alpha"][0].max_in_flight == 1
        assert created["alpha"][0].calls == 2

        # Force timeout on alpha -> only alpha is closed/reset, beta stays alive
        created["alpha"][0].delay = 0.5
        with pytest.raises(TimeoutError):
            await bridge.call("t1", "alpha", "tools/list", timeout=0.05)

        assert created["alpha"][0].closed is True
        assert bridge.has_session("t1", "alpha") is False
        assert created["beta"][0].closed is False
        assert bridge.has_session("t1", "beta") is True

    @pytest.mark.asyncio
    async def test_resets_only_offending_server_on_oversized_or_crash(self) -> None:
        p_big = MCPContainerProfile(name="big", image="img:1", command="/bin/big")
        p_ok = MCPContainerProfile(name="ok", image="img:1", command="/bin/ok")
        sessions: dict[str, _FakeSession] = {}

        async def factory(
            task_id: str, profile: MCPContainerProfile, spec: dict[str, Any]
        ) -> _FakeSession:
            if profile.name == "big":
                sess = _FakeSession(
                    profile.config_fingerprint(),
                    response_bytes=b"x" * (BRIDGE_MAX_RESPONSE_BYTES + 1),
                )
            else:
                sess = _FakeSession(profile.config_fingerprint())
            sessions[profile.name] = sess
            return sess

        bridge = MCPContainerBridge({"big": p_big, "ok": p_ok}, session_factory=factory)
        assert await bridge.call("t1", "ok", "ping") == {"ok": True}
        with pytest.raises(MCPContainerResponseTooLargeError):
            await bridge.call("t1", "big", "ping")

        assert sessions["big"].closed is True
        assert bridge.has_session("t1", "big") is False
        assert sessions["ok"].closed is False
        assert bridge.has_session("t1", "ok") is True

        # Crash on ok resets ok
        sessions["ok"].crash = True
        with pytest.raises(MCPBridgeError, match="crashed"):
            await bridge.call("t1", "ok", "ping")
        assert sessions["ok"].closed is True
        assert bridge.has_session("t1", "ok") is False


# ---------------------------------------------------------------------------
# 2. SSRF-Hardened Remote MCP Client
# ---------------------------------------------------------------------------


class TestMCPHeaderAndSSRFValidation:
    def test_validate_mcp_headers(self) -> None:
        clean = validate_mcp_headers({"Authorization": "Bearer tok123", "X-Custom": "ok"})
        assert clean == {"Authorization": "Bearer tok123", "X-Custom": "ok"}

        with pytest.raises(ValueError, match="CR/LF"):
            validate_mcp_headers({"X-Bad": "val\r\nInjected: 1"})
        with pytest.raises(ValueError, match="CR/LF"):
            validate_mcp_headers({"X-Bad\nName": "val"})

    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://127.0.0.1:8080/mcp",
            "http://[::1]:8080/mcp",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.10.20/mcp",
            "http://[fe80::1]/mcp",
            "http://0.0.0.0:8080/mcp",
            "http://[::]:8080/mcp",
            "http://224.0.0.1/mcp",
            "http://[ff02::1]/mcp",
            "http://168.63.129.16/mcp",
            "http://100.100.100.200/mcp",
            "http://[fd00:ec2::254]/mcp",
            "http://[fd20:ce::254]/mcp",
            "http://[::ffff:127.0.0.1]/mcp",
            "http://[::ffff:169.254.169.254]/mcp",
            "http://[::ffff:10.0.0.5]/mcp",
            "http://[64:ff9b::169.254.169.254]/mcp",
            "http://[64:ff9b::10.0.0.5]/mcp",
            "http://[64:ff9b:1::1]/mcp",
            "http://[64:ff9b:1:abcd::7f00:1]/mcp",
        ],
    )
    def test_blocks_ssrf_targets(self, blocked_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CLEARWING_MCP_ALLOW_LOCAL", raising=False)
        with pytest.raises(MCPSSRFError):
            check_mcp_ssrf(blocked_url)

    @pytest.mark.parametrize(
        "allowed_url,expected_ip",
        [
            ("http://10.0.0.5:8080/mcp", "10.0.0.5"),
            ("http://172.16.1.10:8080/mcp", "172.16.1.10"),
            ("http://192.168.1.50:8080/mcp", "192.168.1.50"),
            ("https://93.184.216.34/mcp", "93.184.216.34"),
        ],
    )
    def test_permits_rfc1918_lan_and_public(self, allowed_url: str, expected_ip: str) -> None:
        res = check_mcp_ssrf(allowed_url, allow_local=False)
        assert res.pinned_ip == expected_ip

    def test_allow_local_env_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CLEARWING_MCP_ALLOW_LOCAL", "1")
        res = check_mcp_ssrf("http://127.0.0.1:9000/mcp")
        assert res.pinned_ip == "127.0.0.1"
        # Cloud metadata and NAT64 remain blocked even when allow_local=1
        with pytest.raises(MCPSSRFError):
            check_mcp_ssrf("http://169.254.169.254/mcp")
        with pytest.raises(MCPSSRFError):
            check_mcp_ssrf("http://[64:ff9b:1::1]/mcp")

    def test_same_origin_redirect_check(self) -> None:
        check_same_origin_redirect("https://mcp.lan:443/v1", "https://mcp.lan/v2")
        with pytest.raises(MCPSSRFError, match="cross-origin"):
            check_same_origin_redirect("https://mcp.lan/v1", "https://evil.example/v1")
        with pytest.raises(MCPSSRFError, match="cross-origin"):
            check_same_origin_redirect("https://mcp.lan/v1", "http://mcp.lan/v1")
        with pytest.raises(MCPSSRFError, match="cross-origin"):
            check_same_origin_redirect("http://mcp.lan:8080/v1", "http://mcp.lan:8081/v1")

    def test_parse_sse_events(self) -> None:
        raw = "event: endpoint\ndata: /messages?sid=1\n\nevent: message\ndata: {\"a\": 1}\n\n"
        events = parse_sse_events(raw)
        assert len(events) == 2
        assert events[0]["event"] == "endpoint"
        assert events[0]["data"] == "/messages?sid=1"
        assert json.loads(events[1]["data"]) == {"a": 1}


class TestRemoteMCPClientLive:
    @pytest.mark.asyncio
    async def test_streamable_http_json_and_sse_and_security(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Ensure HTTP_PROXY env var is ignored (trust_env=False / proxy=None)
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        seen_headers: list[dict[str, str]] = []

        async def handle_json(request: aiohttp.web.Request) -> aiohttp.web.Response:
            seen_headers.append(dict(request.headers))
            body = await request.json()
            return aiohttp.web.json_response(
                {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": "ping"}]}},
                headers={"Mcp-Session-Id": "sess-xyz"},
            )

        async def handle_sse_post(request: aiohttp.web.Request) -> aiohttp.web.Response:
            body = await request.json()
            payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"streamed": True}})
            return aiohttp.web.Response(
                text=f"event: message\ndata: {payload}\n\n",
                content_type="text/event-stream",
            )

        async def handle_legacy_sse_get(request: aiohttp.web.Request) -> aiohttp.web.Response:
            return aiohttp.web.Response(
                text="event: endpoint\ndata: /legacy/messages\n\n",
                content_type="text/event-stream",
            )

        async def handle_cross_redirect(request: aiohttp.web.Request) -> aiohttp.web.Response:
            raise aiohttp.web.HTTPFound(location="http://evil.example/steal")

        async def handle_big(request: aiohttp.web.Request) -> aiohttp.web.Response:
            return aiohttp.web.Response(text="A" * 2048, content_type="application/json")

        app = aiohttp.web.Application()
        app.router.add_post("/mcp", handle_json)
        app.router.add_post("/mcp-sse", handle_sse_post)
        app.router.add_get("/legacy/sse", handle_legacy_sse_get)
        app.router.add_post("/legacy/messages", handle_json)
        app.router.add_post("/redirect-cross", handle_cross_redirect)
        app.router.add_post("/big", handle_big)

        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        site = aiohttp.web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        base = f"http://127.0.0.1:{port}"

        try:
            # 1. Streamable HTTP JSON + session ID propagation
            client = RemoteMCPClient(
                f"{base}/mcp",
                transport="http",
                headers={"Authorization": "Bearer secret-tok"},
                allow_local=True,
            )
            tools = await client.list_tools()
            assert tools == [{"name": "ping"}]
            assert client.session_id == "sess-xyz"
            assert seen_headers[-1]["MCP-Protocol-Version"] == "2025-11-25"
            await client.list_tools()
            assert seen_headers[-1]["Mcp-Session-Id"] == "sess-xyz"

            # 2. Streamable HTTP text/event-stream response
            sse_client = RemoteMCPClient(f"{base}/mcp-sse", transport="http", allow_local=True)
            assert await sse_client.call("tools/call", {"name": "ping"}) == {"streamed": True}

            # 3. Legacy SSE (2024-11-05)
            legacy = RemoteMCPClient(f"{base}/legacy/sse", transport="sse", allow_local=True)
            assert legacy.protocol_version == "2024-11-05"
            assert await legacy.list_tools() == [{"name": "ping"}]

            # 4. Cross-origin redirect refused
            redir_client = RemoteMCPClient(
                f"{base}/redirect-cross",
                headers={"Authorization": "Bearer secret-tok"},
                allow_local=True,
            )
            with pytest.raises(MCPSSRFError, match="cross-origin"):
                await redir_client.list_tools()

            # 5. Response byte cap enforced
            capped_client = RemoteMCPClient(
                f"{base}/big",
                max_response_bytes=512,
                allow_local=True,
            )
            with pytest.raises(MCPResponseTooLargeError):
                await capped_client.call("ping")
        finally:
            await runner.cleanup()


# ---------------------------------------------------------------------------
# 3. Outbound MCP Server Hardening
# ---------------------------------------------------------------------------


class TestMCPServerHardening:
    def test_constants_and_default_denied_approval_tools(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert MAX_JSONRPC_LINE_BYTES == 1024 * 1024
        assert SERVER_MAX_RESPONSE_BYTES == 512 * 1024
        monkeypatch.delenv("CLEARWING_MCP_DENIED_TOOLS", raising=False)
        denied = _denied_tools()
        assert "approve_target" in denied
        assert "approve_intercept" in denied

    def test_validate_jsonrpc_line(self) -> None:
        parsed = validate_jsonrpc_line(b'{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}')
        assert parsed["method"] == "tools/list"

        with pytest.raises(ValueError, match="exceeds maximum"):
            validate_jsonrpc_line(b"a" * (MAX_JSONRPC_LINE_BYTES + 1))

        with pytest.raises(ValueError, match="JSON object"):
            validate_jsonrpc_line(b"[1, 2, 3]")

        with pytest.raises(ValueError, match="UTF-8"):
            validate_jsonrpc_line(b"\xff\xfe")

    def test_cap_mcp_response(self) -> None:
        small = "hello world"
        assert cap_mcp_response(small) == small

        big = "A" * (SERVER_MAX_RESPONSE_BYTES + 10_000)
        capped = cap_mcp_response(big)
        assert len(capped.encode("utf-8")) <= SERVER_MAX_RESPONSE_BYTES
        assert "truncated" in capped

    def test_handle_tools_call_caps_large_output(self) -> None:
        from unittest.mock import MagicMock, patch

        fake_tool = MagicMock()
        fake_tool.name = "huge_tool"
        fake_tool.description = "Returns huge text"
        fake_tool.input_schema = {"type": "object", "properties": {}}
        fake_tool.invoke.return_value = "B" * (SERVER_MAX_RESPONSE_BYTES + 5000)

        with patch("clearwing.agent.tools.get_all_tools", return_value=[fake_tool]):
            server = MCPServer()

        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "huge_tool", "arguments": {}},
            }
        )
        assert resp is not None
        text = resp["result"]["content"][0]["text"]
        assert len(text.encode("utf-8")) <= SERVER_MAX_RESPONSE_BYTES
        assert "truncated" in text


# ---------------------------------------------------------------------------
# 4. Ghidra REST Sidecar Client, Tools, and Compose File
# ---------------------------------------------------------------------------


class TestGhidraValidationAndHelpers:
    def test_validate_job_id_and_addr(self) -> None:
        assert validate_job_id("job_123-ABC") == "job_123-ABC"
        assert validate_addr("0x401000") == "0x401000"
        assert validate_addr("deadBEEF") == "deadBEEF"

        for bad_job in ("", "../etc/passwd", "job/1", "job?x=1", "a" * 129):
            with pytest.raises(GhidraValidationError):
                validate_job_id(bad_job)

        for bad_addr in ("", "../0x10", "0xGG", "0x" + "a" * 17, "401000/../../"):
            with pytest.raises(GhidraValidationError):
                validate_addr(bad_addr)

    def test_normalize_upload_response_cache_hit(self) -> None:
        norm = normalize_upload_response({"cache_hit": True, "reused_job_id": "sha256_abc123"})
        assert norm["job_id"] == "sha256_abc123"
        assert norm["cache_hit"] is True

        fresh = normalize_upload_response({"job_id": "new_job_1"})
        assert fresh["job_id"] == "new_job_1"
        assert fresh["cache_hit"] is False

    def test_clip_tool_output(self) -> None:
        assert clip_tool_output("short") == "short"
        big = "C" * (TOOL_OUTPUT_CLIP_BYTES + 4096)
        clipped = clip_tool_output(big)
        assert len(clipped.encode("utf-8")) <= TOOL_OUTPUT_CLIP_BYTES
        assert "truncated" in clipped


class _MockGhidraHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json({"status": "ready", "version": "11.2"})
        elif path == "/jobs/job-1":
            self._send_json({"job_id": "job-1", "state": "completed"})
        elif path == "/jobs/job-1/functions":
            self._send_json(
                {
                    "functions": [
                        {"name": "noop_helper", "address": "0x401000", "size": 16},
                        {
                            "name": "parse_http_auth",
                            "address": "0x402000",
                            "size": 512,
                            "is_exported": True,
                            "xrefs_in": 5,
                            "callees": ["strcpy", "system"],
                        },
                        {
                            "name": "decode_token",
                            "address": "0x403000",
                            "size": 128,
                            "callees": ["memcpy"],
                        },
                    ]
                }
            )
        elif path == "/jobs/job-1/decompile/0x402000":
            self._send_json(
                {"address": "0x402000", "code": "int main() {\n" + ("x" * 120_000) + "\n}"}
            )
        elif path == "/jobs/job-1/strings":
            self._send_json({"strings": [{"address": "0x500000", "value": "/bin/sh"}]})
        elif path == "/cross-redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.example/leak")
            self.end_headers()
        elif path == "/oversized":
            raw = b'"' + (b"Z" * 2048) + b'"'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self._send_json({"error": "not found"}, status=404)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/analyze":
            self._send_json({"cache_hit": True, "reused_job_id": "job-1"})
        else:
            self._send_json({"error": "not found"}, status=404)


@pytest.fixture()
def ghidra_server_url() -> Any:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockGhidraHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


class TestGhidraClientAndTools:
    def test_client_end_to_end_and_security(
        self,
        ghidra_server_url: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert GHIDRA_MAX_UPLOAD_BYTES == 512 * 1024 * 1024
        assert GHIDRA_MAX_RESPONSE_BYTES == 8 * 1024 * 1024

        # HTTP_PROXY must be ignored (Proxy=None)
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")

        workspace = tmp_path / "ws"
        workspace.mkdir()
        sample = workspace / "target.elf"
        sample.write_bytes(b"\x7fELFdemo")
        outside = tmp_path / "outside.elf"
        outside.write_bytes(b"\x7fELFoutside")

        client = GhidraClient(ghidra_server_url, token="tok-123", workspace_root=workspace)

        assert client.status()["status"] == "ready"

        # Workspace confinement blocks outside path
        with pytest.raises(GhidraValidationError, match="escapes workspace root"):
            client.analyze(outside)

        # Upload inside workspace succeeds and normalizes reused_job_id -> job_id
        upload = client.analyze(sample)
        assert upload["job_id"] == "job-1"
        assert upload["cache_hit"] is True

        assert client.job("job-1")["state"] == "completed"
        assert len(client.functions("job-1", limit=10)) == 3
        assert len(client.strings("job-1", limit=10)) == 1

        # Decompile output clipped to TOOL_OUTPUT_CLIP_BYTES
        dec = client.decompile("job-1", "0x402000")
        assert len(dec["code"].encode("utf-8")) <= TOOL_OUTPUT_CLIP_BYTES
        assert "truncated" in dec["code"]

        # Deterministic attack surface ranking
        ranked = client.attack_surface("job-1", limit=3)
        assert [fn["name"] for fn in ranked] == [
            "parse_http_auth",
            "decode_token",
            "noop_helper",
        ]
        assert ranked[0]["security_score"] > ranked[1]["security_score"] > ranked[2]["security_score"]

        # Cross-origin redirect blocked
        with pytest.raises(GhidraError, match="cross-origin"):
            client._request_json("GET", "/cross-redirect")

        # Oversized response blocked
        small_resp_client = GhidraClient(ghidra_server_url, max_response_bytes=512)
        with pytest.raises(GhidraResponseTooLargeError):
            small_resp_client._request_json("GET", "/oversized")

        # Upload size limit enforced
        small_upload_client = GhidraClient(
            ghidra_server_url,
            workspace_root=workspace,
            max_upload_bytes=4,
        )
        with pytest.raises(GhidraValidationError, match="MAX_UPLOAD_BYTES"):
            small_upload_client.analyze(sample)

    def test_ghidra_tools_unconfigured_and_configured(
        self,
        ghidra_server_url: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert len(get_ghidra_tools()) == 7

        # Unconfigured: all 7 tools report cleanly
        monkeypatch.delenv("CLEARWING_GHIDRA_URL", raising=False)
        assert ghidra_status.invoke({})["status"] == "unconfigured"
        assert ghidra_analyze.invoke({"file_path": "a.bin"})["status"] == "unconfigured"
        assert ghidra_job.invoke({"job_id": "job-1"})["status"] == "unconfigured"
        assert ghidra_functions.invoke({"job_id": "job-1"})["status"] == "unconfigured"
        assert ghidra_decompile.invoke({"job_id": "job-1", "addr": "0x401000"})["status"] == "unconfigured"
        assert ghidra_strings.invoke({"job_id": "job-1"})["status"] == "unconfigured"
        assert ghidra_attack_surface.invoke({"job_id": "job-1"})["status"] == "unconfigured"

        # Configured against local test server
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"\x7fELF")
        monkeypatch.setenv("CLEARWING_GHIDRA_URL", ghidra_server_url)
        monkeypatch.setenv("CLEARWING_WORKSPACE_ROOT", str(tmp_path))

        assert ghidra_status.invoke({})["status"] == "ok"
        assert ghidra_analyze.invoke({"file_path": str(sample)})["data"]["job_id"] == "job-1"
        assert ghidra_job.invoke({"job_id": "job-1"})["data"]["state"] == "completed"
        assert len(ghidra_functions.invoke({"job_id": "job-1"})["functions"]) == 3
        assert ghidra_decompile.invoke({"job_id": "job-1", "addr": "0x402000"})["status"] == "ok"
        assert len(ghidra_strings.invoke({"job_id": "job-1"})["strings"]) == 1
        ranked = ghidra_attack_surface.invoke({"job_id": "job-1"})["functions"]
        assert ranked[0]["name"] == "parse_http_auth"

    def test_docker_compose_ghidra_hardening(self) -> None:
        compose_path = Path(__file__).resolve().parent.parent / "deploy" / "docker-compose.ghidra.yml"
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        svc = data["services"]["ghidra-headless-rest"]
        assert "@sha256:" in svc["image"]
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["pids_limit"] == 256
        assert svc["mem_limit"] == "4g"
        assert svc["cpus"] == 2.0
        assert "ghidra-internal" in svc["networks"]
        assert data["networks"]["ghidra-internal"]["internal"] is True
