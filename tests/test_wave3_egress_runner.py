"""Unit and live-loopback tests for Wave 3A sandbox egress, exec validation, runner, isolation, and env scrubbing."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import stat
import struct
import tempfile
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from clearwing.core.env_scrub import SECRET_ENV_PATTERNS, scrub_secret_env
from clearwing.safety.isolation import IsolationProbeResult, run_isolation_self_test
from clearwing.sandbox.egress_proxy import (
    EgressAuditLogger,
    EgressPolicy,
    ScopedEgressProxy,
)
from clearwing.sandbox.never_cidrs import build_never_cidrs
from clearwing.sandbox.runner_server import (
    RunnerAuthMiddleware,
    SandboxMode,
    SandboxRunnerServer,
    get_sandbox_mode,
)
from clearwing.sandbox.validate import (
    MAX_SCOPE_BYTES,
    MAX_SCOPE_ENTRIES,
    ExecValidationError,
    is_forbidden_env_name,
    validate_env,
    validate_exec_request,
    validate_workdir,
)

# ---------------------------------------------------------------------------
# 1. Never-CIDRs
# ---------------------------------------------------------------------------


def test_build_never_cidrs_includes_defaults_docker_ipam_and_nat64() -> None:
    docker_nets = [
        {
            "Name": "bridge",
            "IPAM": {
                "Config": [
                    {"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"},
                    {"Subnet": "fd12:3456:789a::/64", "Gateway": "fd12:3456:789a::1"},
                ]
            },
        },
        {
            "Name": "empty-ipam",
            "IPAM": {"Config": None},
        },
    ]

    result = build_never_cidrs(docker_networks=docker_nets, extra_cidrs=["10.200.0.0/16"])

    assert IPv4Network("127.0.0.0/8") in result
    assert IPv4Network("169.254.169.254/32") in result
    assert IPv6Network("64:ff9b::7f00:0/104") in result
    assert IPv6Network("64:ff9b::a9fe:a9fe/128") in result

    assert IPv4Network("172.17.0.0/16") in result
    assert IPv4Network("172.17.0.1/32") in result
    assert IPv6Network("64:ff9b::ac11:0/112") in result
    assert IPv6Network("64:ff9b::ac11:1/128") in result
    assert IPv6Network("fd12:3456:789a::/64") in result
    assert IPv6Network("fd12:3456:789a::1/128") in result

    assert IPv4Network("10.200.0.0/16") in result
    assert IPv6Network("64:ff9b::ac8:0/112") in result


def test_build_never_cidrs_rejects_invalid_extra_cidr() -> None:
    with pytest.raises(ValueError, match="Invalid CIDR"):
        build_never_cidrs(extra_cidrs=["not-a-cidr"])


# ---------------------------------------------------------------------------
# 2. ScopedEgressProxy (HTTP/CONNECT & SOCKS5) + EgressAuditLogger
# ---------------------------------------------------------------------------


def test_egress_audit_logger_writes_jsonl_with_0600_permissions(tmp_path: Path) -> None:
    log_path = tmp_path / "audit" / "egress.jsonl"
    logger = EgressAuditLogger(log_path)
    logger.log(
        task_id="task-1",
        host="example.com",
        port=443,
        resolved_ip="93.184.216.34",
        protocol="http_connect",
        decision="allow",
        reason="ok",
        bytes_transferred=512,
    )

    mode = stat.S_IMODE(os.stat(log_path).st_mode)
    assert mode == 0o600

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["task_id"] == "task-1"
    assert row["host"] == "example.com"
    assert row["port"] == 443
    assert row["resolved_ip"] == "93.184.216.34"
    assert row["protocol"] == "http_connect"
    assert row["decision"] == "allow"
    assert row["reason"] == "ok"
    assert row["bytes"] == 512
    assert "ts" in row


async def _start_echo_server() -> tuple[asyncio.AbstractServer, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, host="127.0.0.1", port=0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port


async def _start_http_target_server() -> tuple[asyncio.AbstractServer, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b"hello-from-target"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, host="127.0.0.1", port=0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port


@pytest.mark.asyncio
async def test_http_connect_blocks_loopback_and_metadata(tmp_path: Path) -> None:
    audit_path = tmp_path / "egress.jsonl"
    policy = EgressPolicy(
        task_id="task-block",
        allowed_domains=frozenset({"example.com"}),
        allowed_cidrs=(IPv4Network("0.0.0.0/0"),),
        never_cidrs=build_never_cidrs(),
        audit_log_path=audit_path,
    )
    proxy = ScopedEgressProxy(policy)
    host, port = await proxy.start_http()
    try:
        for target in ("127.0.0.1:80", "169.254.169.254:80"):
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
            await writer.drain()
            status_line = await reader.readline()
            assert b"403 Forbidden" in status_line
            writer.close()
            await writer.wait_closed()

        # Also block absolute-URI HTTP request to metadata IP
        reader, writer = await asyncio.open_connection(host, port)
        writer.write(
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n"
            b"Host: 169.254.169.254\r\n\r\n"
        )
        await writer.drain()
        status_line = await reader.readline()
        assert b"403 Forbidden" in status_line
        writer.close()
        await writer.wait_closed()
    finally:
        await proxy.stop()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 3
    assert all(row["decision"] == "deny" for row in rows)
    assert rows[0]["host"] == "127.0.0.1"
    assert rows[1]["host"] == "169.254.169.254"
    assert rows[2]["protocol"] == "http"


@pytest.mark.asyncio
async def test_http_connect_and_forward_allow_mocked_target(tmp_path: Path) -> None:
    echo_server, echo_port = await _start_echo_server()
    http_server, http_port = await _start_http_target_server()
    audit_path = tmp_path / "egress_allow.jsonl"

    policy = EgressPolicy(
        task_id="task-allow",
        allowed_domains=frozenset({"allowed.test"}),
        allowed_cidrs=(),
        never_cidrs=(),
        audit_log_path=audit_path,
    )
    proxy = ScopedEgressProxy(
        policy,
        resolver=lambda _host, _port: ["127.0.0.1"],
        allow_private=True,
    )
    proxy_host, proxy_port = await proxy.start_http()
    try:
        # 1) HTTP CONNECT tunnel to echo server
        reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
        writer.write(
            f"CONNECT allowed.test:{echo_port} HTTP/1.1\r\n"
            f"Host: allowed.test:{echo_port}\r\n\r\n".encode("ascii")
        )
        await writer.drain()
        header = await reader.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in header

        writer.write(b"ping-tunnel")
        await writer.drain()
        echoed = await reader.readexactly(len(b"ping-tunnel"))
        assert echoed == b"ping-tunnel"
        writer.close()
        await writer.wait_closed()

        # 2) HTTP absolute-URI forward to local HTTP server
        reader2, writer2 = await asyncio.open_connection(proxy_host, proxy_port)
        writer2.write(
            f"GET http://allowed.test:{http_port}/hello HTTP/1.1\r\n"
            f"Host: allowed.test:{http_port}\r\n\r\n".encode("ascii")
        )
        await writer2.drain()
        response = await reader2.read()
        assert b"200 OK" in response
        assert b"hello-from-target" in response
        writer2.close()
        await writer2.wait_closed()

        # Give server handlers a brief tick to flush audit logs
        await asyncio.sleep(0.05)
    finally:
        await proxy.stop()
        echo_server.close()
        await echo_server.wait_closed()
        http_server.close()
        await http_server.wait_closed()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["protocol"] == "http_connect"
    assert rows[0]["decision"] == "allow"
    assert rows[0]["resolved_ip"] == "127.0.0.1"
    assert rows[0]["bytes"] >= len(b"ping-tunnel") * 2
    assert rows[1]["protocol"] == "http"
    assert rows[1]["decision"] == "allow"
    assert rows[1]["bytes"] > 0


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cmd: int,
    host: str,
    port: int,
    *,
    is_ipv4: bool = False,
) -> int:
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    auth_resp = await reader.readexactly(2)
    assert auth_resp == b"\x05\x00"

    if is_ipv4:
        addr_part = b"\x01" + socket.inet_pton(socket.AF_INET, host)
    else:
        encoded = host.encode("utf-8")
        addr_part = b"\x03" + bytes([len(encoded)]) + encoded

    writer.write(bytes([0x05, cmd, 0x00]) + addr_part + struct.pack("!H", port))
    await writer.drain()
    reply_hdr = await reader.readexactly(4)
    assert reply_hdr[0] == 0x05
    rep = reply_hdr[1]
    atyp = reply_hdr[3]
    if atyp == 0x01:
        await reader.readexactly(6)
    elif atyp == 0x04:
        await reader.readexactly(18)
    return rep


@pytest.mark.asyncio
async def test_socks5_blocks_never_cidrs_and_refuses_bind_and_udp(tmp_path: Path) -> None:
    audit_path = tmp_path / "socks_block.jsonl"
    policy = EgressPolicy(
        task_id="task-socks-block",
        allowed_cidrs=(IPv4Network("0.0.0.0/0"),),
        never_cidrs=build_never_cidrs(),
        audit_log_path=audit_path,
    )
    proxy = ScopedEgressProxy(policy)
    host, port = await proxy.start_socks5()
    try:
        # Loopback and metadata blocked with REP=0x02
        for ip in ("127.0.0.1", "169.254.169.254"):
            reader, writer = await asyncio.open_connection(host, port)
            rep = await _socks5_handshake(reader, writer, 0x01, ip, 80, is_ipv4=True)
            assert rep == 0x02
            writer.close()
            await writer.wait_closed()

        # BIND (0x02) and UDP ASSOCIATE (0x03) refused with REP=0x07
        for cmd in (0x02, 0x03):
            reader, writer = await asyncio.open_connection(host, port)
            rep = await _socks5_handshake(reader, writer, cmd, "93.184.216.34", 80, is_ipv4=True)
            assert rep == 0x07
            writer.close()
            await writer.wait_closed()
    finally:
        await proxy.stop()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 4
    assert all(row["protocol"] == "socks5" and row["decision"] == "deny" for row in rows)


@pytest.mark.asyncio
async def test_socks5_connect_allows_mocked_target(tmp_path: Path) -> None:
    echo_server, echo_port = await _start_echo_server()
    audit_path = tmp_path / "socks_allow.jsonl"
    policy = EgressPolicy(
        task_id="task-socks-allow",
        allowed_domains=frozenset({"*.allowed.test"}),
        never_cidrs=(),
        audit_log_path=audit_path,
    )
    proxy = ScopedEgressProxy(
        policy,
        resolver=lambda _host, _port: ["127.0.0.1"],
        allow_private=True,
    )
    host, port = await proxy.start_socks5()
    try:
        reader, writer = await asyncio.open_connection(host, port)
        rep = await _socks5_handshake(reader, writer, 0x01, "api.allowed.test", echo_port)
        assert rep == 0x00

        writer.write(b"socks-payload")
        await writer.drain()
        echoed = await reader.readexactly(len(b"socks-payload"))
        assert echoed == b"socks-payload"
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.05)
    finally:
        await proxy.stop()
        echo_server.close()
        await echo_server.wait_closed()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["decision"] == "allow"
    assert rows[0]["resolved_ip"] == "127.0.0.1"
    assert rows[0]["bytes"] >= len(b"socks-payload") * 2


# ---------------------------------------------------------------------------
# 3. Exec Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "CLEARWING_API_KEY",
        "ARTEX_SECRET",
        "PGHOST",
        "AWS_ACCESS_KEY_ID",
        "GCP_PROJECT",
        "AZURE_CLIENT_ID",
        "LD_PRELOAD",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_COUNT",
        "CUSTOM_KEY",
        "AUTH_TOKEN",
        "DB_PASSWORD",
        "APP_SECRET",
        "SOCKS_PROXY",
        "BASH_ENV",
        "PYTHONPATH",
        "PATH",
        "http_proxy",
        "NO_PROXY",
        "GLIBC_TUNABLES",
        "NODE_OPTIONS",
    ],
)
def test_is_forbidden_env_name_blocks_sensitive_names(name: str) -> None:
    assert is_forbidden_env_name(name) is True


@pytest.mark.parametrize("name", ["LANG", "TERM", "TZ", "LC_ALL", "USER", "CI"])
def test_is_forbidden_env_name_allows_safe_names(name: str) -> None:
    assert is_forbidden_env_name(name) is False


def test_validate_env_raises_and_never_silently_drops() -> None:
    with pytest.raises(ExecValidationError, match="Forbidden environment variable"):
        validate_env({"LANG": "C.UTF-8", "LD_PRELOAD": "/tmp/evil.so"})

    with pytest.raises(ExecValidationError, match="NUL byte"):
        validate_env({"LANG": "C.UTF-8\x00evil"})

    validate_env({"LANG": "C.UTF-8", "TERM": "xterm"})


def test_validate_workdir_normalizes_and_blocks_escapes() -> None:
    assert validate_workdir("/workspace") == "/workspace"
    assert validate_workdir("/workspace/sub/../repo") == "/workspace/repo"
    assert validate_workdir("sub/dir") == "/workspace/sub/dir"

    for bad in ("/etc", "/workspace/../etc", "../../etc", "/workspace2", "/workspace\x00/a", ""):
        with pytest.raises(ExecValidationError):
            validate_workdir(bad)


def test_validate_exec_request_checks_argv_env_workdir_and_scope_limits() -> None:
    validate_exec_request(
        ["pytest", "-q"],
        env={"LANG": "C.UTF-8"},
        workdir="/workspace/app",
        scope_entries=["example.com", "198.51.100.0/24"],
    )

    with pytest.raises(ExecValidationError, match="non-empty"):
        validate_exec_request([])

    with pytest.raises(ExecValidationError, match="NUL byte"):
        validate_exec_request(["echo", "hi\x00there"])

    with pytest.raises(ExecValidationError, match="Forbidden"):
        validate_exec_request(["echo", "hi"], env={"HTTP_PROXY": "http://evil:8080"})

    with pytest.raises(ExecValidationError, match="escapes"):
        validate_exec_request(["echo", "hi"], workdir="/workspace/../../etc")

    with pytest.raises(ExecValidationError, match="maximum of"):
        validate_exec_request(["echo"], scope_entries=["a"] * (MAX_SCOPE_ENTRIES + 1))

    oversized_entry = "x" * (MAX_SCOPE_BYTES + 1)
    with pytest.raises(ExecValidationError, match="maximum size"):
        validate_exec_request(["echo"], scope_entries=[oversized_entry])


# ---------------------------------------------------------------------------
# 4. Bearer-Auth Sandbox Runner Server
# ---------------------------------------------------------------------------


def test_get_sandbox_mode() -> None:
    assert get_sandbox_mode({}) is SandboxMode.BEST_EFFORT
    assert get_sandbox_mode({"CLEARWING_SANDBOX_MODE": "required"}) is SandboxMode.REQUIRED
    assert get_sandbox_mode({"CLEARWING_SANDBOX_MODE": "best_effort"}) is SandboxMode.BEST_EFFORT
    with pytest.raises(ValueError, match="Invalid CLEARWING_SANDBOX_MODE"):
        get_sandbox_mode({"CLEARWING_SANDBOX_MODE": "invalid"})


def test_runner_auth_middleware_rejects_empty_token() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        RunnerAuthMiddleware("")


@pytest.mark.asyncio
async def test_runner_server_enforces_bearer_auth_and_validation() -> None:
    exec_calls: list[dict[str, Any]] = []
    kill_calls: list[str] = []

    async def fake_exec(
        argv: list[str],
        env: dict[str, str],
        workdir: str,
        scope_entries: list[str],
        timeout: float | None,
    ) -> dict[str, Any]:
        exec_calls.append(
            {
                "argv": argv,
                "env": env,
                "workdir": workdir,
                "scope_entries": scope_entries,
                "timeout": timeout,
            }
        )
        return {"exit_code": 0, "stdout": "ok"}

    async def fake_kill(task_id: str) -> dict[str, Any]:
        kill_calls.append(task_id)
        return {"killed": True, "task_id": task_id}

    token = "super-secret-runner-token"
    server = SandboxRunnerServer(
        token=token,
        exec_handler=fake_exec,
        kill_handler=fake_kill,
    )
    host, port = await server.start_tcp()
    base = f"http://{host}:{port}"
    headers = {"Authorization": f"Bearer {token}"}

    try:
        async with aiohttp.ClientSession() as session:
            # Missing or wrong bearer token rejected on ALL endpoints including /v1/health
            async with session.get(f"{base}/v1/health") as resp:
                assert resp.status == 401
            async with session.get(
                f"{base}/v1/health", headers={"Authorization": "Bearer wrong"}
            ) as resp:
                assert resp.status == 401
            async with session.post(f"{base}/v1/exec", json={"argv": ["id"]}) as resp:
                assert resp.status == 401
            async with session.post(f"{base}/v1/kill", json={"task_id": "t1"}) as resp:
                assert resp.status == 401

            # Valid bearer token passes /v1/health
            async with session.get(f"{base}/v1/health", headers=headers) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["status"] == "ok"

            # /v1/exec rejects forbidden env and escaped workdir with 400
            async with session.post(
                f"{base}/v1/exec",
                headers=headers,
                json={"argv": ["echo", "hi"], "env": {"PYTHONPATH": "/tmp"}},
            ) as resp:
                assert resp.status == 400

            async with session.post(
                f"{base}/v1/exec",
                headers=headers,
                json={"argv": ["echo", "hi"], "workdir": "/workspace/../../etc"},
            ) as resp:
                assert resp.status == 400

            # Valid /v1/exec succeeds
            async with session.post(
                f"{base}/v1/exec",
                headers=headers,
                json={
                    "argv": ["echo", "hello"],
                    "env": {"LANG": "C.UTF-8"},
                    "workdir": "/workspace/sub/../proj",
                    "scope_entries": ["example.com"],
                    "timeout": 15,
                },
            ) as resp:
                assert resp.status == 200
                body = await resp.json()
                assert body["exit_code"] == 0
                assert exec_calls[0]["workdir"] == "/workspace/proj"

            # Valid /v1/kill succeeds
            async with session.post(
                f"{base}/v1/kill",
                headers=headers,
                json={"task_id": "task-42"},
            ) as resp:
                assert resp.status == 200
                body = await resp.json()
                assert body == {"killed": True, "task_id": "task-42"}
                assert kill_calls == ["task-42"]
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_runner_server_unix_socket_lifecycle() -> None:
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="cw_") as short_dir:
        sock_path = Path(short_dir) / "r.sock"
        token = "unix-token"
        server = SandboxRunnerServer(token=token)
        await server.start_unix(sock_path)
        try:
            assert sock_path.exists()
            assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o600
            connector = aiohttp.UnixConnector(path=str(sock_path))
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(
                    "http://localhost/v1/health",
                    headers={"Authorization": f"Bearer {token}"},
                ) as resp:
                    assert resp.status == 200
        finally:
            await server.stop()
        assert not sock_path.exists()


# ---------------------------------------------------------------------------
# 5. Startup Isolation Self-Test
# ---------------------------------------------------------------------------


def test_isolation_self_test_passes_when_protected_paths_inaccessible(tmp_path: Path) -> None:
    secret_file = tmp_path / "keys.pem"
    secret_file.write_text("secret", encoding="utf-8")

    result = run_isolation_self_test(
        protected_paths=[secret_file],
        executor_probe=lambda _p: False,
        fail_closed=True,
    )
    assert isinstance(result, IsolationProbeResult)
    assert result.passed is True
    assert result.degraded is False
    assert result.checks == {str(secret_file): True}


def test_isolation_self_test_fail_closed_raises_unless_overridden(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_file = tmp_path / "config.yaml"
    secret_file.write_text("token: abc", encoding="utf-8")
    monkeypatch.delenv("CLEARWING_ALLOW_UNISOLATED", raising=False)

    with pytest.raises(RuntimeError, match="Isolation self-test failed"):
        run_isolation_self_test(
            protected_paths=[secret_file],
            executor_probe=lambda _p: True,
            fail_closed=True,
        )

    monkeypatch.setenv("CLEARWING_ALLOW_UNISOLATED", "1")
    result = run_isolation_self_test(
        protected_paths=[secret_file],
        executor_probe=lambda _p: True,
        fail_closed=True,
    )
    assert result.passed is False
    assert result.degraded is True
    assert result.checks == {str(secret_file): False}


def test_isolation_self_test_degraded_on_non_fail_closed_default_probe(tmp_path: Path) -> None:
    secret_file = tmp_path / "local_secret"
    secret_file.write_text("dev-secret", encoding="utf-8")

    result = run_isolation_self_test(
        protected_paths=[secret_file],
        fail_closed=False,
    )
    assert result.passed is False
    assert result.degraded is True


# ---------------------------------------------------------------------------
# 6. Process Secret Scrubbing
# ---------------------------------------------------------------------------


def test_scrub_secret_env_removes_secrets_and_preserves_benign_keys() -> None:
    assert len(SECRET_ENV_PATTERNS) > 0
    env: dict[str, str] = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/clearwing",
        "CLEARWING_SANDBOX_MODE": "required",
        "CLEARWING_SECRET_KEY": "sec-1",
        "CLEARWING_API_KEY": "sec-2",
        "ANTHROPIC_API_KEY": "sk-ant-123",
        "OPENAI_API_KEY": "sk-openai-123",
        "OPENROUTER_API_KEY": "sk-or-123",
        "AWS_SECRET_ACCESS_KEY": "aws-sec",
        "AWS_SESSION_TOKEN": "aws-tok",
        "S3_SECRET_KEY": "s3-sec",
        "DATABASE_URL": "postgresql://user:pass@db/cw",
        "PGPASSWORD": "pg-secret",
        "CUSTOM_EXTRA": "custom-secret",
    }

    scrubbed = scrub_secret_env(env, extra_keys=["CUSTOM_EXTRA"])

    expected_scrubbed = sorted(
        [
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "CLEARWING_API_KEY",
            "CLEARWING_SECRET_KEY",
            "CUSTOM_EXTRA",
            "DATABASE_URL",
            "OPENAI_API_KEY",
            "OPENROUTER_API_KEY",
            "PGPASSWORD",
            "S3_SECRET_KEY",
        ]
    )
    assert scrubbed == expected_scrubbed
    assert "sk-ant-123" not in str(scrubbed)
    assert env == {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/clearwing",
        "CLEARWING_SANDBOX_MODE": "required",
    }
