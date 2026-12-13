"""Unit tests for Wave 3B: sandbox kill/hardening, K8s NetworkPolicy + CNI probes,
proxy-aware nmap shim, and host egress-guard overlay.
"""

from __future__ import annotations

import asyncio
import shutil
import sqlite3
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from clearwing.sandbox.backend import (
    DockerSandboxBackend,
    SandboxEnvironmentSpec,
    hardening_dockerfile_snippet,
)
from clearwing.sandbox.kubernetes import (
    DEFAULT_DNS_PROBE_TARGET,
    DEFAULT_K8S_API_PROBE_TARGET,
    DEFAULT_PROXY_PROBE_TARGET,
    DEFAULT_PUBLIC_PROBE_TARGET,
    build_proxy_network_policy,
    build_worker_network_policy,
    kube_exec_argv,
    wait_network_ready,
)
from clearwing.sandbox.sandbox_kill import (
    ContainerTeardownTracker,
    kill_uid_via_proc_scan,
)
from clearwing.sandbox.shims.nmap_shim import (
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_PORTS,
    DEFAULT_PER_CONN_TIMEOUT,
    FORBIDDEN_FLAGS,
    NmapScanRequest,
    PortProbeResult,
    PortState,
    Socks5ProxyConfig,
    UnsupportedFlagError,
    parse_args,
    parse_port_spec,
    parse_socks5_proxy,
    scan_targets,
    socks5_connect_probe,
)
from clearwing.sandbox.shims.nmap_shim import (
    main as nmap_main,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EGRESS_GUARD_DIR = REPO_ROOT / "deploy" / "egress-guard"


# ---------------------------------------------------------------------------
# 1. sandbox_kill: kill_uid_via_proc_scan & ContainerTeardownTracker
# ---------------------------------------------------------------------------


def test_kill_uid_via_proc_scan_succeeds_when_zero_remain() -> None:
    captured: list[list[str]] = []

    def fake_exec(argv: list[str]) -> tuple[int, str]:
        captured.append(argv)
        return (0, "REMAINING=0\n")

    assert kill_uid_via_proc_scan(fake_exec, uid=10001) is True
    assert len(captured) == 1
    assert captured[0][:2] == ["/bin/sh", "-c"]
    script = captured[0][2]
    assert "TARGET_UID=10001" in script
    assert "/proc/[0-9]*" in script
    assert 'kill -9 "$pid"' in script
    assert '"$pid" = "1"' in script


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((0, "REMAINING=0"), True),
        ((0, "0"), True),
        ((0, ""), True),
        ((1, "REMAINING=2"), False),
        ((0, "REMAINING=1"), False),
        ((137, ""), False),
    ],
)
def test_kill_uid_via_proc_scan_fail_closed_matrix(
    result: tuple[int, str],
    expected: bool,
) -> None:
    assert kill_uid_via_proc_scan(lambda _argv: result, uid=10001) is expected


def test_kill_uid_via_proc_scan_rejects_invalid_uid_and_exceptions() -> None:
    called = False

    def boom(_argv: list[str]) -> tuple[int, str]:
        nonlocal called
        called = True
        raise RuntimeError("exec failed")

    assert kill_uid_via_proc_scan(boom, uid=0) is False
    assert kill_uid_via_proc_scan(boom, uid=-5) is False
    assert kill_uid_via_proc_scan(boom, uid=True) is False  # type: ignore[arg-type]
    assert called is False

    assert kill_uid_via_proc_scan(boom, uid=10001) is False
    assert called is True


def test_container_teardown_tracker_removes_exact_id_only() -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout=cmd[-1] + "\n", stderr="")

    tracker = ContainerTeardownTracker(process=SimpleNamespace(run=fake_run))  # type: ignore[arg-type]
    old_id = "deadbeef0001"
    replacement_id = "cafebabe0002"

    assert tracker.teardown(old_id, reason="exec timeout") is True
    assert calls == [["docker", "rm", "-f", old_id]]
    assert tracker.pending_ids == []
    assert replacement_id not in str(calls)


def test_container_teardown_tracker_retains_failures_and_retries() -> None:
    attempts: dict[str, int] = {"cid-1": 0, "cid-2": 0}

    def flaky_run(cmd: list[str], **_kwargs: Any) -> SimpleNamespace:
        cid = cmd[-1]
        attempts[cid] += 1
        if cid == "cid-1" and attempts[cid] == 1:
            return SimpleNamespace(returncode=1, stdout="", stderr="daemon busy")
        if cid == "cid-2":
            raise TimeoutError("docker rm timed out")
        return SimpleNamespace(returncode=0, stdout=cid, stderr="")

    tracker = ContainerTeardownTracker(process=SimpleNamespace(run=flaky_run))  # type: ignore[arg-type]

    assert tracker.teardown("cid-1", reason="timeout") is False
    assert tracker.teardown("cid-2", reason="cancelled") is False
    assert tracker.pending_ids == ["cid-1", "cid-2"]
    assert "daemon busy" in tracker.pending_details()["cid-1"]

    outcomes = tracker.retry_pending()
    assert outcomes == {"cid-1": True, "cid-2": False}
    assert tracker.pending_ids == ["cid-2"]


def test_container_teardown_tracker_treats_missing_container_as_removed() -> None:
    def fake_run(_cmd: list[str], **_kwargs: Any) -> SimpleNamespace:
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Error response from daemon: No such container: gone123",
        )

    tracker = ContainerTeardownTracker(process=SimpleNamespace(run=fake_run))  # type: ignore[arg-type]
    tracker.record("gone123", reason="unproven exec")
    assert tracker.retry_pending() == {"gone123": True}
    assert tracker.pending_ids == []


# ---------------------------------------------------------------------------
# 2. backend.py: hardening_dockerfile_snippet & backward compatibility
# ---------------------------------------------------------------------------


def test_hardening_dockerfile_snippet_contents() -> None:
    snippet = hardening_dockerfile_snippet()
    assert "/usr/local/lib/clearwing-pycache" in snippet
    assert "compileall" in snippet
    assert "chmod -R a=rX /usr/local/lib/clearwing-pycache" in snippet
    assert (
        "ENV PYTHONPYCACHEPREFIX=/usr/local/lib/clearwing-pycache "
        "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1"
    ) in snippet
    assert "find / -xdev -perm /6000 -type f -exec chmod a-s {} + || true" in snippet


def test_existing_dockerfile_generation_unchanged() -> None:
    backend = DockerSandboxBackend()
    spec = SandboxEnvironmentSpec(
        cache_key="k1",
        profile="python",
        features=["source.search"],
    )
    dockerfile = backend._render_dockerfile(spec)
    assert dockerfile.startswith("FROM ")
    assert "WORKDIR /workspace" in dockerfile
    assert "RUN mkdir -p /scratch" in dockerfile


# ---------------------------------------------------------------------------
# 3. kubernetes.py: NetworkPolicies, kube_exec_argv, wait_network_ready
# ---------------------------------------------------------------------------


def test_build_worker_network_policy_restricts_egress_to_task_proxy() -> None:
    pol = build_worker_network_policy("task-abc", "clearwing-ns")
    assert pol["apiVersion"] == "networking.k8s.io/v1"
    assert pol["kind"] == "NetworkPolicy"
    assert pol["metadata"]["namespace"] == "clearwing-ns"
    assert pol["spec"]["policyTypes"] == ["Ingress", "Egress"]
    assert pol["spec"]["ingress"] == []
    assert pol["spec"]["podSelector"]["matchLabels"] == {
        "clearwing.io/task-id": "task-abc",
        "clearwing.io/role": "worker",
    }

    egress = pol["spec"]["egress"]
    assert len(egress) == 1
    assert egress[0]["to"] == [
        {
            "podSelector": {
                "matchLabels": {
                    "clearwing.io/task-id": "task-abc",
                    "clearwing.io/role": "egress-proxy",
                }
            }
        }
    ]
    assert egress[0]["ports"] == [
        {"protocol": "TCP", "port": 3128},
        {"protocol": "TCP", "port": 1080},
    ]


def test_build_proxy_network_policy_dns_and_cidrs() -> None:
    pol = build_proxy_network_policy(
        "task-42",
        "clearwing-ns",
        denied_cidrs=("10.0.0.0/8", "169.254.169.254/32"),
    )
    assert pol["spec"]["ingress"] == [
        {
            "from": [
                {
                    "podSelector": {
                        "matchLabels": {
                            "clearwing.io/task-id": "task-42",
                            "clearwing.io/role": "worker",
                        }
                    }
                }
            ],
            "ports": [
                {"protocol": "TCP", "port": 3128},
                {"protocol": "TCP", "port": 1080},
            ],
        }
    ]
    egress = pol["spec"]["egress"]
    assert len(egress) == 2
    assert egress[0]["ports"] == [
        {"protocol": "UDP", "port": 53},
        {"protocol": "TCP", "port": 53},
    ]
    assert egress[1] == {
        "to": [
            {
                "ipBlock": {
                    "cidr": "0.0.0.0/0",
                    "except": ["10.0.0.0/8", "169.254.169.254/32"],
                }
            }
        ]
    }


def test_build_proxy_network_policy_with_scope_cidrs_and_full_denial() -> None:
    pol = build_proxy_network_policy(
        "task-99",
        "ns1",
        scope_cidrs=("203.0.113.0/24", "10.1.0.0/16"),
        denied_cidrs=("10.0.0.0/8", "203.0.113.5/32"),
    )
    egress = pol["spec"]["egress"]
    # 10.1.0.0/16 is completely covered by denied 10.0.0.0/8 and must be excluded.
    assert egress[1] == {
        "to": [
            {
                "ipBlock": {
                    "cidr": "203.0.113.0/24",
                    "except": ["203.0.113.5/32"],
                }
            }
        ]
    }


def test_kube_exec_argv_strips_kubernetes_service_vars() -> None:
    wrapped = kube_exec_argv(
        ["python3", "-c", "print(1)"],
        env={
            "KUBERNETES_SERVICE_HOST": "10.96.0.1",
            "KUBERNETES_SERVICE_PORT": "443",
            "ALL_PROXY": "socks5h://127.0.0.1:1080",
        },
    )
    assert wrapped[:2] == ["env", "-i"]
    assert any(item.startswith("PATH=") for item in wrapped)
    assert "ALL_PROXY=socks5h://127.0.0.1:1080" in wrapped
    assert not any("KUBERNETES_SERVICE_" in item for item in wrapped)
    assert wrapped[-3:] == ["python3", "-c", "print(1)"]

    with pytest.raises(ValueError, match="empty"):
        kube_exec_argv([])


def test_wait_network_ready_passes_when_all_four_probes_succeed() -> None:
    def worker_probe(target: str) -> bool:
        return target == DEFAULT_PROXY_PROBE_TARGET

    def proxy_probe(target: str) -> bool:
        return target == DEFAULT_DNS_PROBE_TARGET

    wait_network_ready(worker_probe, proxy_probe)


@pytest.mark.parametrize(
    ("worker_reachable", "proxy_reachable", "expected_fragment"),
    [
        (set(), {DEFAULT_DNS_PROBE_TARGET}, "worker->proxy"),
        ({DEFAULT_PROXY_PROBE_TARGET}, set(), "proxy->dns"),
        (
            {DEFAULT_PROXY_PROBE_TARGET, DEFAULT_K8S_API_PROBE_TARGET},
            {DEFAULT_DNS_PROBE_TARGET},
            "worker->k8s-api",
        ),
        (
            {DEFAULT_PROXY_PROBE_TARGET, DEFAULT_PUBLIC_PROBE_TARGET},
            {DEFAULT_DNS_PROBE_TARGET},
            "worker->public-ip",
        ),
        (
            {DEFAULT_PROXY_PROBE_TARGET},
            {DEFAULT_DNS_PROBE_TARGET, DEFAULT_K8S_API_PROBE_TARGET},
            "proxy->k8s-api",
        ),
    ],
)
def test_wait_network_ready_fails_closed_on_any_probe_failure(
    worker_reachable: set[str],
    proxy_reachable: set[str],
    expected_fragment: str,
) -> None:
    with pytest.raises(RuntimeError, match=expected_fragment):
        wait_network_ready(
            lambda t: t in worker_reachable,
            lambda t: t in proxy_reachable,
        )


def test_wait_network_ready_retries_until_converged() -> None:
    calls = {"count": 0}

    def worker_probe(target: str) -> bool:
        if target == DEFAULT_PROXY_PROBE_TARGET:
            calls["count"] += 1
            return calls["count"] >= 2
        return False

    wait_network_ready(
        worker_probe,
        lambda t: t == DEFAULT_DNS_PROBE_TARGET,
        max_attempts=3,
        retry_delay=0.0,
    )
    assert calls["count"] == 2


# ---------------------------------------------------------------------------
# 4. shims/nmap_shim.py: flags, caps, SOCKS5 states
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag",
    [*sorted(FORBIDDEN_FLAGS), "--script=default", "--script=http-enum"],
)
def test_nmap_shim_refuses_forbidden_flags(
    flag: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(UnsupportedFlagError):
        parse_args([flag, "example.com"])

    rc = nmap_main([flag, "example.com"], proxy_url="socks5h://127.0.0.1:1080")
    assert rc != 0
    assert "not supported" in capsys.readouterr().err


def test_nmap_shim_port_parsing_and_cap() -> None:
    assert parse_port_spec("443,80,8000-8002") == [80, 443, 8000, 8001, 8002]
    assert len(parse_port_spec(f"1-{DEFAULT_MAX_PORTS}")) == DEFAULT_MAX_PORTS
    with pytest.raises(ValueError, match="exceeds maximum"):
        parse_port_spec(f"1-{DEFAULT_MAX_PORTS + 1}")
    with pytest.raises(ValueError, match="exceeds maximum"):
        parse_port_spec("1-65535")


def test_nmap_shim_caps_concurrency_and_timeout() -> None:
    req = parse_args(["-sT", "-p", "1-32", "--max-concurrency", "999", "--timeout", "99", "target"])
    assert req.max_concurrency == DEFAULT_MAX_CONCURRENCY
    assert req.per_conn_timeout == DEFAULT_PER_CONN_TIMEOUT

    in_flight = 0
    peak = 0

    async def fake_probe(
        target: str,
        port: int,
        _proxy: Socks5ProxyConfig,
        timeout: float,
    ) -> PortProbeResult:
        nonlocal in_flight, peak
        assert timeout <= DEFAULT_PER_CONN_TIMEOUT
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return PortProbeResult(target=target, port=port, state=PortState.OPEN)

    results = asyncio.run(
        scan_targets(
            NmapScanRequest(
                targets=("example.com",),
                ports=tuple(range(1, 33)),
                max_concurrency=64,
                per_conn_timeout=30.0,
            ),
            Socks5ProxyConfig(host="127.0.0.1", port=1080),
            probe_fn=fake_probe,
        )
    )
    assert len(results) == 32
    assert peak <= DEFAULT_MAX_CONCURRENCY


def test_nmap_shim_socks5_distinguishes_open_closed_and_proxy_refusal() -> None:
    # Port -> SOCKS5 reply code:
    #   80  -> 0x00 (open)
    #   81  -> 0x05 (connection refused -> closed)
    #   82  -> 0x02 (ruleset denied -> inconclusive, NEVER closed!)
    reply_by_port = {80: 0x00, 81: 0x05, 82: 0x02}

    async def handle_socks5(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            ver_nmethods = await reader.readexactly(2)
            assert ver_nmethods[0] == 0x05
            await reader.readexactly(ver_nmethods[1])
            writer.write(b"\x05\x00")
            await writer.drain()

            req_hdr = await reader.readexactly(4)
            atyp = req_hdr[3]
            if atyp == 0x01:
                await reader.readexactly(4)
            elif atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                await reader.readexactly(dlen)
            elif atyp == 0x04:
                await reader.readexactly(16)
            port_bytes = await reader.readexactly(2)
            (port,) = struct.unpack("!H", port_bytes)
            rep = reply_by_port.get(port, 0x01)
            writer.write(bytes([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def run_scenario() -> list[PortProbeResult]:
        server = await asyncio.start_server(handle_socks5, "127.0.0.1", 0)
        sock = server.sockets[0]
        proxy_port = sock.getsockname()[1]
        proxy = Socks5ProxyConfig(host="127.0.0.1", port=proxy_port)
        async with server:
            return [
                await socks5_connect_probe("example.com", 80, proxy, 5.0),
                await socks5_connect_probe("example.com", 81, proxy, 5.0),
                await socks5_connect_probe("example.com", 82, proxy, 5.0),
            ]

    open_res, closed_res, denied_res = asyncio.run(run_scenario())
    assert open_res.state is PortState.OPEN
    assert closed_res.state is PortState.CLOSED
    assert denied_res.state is PortState.INCONCLUSIVE
    assert "ruleset" in denied_res.detail


def test_nmap_shim_requires_valid_all_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    with pytest.raises(ValueError, match="ALL_PROXY"):
        parse_socks5_proxy()
    with pytest.raises(ValueError, match="unsupported proxy scheme"):
        parse_socks5_proxy("http://127.0.0.1:3128")


# ---------------------------------------------------------------------------
# 5. deploy/egress-guard/ overlay & export-scope.sh
# ---------------------------------------------------------------------------


def test_egress_guard_overlay_files_and_invariants() -> None:
    expected_files = [
        "entrypoint.sh",
        "export-scope.sh",
        "Dockerfile",
        "docker-compose.egress.yml",
        "README.md",
    ]
    for name in expected_files:
        assert (EGRESS_GUARD_DIR / name).is_file(), f"missing {name}"

    entrypoint = (EGRESS_GUARD_DIR / "entrypoint.sh").read_text(encoding="utf-8")
    main_body = entrypoint.split("main() {", 1)[1]
    # Blanket DROP installed before allowlist build and removed only after setup succeeds.
    assert main_body.index("install_bootstrap_drop") < main_body.index("build_ipsets_and_dnsmasq")
    assert main_body.index("build_ipsets_and_dnsmasq") < main_body.index("remove_bootstrap_drop")
    assert "DOCKER-USER" in entrypoint
    assert "--dport 53 -j DNAT" in entrypoint
    assert "EGRESS_FILTER_GATEWAY" in entrypoint

    compose = (EGRESS_GUARD_DIR / "docker-compose.egress.yml").read_text(encoding="utf-8")
    assert "NET_ADMIN" in compose
    assert "EGRESS_FILTER_GATEWAY" in compose


@pytest.mark.skipif(shutil.which("sqlite3") is None, reason="sqlite3 CLI not available")
def test_export_scope_sh_atomic_and_allow_empty_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "scope.db"
    out_file = tmp_path / "scope.txt"

    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE scope_targets (target TEXT NOT NULL, enabled INTEGER NOT NULL)")
    conn.executemany(
        "INSERT INTO scope_targets (target, enabled) VALUES (?, ?)",
        [
            ("example.com", 1),
            ("203.0.113.0/24", 1),
            ("example.com", 1),
            ("disabled.example.com", 0),
        ],
    )
    conn.commit()
    conn.close()

    script = str(EGRESS_GUARD_DIR / "export-scope.sh")

    # 1. Normal export writes deduplicated sorted targets.
    proc = subprocess.run(
        [script, "--db", str(db_path), "--out", str(out_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_file.read_text(encoding="utf-8").splitlines() == [
        "203.0.113.0/24",
        "example.com",
    ]

    # 2. Empty result without --allow-empty MUST fail and leave previous scope intact.
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE scope_targets SET enabled = 0")
    conn.commit()
    conn.close()

    proc_fail = subprocess.run(
        [script, "--db", str(db_path), "--out", str(out_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode != 0
    assert "--allow-empty" in proc_fail.stderr
    assert out_file.read_text(encoding="utf-8").splitlines() == [
        "203.0.113.0/24",
        "example.com",
    ]

    # 3. Empty result WITH --allow-empty succeeds and writes empty file.
    proc_ok = subprocess.run(
        [script, "--db", str(db_path), "--out", str(out_file), "--allow-empty"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert out_file.read_text(encoding="utf-8") == ""
