"""Tests for Phase 3 tmux watchdogs, born-confined RoE, public-web OSINT, OpsControl, and shutdown."""

from __future__ import annotations

import asyncio
import time

import aiohttp
import pytest

from clearwing.agent.tools.recon.browser_contract import (
    BrowserAction,
    BrowserRequest,
    BrowserResponse,
    validate_browser_url,
)
from clearwing.core.shutdown import GracefulShutdownManager
from clearwing.sandbox.public_web import (
    PublicWebPolicy,
    RouteLearner,
    compute_public_ipv4_cidrs,
    detect_waf_vendor,
    is_public_ipv4,
)
from clearwing.sandbox.roe_policy import RoEPolicyError, RoESpec, compile_roe_policy
from clearwing.sandbox.runner_server import SandboxRunnerServer
from clearwing.sandbox.tmux_session import (
    StalePollTracker,
    TmuxWatchdogLoop,
    build_prompt_command_hook,
    build_wrapped_command,
    compress_repetitive_lines,
    is_interactive_prompt,
    parse_completion_option,
    strip_terminal_noise,
)


def test_tmux_completion_verification_and_hygiene():
    gen, wrapped = build_wrapped_command("nmap -sV 10.0.0.1")
    assert gen in wrapped and "builtin eval --" in wrapped
    hook = build_prompt_command_hook("cw_sock")
    assert "@cw_completion" in hook

    ok, code, cwd = parse_completion_option(
        f"{gen}:4321:0:/workspace",
        expected_generation=gen,
        expected_pane_pid=4321,
    )
    assert (ok, code, cwd) == (True, 0, "/workspace")

    # Wrong PID or generation must be rejected (prevents terminal output spoofing)
    assert parse_completion_option(
        f"{gen}:9999:0:/workspace", expected_generation=gen, expected_pane_pid=4321
    )[0] is False
    assert parse_completion_option(
        "wronggen:4321:0:/workspace", expected_generation=gen, expected_pane_pid=4321
    )[0] is False

    noisy = "\x1b[31mERROR\x1b[0m\x1b]0;title\x07\x00hello"
    assert strip_terminal_noise(noisy) == "ERRORhello"
    assert is_interactive_prompt("msf6 > ") is True
    assert is_interactive_prompt("scanning port 80...") is False

    burst = "\n".join(f"2026-12-13 [INF] scanning host 10.0.0.{i}" for i in range(40))
    folded = compress_repetitive_lines(burst)
    assert "similar lines omitted" in folded

    stale = StalePollTracker(threshold=3)
    assert stale.record_read("s1", "same output") is False
    assert stale.record_read("s1", "same output") is False
    assert stale.record_read("s1", "same output") is True


def test_tmux_watchdog_auto_background_and_push_notification():
    loop = TmuxWatchdogLoop(
        poll_interval=0.5,
        auto_background_seconds=2.0,
        stall_seconds=10.0,
    )
    now = [0.0]

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    res = loop.wait_for_command(
        session="s1",
        command="sleep 120",
        generation="abcd" * 8,
        expected_pane_pid=100,
        baseline_screen="$ ",
        capture_fn=lambda: "$ sleep 120\nrunning...",
        completion_fn=lambda: "",
        interrupt_fn=lambda: None,
        sleep_fn=fake_sleep,
        clock_fn=lambda: now[0],
    )
    assert res.backgrounded is True
    assert res.job_id is not None

    job = loop.jobs[res.job_id]
    job.completed = True
    job.exit_code = 0
    job.output_diff = "scan complete: 2 open ports"
    reminders = loop.drain_completed_notifications()
    assert len(reminders) == 1
    assert "scan complete" in reminders[0]
    assert loop.drain_completed_notifications() == []


def test_roe_policy_disjointness_and_toctou_admission(tmp_path):
    roe = RoESpec(
        in_scope=("*.example.com", "203.0.113.10/32"),
        out_of_scope=("admin.bad.com",),
        approval_hash="appr123",
    )
    compiled = compile_roe_policy(roe, tmp_path)
    assert compiled.sandbox_name.startswith("cw-")
    compiled.verify_admission(
        observed_binding_digest=compiled.binding_digest,
        observed_roe_hash=compiled.canonical_roe_hash,
        observed_uid=1000,
        observed_gid=1000,
    )
    with pytest.raises(RoEPolicyError):
        compiled.verify_admission(
            observed_binding_digest="tampered",
            observed_roe_hash=compiled.canonical_roe_hash,
            observed_uid=1000,
            observed_gid=1000,
        )

    # Disjointness violation rejected fail-closed
    with pytest.raises(RoEPolicyError):
        compile_roe_policy(
            RoESpec(in_scope=("*.example.com",), out_of_scope=("api.example.com",)),
            tmp_path,
        )
    # Sensitive TLD rejected fail-closed
    with pytest.raises(RoEPolicyError):
        compile_roe_policy(RoESpec(in_scope=("portal.agency.gov",)), tmp_path)
    # Cloud metadata IP rejected fail-closed
    with pytest.raises(RoEPolicyError):
        compile_roe_policy(RoESpec(in_scope=("169.254.169.254/32",)), tmp_path)


def test_public_web_cidrs_waf_and_route_learner(tmp_path):
    cidrs = compute_public_ipv4_cidrs()
    assert len(cidrs) > 20
    assert is_public_ipv4("1.1.1.1") is True
    assert is_public_ipv4("10.0.0.1") is False
    assert is_public_ipv4("169.254.169.254") is False
    assert is_public_ipv4("127.0.0.1") is False

    policy = PublicWebPolicy.default()
    assert policy.workspace_mounted is False
    assert policy.allowed_ports == (80, 443)

    assert detect_waf_vendor({"CF-Ray": "abc123"}) == "cloudflare"
    assert detect_waf_vendor({"X-Amzn-Waf-Action": "BLOCK"}) == "aws_waf"
    assert detect_waf_vendor({"Server": "nginx"}) is None

    learner = RouteLearner(tmp_path / "web_learned.json")
    learner.record_success("target.example", "chrome_120")
    assert learner.get("target.example") == "chrome_120"
    assert learner.record_block("target.example") is False  # 1st strike
    assert learner.record_block("target.example") is True  # 2nd strike evicts
    assert learner.get("target.example") is None


def test_graceful_shutdown_and_browser_contract():
    mgr = GracefulShutdownManager(per_hook_timeout=0.1, total_deadline=0.5, double_signal_window=2.0)
    ran: list[str] = []
    mgr.register("fast", lambda: ran.append("fast"))
    mgr.register("slow", lambda: time.sleep(0.5))
    assert mgr.should_fast_exit(now=10.0) is False
    assert mgr.should_fast_exit(now=11.0) is True
    res = mgr.flush_all()
    assert res["fast"] == "ok"
    assert res["slow"] == "timeout"

    req = BrowserRequest(action=BrowserAction.NAVIGATE, params={"url": "https://example.com"})
    assert req.action == BrowserAction.NAVIGATE
    with pytest.raises(ValueError):
        validate_browser_url("file:///etc/passwd")
    resp = BrowserResponse.from_text(BrowserAction.TEXT, "A" * 50_000)
    assert resp.truncated is True and len(resp.data) == 40_000


@pytest.mark.asyncio
async def test_runner_server_async_opscontrol_profiles():
    started = asyncio.Event()

    async def start_ghidra() -> None:
        await asyncio.sleep(0.01)
        started.set()

    async def stop_ghidra() -> None:
        started.clear()

    server = SandboxRunnerServer(
        "secret-token",
        profile_handlers={"ghidra": (start_ghidra, stop_ghidra)},
    )
    host, port = await server.start_tcp()
    try:
        headers = {"Authorization": "Bearer secret-token"}
        async with aiohttp.ClientSession(headers=headers) as session:
            async with session.post(f"http://{host}:{port}/v1/profiles/ghidra/start") as resp:
                assert resp.status == 202
                assert (await resp.json())["state"] == "starting"
            await asyncio.wait_for(started.wait(), timeout=2.0)
            async with session.get(f"http://{host}:{port}/v1/profiles") as resp:
                assert resp.status == 200
                assert (await resp.json())["profiles"]["ghidra"] == "running"
            async with session.post(f"http://{host}:{port}/v1/profiles/ghidra/stop") as resp:
                assert resp.status == 200
                assert (await resp.json())["state"] == "stopped"
    finally:
        await server.stop()
