"""Unit tests for Wave 7B: /btw side-questions, worker intervention, shared browser, ChatBridge, and Notify."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from clearwing.agent.intervention import (
    MAX_INTERVENTION_MESSAGE_CHARS,
    InterventionRequest,
    WorkerInterventionManager,
)
from clearwing.agent.side_question import (
    ContextSnapshot,
    SideQuestionService,
    SnapshotStore,
    parse_btw_question,
)
from clearwing.agent.tools.recon.shared_browser import (
    BrowserTakeoverError,
    SharedBrowserConfig,
    SharedBrowserDisabledError,
    SharedBrowserManager,
)
from clearwing.chatbridge import (
    ChatBridge,
    ChatBridgeHandlers,
    ChatBridgeStore,
    InboundUpdate,
    filter_outbound_text,
    hash_approval_nonce,
)
from clearwing.notify import (
    SUPPORTED_CHANNELS,
    NotificationEngine,
    NotificationEvent,
    NotificationFilter,
    QueuedDelivery,
    TokenBucket,
    build_channel_delivery,
    check_notify_redirect,
    check_notify_ssrf,
)
from clearwing.safety.intercept.pinned_dialer import TargetBlockedError


class FakeClock:
    """Deterministic controllable clock for unit tests."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


# ---------------------------------------------------------------------------
# 1. /btw Side-Questions
# ---------------------------------------------------------------------------


def test_snapshot_store_monotonic_versions_and_deep_copy_safe_boundaries() -> None:
    clock = FakeClock()
    store = SnapshotStore(clock=clock)

    live_messages: list[dict[str, Any]] = [
        {"role": "user", "content": "scan target"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "tc-1", "function": {"name": "nmap"}}],
        },
        {"role": "tool", "tool_call_id": "tc-1", "content": "open 80"},
        # Dangling tool call with no result yet — must be trimmed to safe boundary!
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "tc-2", "function": {"name": "http_get"}}],
        },
    ]

    assert store.update(
        "sess-1",
        run_id="run-1",
        version=2,
        system_prompt="You are Clearwing.",
        messages=live_messages,
        tool_names=("nmap", "http_get"),
    )

    # Mutating original list must not affect stored snapshot.
    live_messages[0]["content"] = "MUTATED"
    snap = store.get("sess-1")
    assert isinstance(snap, ContextSnapshot)
    assert snap.run_id == "run-1"
    assert snap.version == 2
    assert len(snap.messages) == 3
    assert snap.messages[0]["content"] == "scan target"
    assert snap.messages[-1]["tool_call_id"] == "tc-1"

    # Stale or equal version for same run_id is ignored.
    assert not store.update(
        "sess-1",
        run_id="run-1",
        version=2,
        system_prompt="stale",
        messages=[],
    )
    assert not store.update(
        "sess-1",
        run_id="run-1",
        version=1,
        system_prompt="stale",
        messages=[],
    )

    # Newer version accepted; new run_id supersedes old run_id.
    assert store.update("sess-1", run_id="run-1", version=3, system_prompt="v3", messages=[])
    assert store.update("sess-1", run_id="run-2", version=1, system_prompt="r2", messages=[])
    assert not store.update("sess-1", run_id="run-1", version=99, system_prompt="old-run", messages=[])


@pytest.mark.asyncio
async def test_side_question_idempotency_concurrency_fencing_and_compression() -> None:
    clock = FakeClock()
    store = SnapshotStore(clock=clock)
    store.update(
        "s1",
        run_id="run-1",
        version=1,
        system_prompt="Main system prompt",
        messages=[{"role": "user", "content": "Investigate /login"}],
        tool_names=("http_get",),
    )
    store.update(
        "s2",
        run_id="run-2",
        version=1,
        system_prompt="Main system prompt 2",
        messages=[{"role": "user", "content": "Investigate /api"}],
    )

    assert parse_btw_question("/btw what port is open?") == "what port is open?"
    assert parse_btw_question("/btw") is None
    assert parse_btw_question("/btwx nope") is None

    call_count = 0
    active_global = 0
    max_observed_global = 0
    active_per_session: dict[str, int] = {}
    max_per_session_observed: dict[str, int] = {}

    async def llm_fn(
        system_prompt: str,
        messages: list[dict[str, Any]],
        max_output_tokens: int,
    ) -> str:
        nonlocal call_count, active_global, max_observed_global
        assert "READ-ONLY" in system_prompt
        assert max_output_tokens == 4096
        call_count += 1
        active_global += 1
        max_observed_global = max(max_observed_global, active_global)
        sess_tag = "s1" if "/login" in str(messages[0]) else "s2"
        active_per_session[sess_tag] = active_per_session.get(sess_tag, 0) + 1
        max_per_session_observed[sess_tag] = max(
            max_per_session_observed.get(sess_tag, 0),
            active_per_session[sess_tag],
        )
        try:
            await asyncio.sleep(0.02)
            return f"answer-{call_count}"
        finally:
            active_global -= 1
            active_per_session[sess_tag] -= 1

    svc = SideQuestionService(
        store,
        llm_fn,
        max_per_session=1,
        max_global=2,
        max_recent_qa=3,
        max_output_tokens=4096,
        clock=clock,
    )

    # Concurrent idempotency with same client_request_id executes llm_fn only once.
    r1, r2 = await asyncio.gather(
        svc.ask("s1", "/btw what is happening?", client_request_id="req-1"),
        svc.ask("s1", "/btw what is happening?", client_request_id="req-1"),
    )
    assert r1.answer == r2.answer == "answer-1"
    assert r1.deduplicated != r2.deduplicated
    assert call_count == 1

    # Subsequent repeat with same client_request_id returns cached deduplicated answer.
    r3 = await svc.ask("s1", "what is happening?", client_request_id="req-1")
    assert r3.deduplicated is True
    assert r3.answer == "answer-1"
    assert call_count == 1

    # Concurrency caps: 1/session and 2 global.
    await asyncio.gather(
        svc.ask("s1", "q2"),
        svc.ask("s1", "q3"),
        svc.ask("s2", "q4"),
        svc.ask("s2", "q5"),
    )
    assert max_per_session_observed["s1"] == 1
    assert max_per_session_observed["s2"] == 1
    assert max_observed_global <= 2

    # Rolling compression when history exceeds max_recent_qa=3.
    await svc.ask("s1", "q6")
    await svc.ask("s1", "q7")
    assert len(svc.get_history("s1")) == 3
    assert "Q: what is happening?" in svc.get_compressed_summary("s1")

    # Main agent snapshot remains completely untouched.
    snap = store.get("s1")
    assert snap is not None
    assert len(snap.messages) == 1

    # Cleanup-generation fencing: late response must NOT resurrect cleared side history.
    gate = asyncio.Event()

    async def slow_llm(
        system_prompt: str,
        messages: list[dict[str, Any]],
        max_output_tokens: int,
    ) -> str:
        _ = (system_prompt, messages, max_output_tokens)
        await gate.wait()
        return "late-answer"

    fenced_svc = SideQuestionService(store, slow_llm, clock=clock)
    inflight_task = asyncio.create_task(fenced_svc.ask("s1", "in-flight question"))
    await asyncio.sleep(0.01)
    fenced_svc.clear_session("s1")
    gate.set()
    late_res = await inflight_task
    assert late_res.answer == "late-answer"
    assert fenced_svc.get_history("s1") == ()
    assert fenced_svc.get_compressed_summary("s1") == ""


# ---------------------------------------------------------------------------
# 2. Detached Worker Intervention
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_worker_intervention_pause_steer_idempotency_and_detached_resume() -> None:
    mgr = WorkerInterventionManager()
    paused_flags: list[str] = []

    mgr.register_worker(
        "task-1",
        "w-1",
        transcript=[{"role": "user", "content": "initial recon"}],
        on_pause=lambda: paused_flags.append("w-1"),
    )
    mgr.register_worker(
        "task-1",
        "w-2",
        transcript=[{"role": "user", "content": "peer worker"}],
    )

    # Enforce <= 4000 char limit.
    with pytest.raises(ValueError, match="4000"):
        InterventionRequest(
            request_id="req-too-long",
            task_id="task-1",
            worker_id="w-1",
            message="x" * (MAX_INTERVENTION_MESSAGE_CHARS + 1),
        )

    # Pause individual worker without affecting peer worker.
    assert await mgr.pause_worker("task-1", "w-1") is True
    assert await mgr.pause_worker("task-1", "w-1") is False
    assert paused_flags == ["w-1"]
    assert mgr.get_worker("task-1", "w-1") is not None
    assert mgr.get_worker("task-1", "w-1").status == "paused"  # type: ignore[union-attr]
    assert mgr.get_worker("task-1", "w-2").status == "running"  # type: ignore[union-attr]

    # Queue steering with request_id idempotency.
    steer = InterventionRequest(
        request_id="steer-1",
        task_id="task-1",
        worker_id="w-1",
        message="Focus on /admin/export",
    )
    assert mgr.steer_worker(steer) is True
    assert mgr.steer_worker(steer) is False
    assert len(mgr.get_queued_steers("task-1", "w-1")) == 1

    # Simulate a completely saturated worker pool cap (semaphore with 0 available slots).
    pool_semaphore = asyncio.Semaphore(1)
    await pool_semaphore.acquire()

    captured: dict[str, Any] = {}

    async def detached_runner(
        task_id: str,
        worker_id: str,
        transcript: list[dict[str, Any]],
        steers: list[InterventionRequest],
    ) -> str:
        captured["task_id"] = task_id
        captured["worker_id"] = worker_id
        captured["transcript"] = transcript
        captured["steers"] = steers
        return "resumed-ok"

    # Detached task executes immediately even though pool_semaphore is saturated.
    detached = await mgr.resume_detached(
        "task-1",
        "w-1",
        detached_runner,
        extra_message="Double check CSRF token",
    )
    result = await asyncio.wait_for(detached, timeout=1.0)
    pool_semaphore.release()

    assert result == "resumed-ok"
    assert captured["task_id"] == "task-1"
    assert captured["worker_id"] == "w-1"
    assert len(captured["transcript"]) == 2
    assert captured["steers"] == [steer]
    assert mgr.get_queued_steers("task-1", "w-1") == ()
    assert mgr.get_worker("task-1", "w-1").status == "completed"  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# 3. Shared Browser Takeover
# ---------------------------------------------------------------------------


def test_shared_browser_profiles_tokens_takeover_and_launch_args(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLEARWING_SHARED_BROWSER", "0")
    disabled_cfg = SharedBrowserConfig.from_env(profile_root=tmp_path / "profiles")
    assert disabled_cfg.enabled is False
    with pytest.raises(SharedBrowserDisabledError):
        SharedBrowserManager(disabled_cfg).start_session("task-1")

    monkeypatch.setenv("CLEARWING_SHARED_BROWSER", "1")
    clock = FakeClock()
    cfg = SharedBrowserConfig.from_env(
        profile_root=tmp_path / "profiles",
        lock_timeout_seconds=900.0,
    )
    assert cfg.enabled is True
    mgr = SharedBrowserManager(cfg, clock=clock)

    # Path traversal rejected.
    with pytest.raises(ValueError):
        mgr.profile_dir("../escape")

    lease = mgr.start_session("task-42")
    assert lease.owner == "agent"
    assert len(lease.run_token) >= 32
    assert mgr.profile_dir("task-42") == (tmp_path / "profiles" / "task-42").resolve()
    assert mgr.profile_dir("task-42").is_dir()
    assert mgr.validate_token("task-42", lease.run_token) is True
    assert mgr.validate_token("task-42", "wrong-token") is False

    # Operator takeover blocks agent tools until hand_back or auto-expiry.
    op_lease = mgr.take_over("task-42")
    assert op_lease.owner == "operator"
    assert mgr.is_operator_controlling("task-42") is True
    with pytest.raises(BrowserTakeoverError):
        mgr.require_agent_control("task-42")

    # Hand back restores agent control.
    mgr.hand_back("task-42")
    assert mgr.is_operator_controlling("task-42") is False
    assert mgr.require_agent_control("task-42").owner == "agent"

    # Auto-expiry after lock_timeout_seconds (900s).
    mgr.take_over("task-42")
    clock.advance(899.0)
    assert mgr.is_operator_controlling("task-42") is True
    clock.advance(2.0)
    assert mgr.is_operator_controlling("task-42") is False
    assert mgr.require_agent_control("task-42").owner == "agent"

    # Hardened Chromium launch args: pipe CDP + SPKI pinning, no cert bypass or stealth flags.
    spki = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    args = mgr.build_launch_args(
        "task-42",
        proxy_url="http://127.0.0.1:8080",
        spki_pins=(spki,),
    )
    assert "--remote-debugging-pipe" in args
    assert f"--ignore-certificate-errors-spki-list={spki}" in args
    assert "--proxy-server=http://127.0.0.1:8080" in args
    assert all(not a.startswith("--remote-debugging-port") for a in args)
    assert "--ignore-certificate-errors" not in args

    for bad_flag in (
        "--ignore-certificate-errors",
        "--disable-blink-features=AutomationControlled",
        "--remote-debugging-port=9222",
    ):
        with pytest.raises(ValueError):
            mgr.build_launch_args("task-42", extra_args=(bad_flag,))

    # Stop revokes token immediately.
    assert mgr.stop_session("task-42") is True
    assert mgr.validate_token("task-42", lease.run_token) is False


# ---------------------------------------------------------------------------
# 4. Inbound ChatBridge & Outbound Filter
# ---------------------------------------------------------------------------


def test_filter_outbound_text_redaction_and_summary_mode() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    raw = (
        "Summary header\n"
        "```python\nprint('secret code')\n```\n"
        "    indented_code = 123\n"
        f"JWT: {jwt}\n"
        "Authorization: Bearer supersecretbearertoken123\n"
        "DB: postgres://admin:s3cr3tpass@db.internal:5432/app\n"
        "Run: curl -u alice:hunter2 https://example.com\n"
        "Cookie: sessionid=abc123; csrftoken=xyz789\n"
        "Login password=mySecretPassword123&next=/home\n"
        "Custom token: MY_CUSTOM_SECRET_999\n"
    )

    # share_text=False -> summary only, zero secret or body leakage.
    summary_only = filter_outbound_text(raw, share_text=False, extra_secrets=("MY_CUSTOM_SECRET_999",))
    assert "Summary only" in summary_only
    assert "secret code" not in summary_only
    assert "hunter2" not in summary_only
    assert "MY_CUSTOM_SECRET_999" not in summary_only

    # share_text=True -> code stripped, all secrets masked, truncated.
    filtered = filter_outbound_text(
        raw,
        share_text=True,
        extra_secrets=("MY_CUSTOM_SECRET_999",),
        max_chars=1500,
    )
    assert "print('secret code')" not in filtered
    assert "indented_code" not in filtered
    assert "[code block omitted]" in filtered
    for leaked in (
        jwt,
        "supersecretbearertoken123",
        "admin:s3cr3tpass",
        "alice:hunter2",
        "sessionid=abc123",
        "mySecretPassword123",
        "MY_CUSTOM_SECRET_999",
    ):
        assert leaked not in filtered
    assert "[REDACTED]" in filtered

    truncated = filter_outbound_text("a" * 200, share_text=True, max_chars=50)
    assert len(truncated) <= 50
    assert truncated.endswith("...")


def test_chatbridge_allowlists_commands_cursor_and_nonce_approvals(tmp_path: Path) -> None:
    clock = FakeClock()
    db_path = tmp_path / "chatbridge.db"
    store = ChatBridgeStore(db_path)

    actions: list[str] = []
    handlers = ChatBridgeHandlers(
        list_tasks=lambda: ("task-a", "task-b"),
        pause_task=lambda tid: f"paused:{tid}",
        resume_task=lambda tid: f"resumed:{tid}",
        get_findings=lambda tid: f"findings:{tid} password=topsecret",
        route_message=lambda tid, uid, msg: f"routed:{tid}:{uid}:{msg}",
        on_approval=lambda aid, tid, dec: actions.append(f"{aid}:{tid}:{dec}"),
    )

    bridge = ChatBridge(
        store,
        allowed_chats=("chat-1",),
        allowed_users=("user-1",),
        handlers=handlers,
        share_text=True,
        clock=clock,
    )

    # Default-deny: unauthorized chat gets one reply with its chat ID, then silent.
    r_unauth_1 = bridge.handle_update(
        InboundUpdate(1, "chat-bad", "user-9", "/help", clock.now)
    )
    assert r_unauth_1 is not None and "chat-bad" in r_unauth_1
    r_unauth_2 = bridge.handle_update(
        InboundUpdate(2, "chat-bad", "user-9", "/help", clock.now)
    )
    assert r_unauth_2 is None
    assert bridge.refused_chat_count() == 1

    # Duplicate update_id is dropped because cursor was already committed.
    assert (
        bridge.handle_update(InboundUpdate(2, "chat-1", "user-1", "/help", clock.now))
        is None
    )

    # Updates older than 2 minutes are dropped.
    assert (
        bridge.handle_update(InboundUpdate(3, "chat-1", "user-1", "/help", clock.now - 121.0))
        is None
    )
    assert store.get_cursor("default") == 3

    # Commands and persisted /task selection.
    assert "task-a" in (
        bridge.handle_update(InboundUpdate(4, "chat-1", "user-1", "/tasks", clock.now)) or ""
    )
    assert "Selected task: task-a" == bridge.handle_update(
        InboundUpdate(5, "chat-1", "user-1", "/task task-a", clock.now)
    )
    assert store.get_selected_task("chat-1") == "task-a"
    assert bridge.handle_update(
        InboundUpdate(6, "chat-1", "user-1", "/pause", clock.now)
    ) == "paused:task-a"
    assert bridge.handle_update(
        InboundUpdate(7, "chat-1", "user-1", "/resume", clock.now)
    ) == "resumed:task-a"
    findings_reply = bridge.handle_update(
        InboundUpdate(8, "chat-1", "user-1", "/findings", clock.now)
    )
    assert findings_reply is not None
    assert "topsecret" not in findings_reply
    assert "[REDACTED]" in findings_reply
    assert "chat_id=chat-1" in (
        bridge.handle_update(InboundUpdate(9, "chat-1", "user-1", "/whoami", clock.now)) or ""
    )
    assert "routed:task-a:user-1:check /admin" == bridge.handle_update(
        InboundUpdate(10, "chat-1", "user-1", "check /admin", clock.now)
    )

    # Remote approval: only sha256(nonce) is stored in SQLite, never raw nonce.
    nonce = bridge.create_approval("appr-1", "task-a", "chat-1", "user-1")
    with sqlite3.connect(str(db_path)) as raw_conn:
        rows = raw_conn.execute("SELECT nonce_sha256 FROM approval_nonces").fetchall()
    assert rows == [(hash_approval_nonce(nonce),)]
    assert nonce not in str(rows)

    # Single atomic spend succeeds once; replay fails.
    res1 = bridge.handle_approval_response(nonce, "approve", chat_id="chat-1", user_id="user-1")
    res2 = bridge.handle_approval_response(nonce, "approve", chat_id="chat-1", user_id="user-1")
    assert res1.accepted is True
    assert res2.accepted is False
    assert res2.reason == "expired_or_already_spent"
    assert actions == ["appr-1:task-a:approve"]

    # Expired approval (past 30m TTL) is rejected.
    nonce_exp = bridge.create_approval("appr-2", "task-a", "chat-1", "user-1")
    clock.advance(1801.0)
    res_exp = bridge.handle_approval_response(
        nonce_exp, "approve", chat_id="chat-1", user_id="user-1"
    )
    assert res_exp.accepted is False
    assert res_exp.reason == "expired_or_already_spent"

    # Late-answer authorization re-check rejects user revoked after approval was issued.
    nonce_revoked = bridge.create_approval("appr-3", "task-a", "chat-1", "user-1")
    bridge.revoke_user("user-1")
    res_rev = bridge.handle_approval_response(
        nonce_revoked, "approve", chat_id="chat-1", user_id="user-1"
    )
    assert res_rev.accepted is False
    assert res_rev.reason == "unauthorized"

    store.close()


# ---------------------------------------------------------------------------
# 5. Reliable Multi-Channel Notifier
# ---------------------------------------------------------------------------


def test_notification_filter_strict_write_and_lenient_read() -> None:
    # Strict validation rejects typos like "hgih".
    bad_filter = NotificationFilter(min_severity="hgih")
    with pytest.raises(ValueError, match="hgih"):
        bad_filter.validate_strict()

    # Overlap between include and exclude rejected on write.
    with pytest.raises(ValueError, match="overlap"):
        NotificationFilter(
            vulnclass_include=("sqli",),
            vulnclass_exclude=("SQLI",),
        ).validate_strict()

    # Lenient degradation on read: corrupted stored severity never drops critical findings!
    crit_event = NotificationEvent(
        event_id="e1",
        event_type="finding",
        severity="critical",
        task_id="t1",
        title="RCE in upload",
        body="Remote code execution confirmed",
        vulnclass="rce",
    )
    assert bad_filter.matches(crit_event) is True

    # Normal strict filtering works as expected.
    high_filter = NotificationFilter(
        min_severity="high",
        task_ids=("t1",),
        vulnclass_exclude=("info_leak",),
        on_status_change=False,
    )
    high_filter.validate_strict()
    assert high_filter.matches(crit_event) is True
    low_event = NotificationEvent(
        event_id="e2",
        event_type="finding",
        severity="low",
        task_id="t1",
        title="Minor header",
        body="Missing header",
    )
    assert high_filter.matches(low_event) is False
    status_event = NotificationEvent(
        event_id="e3",
        event_type="status_change",
        severity="info",
        task_id="t1",
        title="Task completed",
        body="Done",
    )
    assert high_filter.matches(status_event) is False


def test_notify_channels_and_ssrf_protection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CLEARWING_NOTIFY_ALLOW_LOCAL", raising=False)

    # Loopback, link-local, cloud metadata, and NAT64-wrapped metadata blocked by default.
    for blocked_url, ips in (
        ("http://127.0.0.1:8080/hook", ["127.0.0.1"]),
        ("http://169.254.169.254/latest/meta-data/", ["169.254.169.254"]),
        ("https://evil.test/hook", ["64:ff9b::169.254.169.254"]),
        ("https://local.test/hook", ["fe80::1"]),
    ):
        def _resolve(_host: str, _port: int, _ips: list[str] = ips) -> list[str]:
            return _ips

        with pytest.raises(TargetBlockedError):
            check_notify_ssrf(blocked_url, resolver=_resolve)

    # CLEARWING_NOTIFY_ALLOW_LOCAL=1 permits loopback but STILL blocks cloud metadata.
    monkeypatch.setenv("CLEARWING_NOTIFY_ALLOW_LOCAL", "1")
    local_res = check_notify_ssrf("http://127.0.0.1:9999/hook")
    assert local_res.pinned_ip == "127.0.0.1"
    with pytest.raises(TargetBlockedError):
        check_notify_ssrf("http://169.254.169.254/latest/meta-data/")

    # Cross-host redirects are refused.
    monkeypatch.delenv("CLEARWING_NOTIFY_ALLOW_LOCAL", raising=False)

    def public_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]
    with pytest.raises(TargetBlockedError, match="cross-host"):
        check_notify_redirect(
            "https://hooks.slack.com/services/a/b/c",
            "https://other-host.example.com/steal",
            resolver=public_resolver,
        )
    same_host = check_notify_redirect(
        "https://hooks.slack.com/services/a",
        "https://hooks.slack.com/services/b",
        resolver=public_resolver,
    )
    assert same_host.pinned_ip == "93.184.216.34"

    # All 7 stateless channel adapters build valid specs with Proxy=None and allow_redirects=False.
    event = NotificationEvent(
        event_id="ev-1",
        event_type="finding",
        severity="high",
        task_id="t-1",
        title="SQL Injection",
        body="Confirmed in /search",
    )
    channel_configs: dict[str, dict[str, Any]] = {
        "slack": {"url": "https://hooks.slack.com/services/T/B/X"},
        "telegram": {"url": "https://api.telegram.org/bot123/sendMessage", "chat_id": "12345"},
        "email": {"to": ["sec@example.com"]},
        "dingtalk": {"url": "https://oapi.dingtalk.com/robot/send"},
        "feishu": {"url": "https://open.feishu.cn/open-apis/bot/v2/hook/abc"},
        "wecom": {"url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send"},
        "webhook": {"url": "https://alerts.example.com/clearwing"},
    }
    assert set(SUPPORTED_CHANNELS) == set(channel_configs)
    for channel, cfg in channel_configs.items():
        spec = build_channel_delivery(channel, [event], cfg, resolver=public_resolver)
        assert spec.channel == channel
        assert spec.proxy is None
        assert spec.allow_redirects is False
        assert isinstance(spec.payload, dict)


def test_notification_engine_leases_backoff_rate_limit_digest_and_kill_switch(
    tmp_path: Path,
) -> None:
    clock = FakeClock()
    engine = NotificationEngine(tmp_path / "notify.db", clock=clock)

    ev1 = NotificationEvent("e1", "finding", "high", "t1", "Finding 1", "Body 1")
    ev2 = NotificationEvent("e2", "finding", "critical", "t1", "Finding 2", "Body 2")

    # 1. 3-attempt backoff (1s, 5s, 30s) and dead-lettering.
    did = engine.enqueue_event("webhook", ev1)
    assert engine.backoff_for_attempt(1) == 1.0
    assert engine.backoff_for_attempt(2) == 5.0
    assert engine.backoff_for_attempt(3) == 30.0

    def always_fail(_item: QueuedDelivery) -> None:
        raise RuntimeError("upstream 503")

    # Attempt 1 fails -> pending with +1s backoff.
    assert engine.process_due(always_fail) == 0
    d1 = engine.get_delivery(did)
    assert d1 is not None and d1.attempts == 1 and d1.status == "pending"
    assert d1.next_attempt_at == pytest.approx(clock.now + 1.0)

    # Not due yet at +0.5s.
    clock.advance(0.5)
    assert engine.acquire_leases("w1") == []

    # Attempt 2 fails at +1.0s -> pending with +5s backoff.
    clock.advance(0.6)
    assert engine.process_due(always_fail) == 0
    d2 = engine.get_delivery(did)
    assert d2 is not None and d2.attempts == 2 and d2.status == "pending"
    assert d2.next_attempt_at == pytest.approx(clock.now + 5.0)

    # Attempt 3 fails at +5.0s -> dead-lettered.
    clock.advance(5.1)
    assert engine.process_due(always_fail) == 0
    d3 = engine.get_delivery(did)
    assert d3 is not None and d3.attempts == 3 and d3.status == "dead"

    # 2. Expired lease recovery (180s lease).
    did_lease = engine.enqueue_event("slack", ev1)
    leased = engine.acquire_leases("worker-A")
    assert len(leased) == 1 and leased[0].delivery_id == did_lease
    assert engine.acquire_leases("worker-B") == []
    clock.advance(181.0)
    reclaimed = engine.acquire_leases("worker-B")
    assert len(reclaimed) == 1 and reclaimed[0].lease_owner == "worker-B"
    assert engine.mark_delivered(did_lease, "worker-B") is True

    # 3. Per-channel token bucket rate limiter (defers without failing).
    bucket = TokenBucket(capacity=1.0, refill_rate=0.5, clock=clock)
    assert bucket.try_acquire() is True
    assert bucket.try_acquire() is False
    assert bucket.time_until_available() == pytest.approx(2.0)

    engine.configure_rate_limit("telegram", capacity=1.0, refill_rate=0.5)
    d_rl_1 = engine.enqueue_event("telegram", ev1)
    d_rl_2 = engine.enqueue_event("telegram", ev2)
    sent: list[QueuedDelivery] = []
    assert engine.process_due(sent.append) == 1
    assert engine.get_delivery(d_rl_1).status == "delivered"  # type: ignore[union-attr]
    deferred = engine.get_delivery(d_rl_2)
    assert deferred is not None and deferred.status == "pending" and deferred.attempts == 0
    clock.advance(2.1)
    assert engine.process_due(sent.append) == 1
    assert engine.get_delivery(d_rl_2).status == "delivered"  # type: ignore[union-attr]

    # 4. Digest mode batching.
    engine.configure_digest("email", window_seconds=60.0)
    engine.enqueue_event("email", ev1)
    engine.enqueue_event("email", ev2)
    digest_sent: list[QueuedDelivery] = []
    assert engine.process_due(digest_sent.append) == 0
    clock.advance(61.0)
    assert engine.process_due(digest_sent.append) == 1
    assert len(digest_sent) == 1
    assert digest_sent[0].is_digest is True
    assert len(digest_sent[0].events) == 2

    # 5. Global kill switch stops all deliveries immediately.
    engine.set_kill_switch(True)
    assert engine.kill_switch is True
    engine.enqueue_event("slack", ev2)
    killed_sent: list[QueuedDelivery] = []
    assert engine.process_due(killed_sent.append) == 0
    assert killed_sent == []

    engine.close()
