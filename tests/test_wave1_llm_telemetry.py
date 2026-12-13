from __future__ import annotations

import asyncio
import hashlib
import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from clearwing.llm.cache_affinity import (
    AffinityPolicy,
    AffinityTracker,
    resolve_cache_affinity,
)
from clearwing.llm.pool import (
    SAFETY_REFUSAL_MARKERS,
    CircuitBreakerRegistry,
    LLMPool,
    LLMProfile,
    NoAvailableLLMProfileError,
    classify_llm_error,
    estimate_prompt_tokens,
)
from clearwing.observability.context_telemetry import (
    ContextSizingRow,
    ContextTelemetryStore,
    is_context_telemetry_enabled,
    pro_rata_tokens,
)


class _HTTPStatusError(Exception):
    def __init__(self, status_code: int, message: str = "") -> None:
        super().__init__(message or f"HTTP {status_code}")
        self.status_code = status_code


class _ConnectTimeoutError(TimeoutError):
    pass


# ---------------------------------------------------------------------------
# clearwing/llm/pool.py
# ---------------------------------------------------------------------------


def test_circuit_breaker_hard_and_soft_thresholds_and_escalation(tmp_path: Path) -> None:
    db_path = tmp_path / "breakers.sqlite"
    registry = CircuitBreakerRegistry(db_path=db_path)

    # Hard failure opens immediately with step 0 cooldown (60s).
    s1 = registry.record_failure("p-hard", hard=True, error="401 unauthorized", now=1000.0)
    assert s1.consecutive_failures == 1
    assert s1.cooldown_until == pytest.approx(1060.0)
    assert registry.is_open("p-hard", now=1059.0) is True
    assert registry.is_open("p-hard", now=1060.0) is False

    # Next hard failure escalates to 300s, then 1800s, then caps at 1800s.
    s2 = registry.record_failure("p-hard", hard=True, error="403 forbidden", now=2000.0)
    assert s2.cooldown_until == pytest.approx(2300.0)
    s3 = registry.record_failure("p-hard", hard=True, error="404 not found", now=3000.0)
    assert s3.cooldown_until == pytest.approx(4800.0)
    s4 = registry.record_failure("p-hard", hard=True, error="402 payment", now=5000.0)
    assert s4.cooldown_until == pytest.approx(6800.0)

    # Persistence across instances + WAL mode verification.
    reopened = CircuitBreakerRegistry(db_path=db_path)
    assert reopened.is_open("p-hard", now=6000.0) is True
    reopened.record_success("p-hard")
    assert reopened.is_open("p-hard", now=6000.0) is False
    reset_state = reopened.get_state("p-hard")
    assert reset_state.consecutive_failures == 0
    assert reset_state.cooldown_step == 0
    assert reset_state.last_error == ""

    # Soft failures stay closed until 3rd consecutive failure.
    reopened.record_failure("p-soft", hard=False, error="503", now=100.0)
    assert reopened.is_open("p-soft", now=100.0) is False
    reopened.record_failure("p-soft", hard=False, error="503", now=101.0)
    assert reopened.is_open("p-soft", now=101.0) is False
    s_trip = reopened.record_failure("p-soft", hard=False, error="429", now=102.0)
    assert s_trip.consecutive_failures == 3
    assert s_trip.cooldown_until == pytest.approx(162.0)
    assert reopened.is_open("p-soft", now=150.0) is True

    # Confirm SQLite table exists.
    conn = sqlite3.connect(str(db_path))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"
    conn.close()
    registry.close()
    reopened.close()


def test_classify_llm_error_matrix() -> None:
    assert classify_llm_error(asyncio.CancelledError()) == (False, False, False)
    assert classify_llm_error(TimeoutError("task cancelled")) == (False, False, False)
    assert classify_llm_error(TimeoutError("upstream read timeout")) == (True, False, False)
    assert classify_llm_error(_ConnectTimeoutError("timed out")) == (True, False, False)
    assert classify_llm_error(ConnectionResetError("peer reset")) == (True, False, False)

    for marker in SAFETY_REFUSAL_MARKERS:
        exc = _HTTPStatusError(400, f"request rejected: {marker}")
        assert classify_llm_error(exc) == (True, False, True)

    for code in (401, 402, 403, 404):
        assert classify_llm_error(_HTTPStatusError(code)) == (True, True, False)

    for code in (429, 500, 502, 503, 504):
        assert classify_llm_error(_HTTPStatusError(code)) == (True, False, False)

    assert classify_llm_error(_HTTPStatusError(400, "malformed json")) == (False, False, False)
    assert classify_llm_error(ValueError("bad argument")) == (False, False, False)


def test_estimate_prompt_tokens() -> None:
    assert estimate_prompt_tokens(350, max_tokens=100) == 200
    assert estimate_prompt_tokens(0, max_tokens=0) == 0
    assert estimate_prompt_tokens(700) == 200


def test_pool_select_candidates_priority_round_robin_and_filters() -> None:
    registry = CircuitBreakerRegistry()
    registry.record_failure("open-p", hard=True, now=1000.0)

    profiles = [
        LLMProfile("low", "m-low", "openai", priority=1, context_window=200_000),
        LLMProfile("high-a", "m-a", "openai", priority=10, context_window=128_000),
        LLMProfile("high-b", "m-b", "openai", priority=10, context_window=128_000),
        LLMProfile("small-ctx", "m-s", "openai", priority=20, context_window=8_000),
        LLMProfile("disabled", "m-d", "openai", priority=30, enabled=False),
        LLMProfile("open-p", "m-o", "openai", priority=30, context_window=200_000),
    ]
    pool = LLMPool(profiles, registry=registry)

    first = [p.profile_id for p in pool.select_candidates(estimated_tokens=16_000, now=1010.0)]
    second = [p.profile_id for p in pool.select_candidates(estimated_tokens=16_000, now=1010.0)]
    third = [p.profile_id for p in pool.select_candidates(estimated_tokens=16_000, now=1010.0)]

    assert first == ["high-a", "high-b", "low"]
    assert second == ["high-b", "high-a", "low"]
    assert third == ["high-a", "high-b", "low"]


@pytest.mark.asyncio
async def test_pool_execute_failover_and_health_neutral_safety_refusal() -> None:
    registry = CircuitBreakerRegistry()
    profiles = [
        LLMProfile("p1", "m1", "openai", priority=10),
        LLMProfile("p2", "m2", "anthropic", priority=5),
    ]
    pool = LLMPool(profiles, registry=registry)

    # Safety refusal on p1 fails over to p2 WITHOUT recording a breaker failure on p1.
    seen: list[str] = []

    async def safety_call(profile: LLMProfile) -> str:
        seen.append(profile.profile_id)
        if profile.profile_id == "p1":
            raise _HTTPStatusError(400, "blocked by cyber_policy")
        return "ok-from-p2"

    assert await pool.execute(safety_call) == "ok-from-p2"
    assert seen == ["p1", "p2"]
    assert registry.get_state("p1").consecutive_failures == 0
    assert registry.is_open("p1") is False

    # Hard 401 on p1 trips breaker and fails over to p2.
    async def hard_fail_call(profile: LLMProfile) -> str:
        if profile.profile_id == "p1":
            raise _HTTPStatusError(401, "invalid key")
        return "recovered"

    assert await pool.execute(hard_fail_call) == "recovered"
    assert registry.is_open("p1") is True

    # Non-failover 400 raises immediately without trying fallback.
    pool2 = LLMPool(profiles, registry=CircuitBreakerRegistry())
    tried: list[str] = []

    async def bad_request_call(profile: LLMProfile) -> str:
        tried.append(profile.profile_id)
        raise _HTTPStatusError(400, "invalid schema")

    with pytest.raises(_HTTPStatusError):
        await pool2.execute(bad_request_call)
    assert tried == ["p1"]


@pytest.mark.asyncio
async def test_pool_execute_stream_safe_window_failover() -> None:
    registry = CircuitBreakerRegistry()
    profiles = [
        LLMProfile("p1", "m1", "openai", priority=10),
        LLMProfile("p2", "m2", "openai", priority=5),
    ]
    pool = LLMPool(profiles, registry=registry)

    # Failure BEFORE first chunk -> safely fails over to p2.
    async def fail_before_chunk(profile: LLMProfile) -> AsyncIterator[str]:
        if profile.profile_id == "p1":
            raise _HTTPStatusError(503, "overloaded")
        yield "hello "
        yield "world"

    chunks: list[str] = []
    async for chunk in pool.execute_stream(fail_before_chunk):
        chunks.append(chunk)
    assert chunks == ["hello ", "world"]
    assert registry.get_state("p1").consecutive_failures == 1

    # Failure AFTER first chunk -> propagates error without failing over or replaying.
    attempted: list[str] = []

    async def fail_mid_stream(profile: LLMProfile) -> AsyncIterator[str]:
        attempted.append(profile.profile_id)
        yield "partial"
        raise _HTTPStatusError(502, "stream interrupted")

    received: list[str] = []
    with pytest.raises(_HTTPStatusError):
        async for chunk in pool.execute_stream(fail_mid_stream):
            received.append(chunk)
    assert received == ["partial"]
    assert attempted == ["p1"]


@pytest.mark.asyncio
async def test_pool_no_available_profiles_raises() -> None:
    pool = LLMPool([LLMProfile("p1", "m1", "openai", enabled=False)])
    with pytest.raises(NoAvailableLLMProfileError):
        await pool.execute(lambda p: asyncio.sleep(0))
    with pytest.raises(NoAvailableLLMProfileError):
        async for _ in pool.execute_stream(lambda p: _empty_stream()):
            pass


async def _empty_stream() -> AsyncIterator[str]:
    if False:
        yield ""


# ---------------------------------------------------------------------------
# clearwing/llm/cache_affinity.py
# ---------------------------------------------------------------------------


def test_resolve_cache_affinity_exact_matching_and_security() -> None:
    or_policy = resolve_cache_affinity("https://openrouter.ai/api/v1", "openai")
    assert or_policy.header_name == "x-session-id"
    assert or_policy.body_cache_key_field == "prompt_cache_key"
    assert or_policy.supports_410_rotation is False

    fw_policy = resolve_cache_affinity("https://api.fireworks.ai/inference/v1", "openai")
    assert fw_policy.header_name == "x-session-affinity"
    assert fw_policy.body_cache_key_field is None
    assert fw_policy.supports_410_rotation is True

    oai_policy = resolve_cache_affinity("https://api.openai.com/v1", "openai")
    assert oai_policy.header_name is None
    assert oai_policy.body_cache_key_field == "prompt_cache_key"

    anth_policy = resolve_cache_affinity("https://api.anthropic.com/v1", "anthropic")
    assert anth_policy.header_name is None
    assert anth_policy.body_cache_key_field is None

    # Non-HTTPS, spoofed host, or mismatched path prefix are rejected.
    for bad_url in (
        "http://openrouter.ai/api/v1",
        "https://openrouter.ai.attacker.example/api/v1",
        "https://evil-openrouter.ai/api/v1",
        "https://api.fireworks.ai/admin/v1",
        "https://unknown.example.com/v1",
    ):
        policy = resolve_cache_affinity(bad_url, "openai")
        assert policy == AffinityPolicy(None, None, False)

    # Sensitive headers are blocked case-insensitively.
    for forbidden in ("Authorization", "x-api-key", "HOST", "Content-Length"):
        with pytest.raises(ValueError, match="forbidden"):
            resolve_cache_affinity("https://openrouter.ai/api/v1", custom_header=forbidden)
        with pytest.raises(ValueError, match="forbidden"):
            AffinityPolicy(header_name=forbidden, body_cache_key_field=None)


def test_affinity_tracker_routing_rotation_lru_and_ttl() -> None:
    tracker = AffinityTracker(max_entries=2, idle_ttl_seconds=100.0)
    session_id = "sess-alpha"
    expected_key = hashlib.sha256(session_id.encode("utf-8")).hexdigest()

    h1, b1 = tracker.build_headers_and_body_fields(
        session_id,
        "https://openrouter.ai/api/v1",
        now=1000.0,
    )
    assert "x-session-id" in h1
    assert b1 == {"prompt_cache_key": expected_key}

    # Repeated call preserves both routing ID and prompt_cache_key.
    h2, b2 = tracker.build_headers_and_body_fields(
        session_id,
        "https://openrouter.ai/api/v1",
        now=1010.0,
    )
    assert h2 == h1
    assert b2 == b1

    # 410 rotation changes ONLY routing ID, keeping prompt_cache_key intact.
    rotated = tracker.rotate_on_expired_binding(session_id, now=1020.0)
    assert rotated != h1["x-session-id"]
    h3, b3 = tracker.build_headers_and_body_fields(
        session_id,
        "https://openrouter.ai/api/v1",
        now=1025.0,
    )
    assert h3["x-session-id"] == rotated
    assert b3["prompt_cache_key"] == expected_key

    # LRU eviction with max_entries=2.
    tracker.build_headers_and_body_fields("sess-beta", "https://api.openai.com/v1", now=1030.0)
    tracker.build_headers_and_body_fields("sess-gamma", "https://api.openai.com/v1", now=1040.0)
    assert len(tracker) == 2

    # sess-alpha was evicted; rebuilding generates a fresh routing ID.
    h4, b4 = tracker.build_headers_and_body_fields(
        session_id,
        "https://openrouter.ai/api/v1",
        now=1050.0,
    )
    assert h4["x-session-id"] != rotated
    assert b4["prompt_cache_key"] == expected_key

    # Idle TTL eviction after > 100s.
    h5, _ = tracker.build_headers_and_body_fields(
        session_id,
        "https://openrouter.ai/api/v1",
        now=1200.0,
    )
    assert h5["x-session-id"] != h4["x-session-id"]


# ---------------------------------------------------------------------------
# clearwing/observability/context_telemetry.py
# ---------------------------------------------------------------------------


def test_pro_rata_tokens_distribution() -> None:
    row = ContextSizingRow(
        session_id="s1",
        lane="hunt",
        model="claude-sonnet",
        system_static_bytes=200,
        system_dynamic_bytes=100,
        tools_bytes=300,
        messages_user_bytes=150,
        messages_assistant_bytes=200,
        messages_other_bytes=50,
        input_tokens=1000,
    )
    dist = pro_rata_tokens(row)
    assert dist == pytest.approx(
        {
            "system_static": 200.0,
            "system_dynamic": 100.0,
            "tools": 300.0,
            "messages_user": 150.0,
            "messages_assistant": 200.0,
            "messages_other": 50.0,
        }
    )
    assert sum(dist.values()) == pytest.approx(1000.0)

    empty = ContextSizingRow(session_id="s2", lane="hunt", model="m", input_tokens=500)
    assert all(v == 0.0 for v in pro_rata_tokens(empty).values())


def test_context_telemetry_store_env_flag_and_summarize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLEARWING_CONTEXT_TELEMETRY", raising=False)
    assert is_context_telemetry_enabled() is True

    db_path = tmp_path / "telemetry.sqlite"
    store = ContextTelemetryStore(db_path=db_path)

    empty_summary = store.summarize()
    assert empty_summary["count"] == 0
    assert empty_summary["p50_input_tokens"] == 0.0
    assert empty_summary["cache_read_ratio"] == 0.0

    # Record rows across two lanes and models.
    for idx, tokens in enumerate((100, 200, 300, 400, 1000), start=1):
        store.record(
            ContextSizingRow(
                session_id=f"s-{idx}",
                lane="hunt",
                model="gpt-5",
                system_static_bytes=500,
                system_dynamic_bytes=0,
                tool_count=4,
                tools_bytes=250,
                message_count=2,
                messages_user_bytes=250,
                messages_assistant_bytes=0,
                messages_other_bytes=0,
                tool_result_bytes=100,
                last_message_bytes=250,
                input_tokens=tokens,
                cache_read_tokens=tokens // 2,
                cache_write_tokens=10,
            )
        )

    store.record(
        ContextSizingRow(
            session_id="s-other",
            lane="triage",
            model="claude-sonnet",
            system_static_bytes=100,
            messages_user_bytes=100,
            input_tokens=5000,
            cache_read_tokens=0,
        )
    )

    # Disabled env flags suppress writes.
    for val in ("0", "false", "off", "no", "FALSE"):
        monkeypatch.setenv("CLEARWING_CONTEXT_TELEMETRY", val)
        assert is_context_telemetry_enabled() is False
        store.record(
            ContextSizingRow(
                session_id="ignored",
                lane="hunt",
                model="gpt-5",
                input_tokens=99999,
            )
        )
    monkeypatch.delenv("CLEARWING_CONTEXT_TELEMETRY", raising=False)

    # Reopen from disk to confirm SQLite persistence.
    reopened = ContextTelemetryStore(db_path=db_path)
    hunt_summary = reopened.summarize(lane="hunt", model="gpt-5")
    assert hunt_summary["count"] == 5
    assert hunt_summary["p50_input_tokens"] == pytest.approx(300.0)
    assert hunt_summary["p90_input_tokens"] == pytest.approx(760.0)
    assert hunt_summary["p99_input_tokens"] == pytest.approx(976.0)
    assert hunt_summary["cache_read_ratio"] == pytest.approx(0.5)
    assert hunt_summary["average_section_shares"] == pytest.approx(
        {
            "system_static": 0.5,
            "system_dynamic": 0.0,
            "tools": 0.25,
            "messages_user": 0.25,
            "messages_assistant": 0.0,
            "messages_other": 0.0,
        }
    )

    all_summary = reopened.summarize()
    assert all_summary["count"] == 6

    store.close()
    reopened.close()
