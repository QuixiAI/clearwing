from __future__ import annotations

import asyncio
import re
import sqlite3
import threading
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")

SAFETY_REFUSAL_MARKERS: tuple[str, ...] = (
    "cyber_policy",
    "content_policy_violation",
    "invalid_prompt",
    "content_filter",
    "refusal",
)

HARD_FAILURE_STATUS_CODES: frozenset[int] = frozenset({401, 402, 403, 404})
TRANSIENT_FAILURE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

_STATUS_CODE_PATTERN = re.compile(
    r"(?:http|status(?:\s*code)?)\s*[:=]?\s*([1-5]\d{2})\b",
    re.IGNORECASE,
)

_NETWORK_ERROR_TYPE_HINTS: tuple[str, ...] = (
    "connecttimeout",
    "readtimeout",
    "writetimeout",
    "pooltimeout",
    "servertimeout",
    "apitimeout",
    "apiconnection",
    "connectionerror",
    "clientconnector",
    "networkerror",
    "remoteprotocol",
    "proxyerror",
    "transporterror",
)

_NETWORK_TIMEOUT_MSG_HINTS: tuple[str, ...] = (
    "network",
    "connect",
    "socket",
    "read timeout",
    "write timeout",
    "upstream",
    "gateway",
    "ssl",
    "dns",
)


class NoAvailableLLMProfileError(RuntimeError):
    """Raised when no enabled, healthy, sufficiently sized LLM profile is available."""


@dataclass
class LLMProfile:
    profile_id: str
    model: str
    provider: str
    base_url: str | None = None
    api_key: str | None = None
    priority: int = 0
    context_window: int = 128_000
    enabled: bool = True


@dataclass
class BreakerState:
    profile_id: str
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    cooldown_step: int = 0
    last_error: str = ""


class CircuitBreakerRegistry:
    """SQLite-backed circuit breaker state store for LLM profiles."""

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        soft_trip_after: int = 3,
        cooldown_schedule: Sequence[float] = (60.0, 300.0, 1800.0),
    ) -> None:
        if soft_trip_after < 1:
            raise ValueError("soft_trip_after must be >= 1")
        if not cooldown_schedule:
            raise ValueError("cooldown_schedule must not be empty")
        self._db_path = db_path
        self._soft_trip_after = soft_trip_after
        self._cooldown_schedule = tuple(float(v) for v in cooldown_schedule)
        self._lock = threading.Lock()
        self._conn = self._open_connection(db_path)
        self._init_schema()

    @staticmethod
    def _open_connection(db_path: Path | None) -> sqlite3.Connection:
        if db_path is None or str(db_path) == ":memory:":
            conn = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS llm_circuit_breakers (
                    profile_id TEXT PRIMARY KEY,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    cooldown_until REAL NOT NULL DEFAULT 0.0,
                    cooldown_step INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT ''
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_state(self, profile_id: str) -> BreakerState:
        with self._lock:
            return self._get_state_unlocked(profile_id)

    def _get_state_unlocked(self, profile_id: str) -> BreakerState:
        row = self._conn.execute(
            """
            SELECT profile_id, consecutive_failures, cooldown_until, cooldown_step, last_error
            FROM llm_circuit_breakers
            WHERE profile_id = ?
            """,
            (profile_id,),
        ).fetchone()
        if row is None:
            return BreakerState(profile_id=profile_id)
        return BreakerState(
            profile_id=str(row[0]),
            consecutive_failures=int(row[1]),
            cooldown_until=float(row[2]),
            cooldown_step=int(row[3]),
            last_error=str(row[4]),
        )

    def _upsert_state_unlocked(self, state: BreakerState) -> None:
        self._conn.execute(
            """
            INSERT INTO llm_circuit_breakers (
                profile_id, consecutive_failures, cooldown_until, cooldown_step, last_error
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(profile_id) DO UPDATE SET
                consecutive_failures = excluded.consecutive_failures,
                cooldown_until = excluded.cooldown_until,
                cooldown_step = excluded.cooldown_step,
                last_error = excluded.last_error
            """,
            (
                state.profile_id,
                state.consecutive_failures,
                state.cooldown_until,
                state.cooldown_step,
                state.last_error,
            ),
        )
        self._conn.commit()

    def is_open(self, profile_id: str, now: float | None = None) -> bool:
        current_time = time.time() if now is None else now
        state = self.get_state(profile_id)
        return state.cooldown_until > current_time

    def record_success(self, profile_id: str) -> None:
        clean = BreakerState(
            profile_id=profile_id,
            consecutive_failures=0,
            cooldown_until=0.0,
            cooldown_step=0,
            last_error="",
        )
        with self._lock:
            self._upsert_state_unlocked(clean)

    def record_failure(
        self,
        profile_id: str,
        *,
        hard: bool,
        error: str = "",
        now: float | None = None,
    ) -> BreakerState:
        current_time = time.time() if now is None else now
        with self._lock:
            prev = self._get_state_unlocked(profile_id)
            failures = prev.consecutive_failures + 1
            should_trip = hard or failures >= self._soft_trip_after

            if should_trip:
                step_index = min(prev.cooldown_step, len(self._cooldown_schedule) - 1)
                cooldown_seconds = self._cooldown_schedule[step_index]
                cooldown_until = current_time + cooldown_seconds
                cooldown_step = min(prev.cooldown_step + 1, len(self._cooldown_schedule) - 1)
            else:
                cooldown_until = prev.cooldown_until
                cooldown_step = prev.cooldown_step

            updated = BreakerState(
                profile_id=profile_id,
                consecutive_failures=failures,
                cooldown_until=cooldown_until,
                cooldown_step=cooldown_step,
                last_error=error,
            )
            self._upsert_state_unlocked(updated)
            return updated


def _collect_error_text(exc: BaseException) -> str:
    parts: list[str] = [str(exc)]
    for attr in ("code", "body", "message"):
        val = getattr(exc, attr, None)
        if val is not None:
            parts.append(str(val))
    response = getattr(exc, "response", None)
    if response is not None:
        for attr in ("text", "reason"):
            val = getattr(response, attr, None)
            if isinstance(val, str):
                parts.append(val)
    return " ".join(parts).lower()


def _extract_status_code(exc: BaseException) -> int | None:
    for attr in ("status_code", "status"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    response = getattr(exc, "response", None)
    if response is not None:
        for attr in ("status_code", "status"):
            val = getattr(response, attr, None)
            if isinstance(val, int):
                return val
    match = _STATUS_CODE_PATTERN.search(str(exc))
    if match is not None:
        return int(match.group(1))
    return None


def _is_safety_refusal(error_text: str) -> bool:
    return any(marker in error_text for marker in SAFETY_REFUSAL_MARKERS)


def _is_network_error(exc: BaseException, error_text: str) -> bool:
    if isinstance(exc, ConnectionError):
        return True
    type_name = type(exc).__name__.lower()
    if any(hint in type_name for hint in _NETWORK_ERROR_TYPE_HINTS):
        return True
    if isinstance(exc, TimeoutError):
        return any(hint in error_text for hint in _NETWORK_TIMEOUT_MSG_HINTS)
    return False


def classify_llm_error(exc: BaseException) -> tuple[bool, bool, bool]:
    """Classify an LLM exception as (should_failover, is_hard_failure, is_health_neutral)."""
    if isinstance(exc, asyncio.CancelledError):
        return (False, False, False)

    error_text = _collect_error_text(exc)

    if _is_safety_refusal(error_text):
        return (True, False, True)

    status_code = _extract_status_code(exc)
    if status_code is not None:
        if status_code in HARD_FAILURE_STATUS_CODES:
            return (True, True, False)
        if status_code in TRANSIENT_FAILURE_STATUS_CODES or 500 <= status_code < 600:
            return (True, False, False)
        if 400 <= status_code < 500:
            return (False, False, False)

    if _is_network_error(exc, error_text):
        return (True, False, False)

    if isinstance(exc, TimeoutError):
        return (False, False, False)

    return (False, False, False)


def estimate_prompt_tokens(chars: int, max_tokens: int = 0) -> int:
    """Estimate total prompt + completion tokens from character count."""
    return int(max(0, chars) / 3.5) + max(0, max_tokens)


class LLMPool:
    """Priority-ordered LLM profile pool with circuit breakers and failover."""

    def __init__(
        self,
        profiles: Sequence[LLMProfile],
        registry: CircuitBreakerRegistry | None = None,
    ) -> None:
        self._profiles: tuple[LLMProfile, ...] = tuple(profiles)
        self._registry = registry if registry is not None else CircuitBreakerRegistry()
        self._rr_lock = threading.Lock()
        self._rr_counters: dict[int, int] = defaultdict(int)

    @property
    def registry(self) -> CircuitBreakerRegistry:
        return self._registry

    def select_candidates(
        self,
        estimated_tokens: int = 0,
        now: float | None = None,
    ) -> list[LLMProfile]:
        """Return eligible profiles ordered by priority DESC with round-robin ties."""
        grouped: dict[int, list[LLMProfile]] = defaultdict(list)
        for profile in self._profiles:
            if not profile.enabled:
                continue
            if profile.context_window < estimated_tokens:
                continue
            if self._registry.is_open(profile.profile_id, now=now):
                continue
            grouped[profile.priority].append(profile)

        ordered: list[LLMProfile] = []
        with self._rr_lock:
            for priority in sorted(grouped.keys(), reverse=True):
                group = grouped[priority]
                if len(group) == 1:
                    ordered.extend(group)
                    continue
                offset = self._rr_counters[priority] % len(group)
                self._rr_counters[priority] += 1
                ordered.extend(group[offset:])
                ordered.extend(group[:offset])
        return ordered

    async def execute(
        self,
        call_fn: Callable[[LLMProfile], Awaitable[T]],
        *,
        estimated_tokens: int = 0,
    ) -> T:
        """Execute an LLM call with automatic failover across eligible profiles."""
        candidates = self.select_candidates(estimated_tokens=estimated_tokens)
        if not candidates:
            raise NoAvailableLLMProfileError("No eligible LLM profiles available")

        last_exc: Exception | None = None
        for profile in candidates:
            try:
                result = await call_fn(profile)
            except Exception as exc:
                should_failover, is_hard, is_health_neutral = classify_llm_error(exc)
                if should_failover and not is_health_neutral:
                    self._registry.record_failure(
                        profile.profile_id,
                        hard=is_hard,
                        error=str(exc),
                    )
                if not should_failover:
                    raise
                last_exc = exc
                continue
            self._registry.record_success(profile.profile_id)
            return result

        assert last_exc is not None
        raise last_exc

    async def execute_stream(
        self,
        stream_fn: Callable[[LLMProfile], AsyncIterator[T]],
        *,
        estimated_tokens: int = 0,
    ) -> AsyncIterator[T]:
        """Stream from eligible profiles with safe-window pre-first-chunk failover."""
        candidates = self.select_candidates(estimated_tokens=estimated_tokens)
        if not candidates:
            raise NoAvailableLLMProfileError("No eligible LLM profiles available")

        last_exc: Exception | None = None
        for profile in candidates:
            yielded_any = False
            try:
                async for chunk in stream_fn(profile):
                    yielded_any = True
                    yield chunk
            except Exception as exc:
                should_failover, is_hard, is_health_neutral = classify_llm_error(exc)
                if should_failover and not is_health_neutral:
                    self._registry.record_failure(
                        profile.profile_id,
                        hard=is_hard,
                        error=str(exc),
                    )
                if yielded_any or not should_failover:
                    raise
                last_exc = exc
                continue
            self._registry.record_success(profile.profile_id)
            return

        assert last_exc is not None
        raise last_exc
