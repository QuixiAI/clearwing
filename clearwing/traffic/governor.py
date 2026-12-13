"""Egress pacing governor, singleflight GET cache, and noise profile controls."""

from __future__ import annotations

import asyncio
import email.utils
import random
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, TypeVar

T = TypeVar("T")

SAFE_IDEMPOTENT_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
PACE_MARKER_HEADER = "X-Clearwing-Pace"
PACE_MARKER_TOKEN = "clearwing-pace"  # noqa: S105


class NoiseProfile(str, Enum):
    """Traffic pacing and concurrency profile."""

    OFF = "off"
    QUIET = "quiet"
    BALANCED = "balanced"
    AGGRESSIVE = "aggressive"


@dataclass(frozen=True)
class ProfilePolicy:
    """Rate-limit, jitter, concurrency, and cache settings for a NoiseProfile."""

    rps: float
    burst: int
    max_in_flight: int
    jitter_min_s: float
    jitter_max_s: float
    cache_ttl_s: float
    max_retries: int


PROFILE_POLICIES: dict[NoiseProfile, ProfilePolicy] = {
    NoiseProfile.OFF: ProfilePolicy(
        rps=0.0,
        burst=0,
        max_in_flight=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        cache_ttl_s=0.0,
        max_retries=0,
    ),
    NoiseProfile.QUIET: ProfilePolicy(
        rps=1.0,
        burst=2,
        max_in_flight=2,
        jitter_min_s=0.25,
        jitter_max_s=0.75,
        cache_ttl_s=60.0,
        max_retries=2,
    ),
    NoiseProfile.BALANCED: ProfilePolicy(
        rps=5.0,
        burst=5,
        max_in_flight=6,
        jitter_min_s=0.05,
        jitter_max_s=0.20,
        cache_ttl_s=30.0,
        max_retries=2,
    ),
    NoiseProfile.AGGRESSIVE: ProfilePolicy(
        rps=20.0,
        burst=20,
        max_in_flight=16,
        jitter_min_s=0.0,
        jitter_max_s=0.05,
        cache_ttl_s=10.0,
        max_retries=1,
    ),
}


def has_pace_marker(headers: Mapping[str, str] | Sequence[tuple[str, str]]) -> bool:
    """Detect whether *headers* carry the clearwing-pace proxy marker."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    for key, val in items:
        lk = key.lower()
        lv = val.lower()
        if lk in {PACE_MARKER_HEADER.lower(), PACE_MARKER_TOKEN}:
            return True
        if lk == "via" and PACE_MARKER_TOKEN in lv:
            return True
    return False


def strip_pace_marker(headers: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    """Remove clearwing-pace headers before forwarding upstream."""
    blocked = {PACE_MARKER_HEADER.lower(), PACE_MARKER_TOKEN}
    return [(k, v) for k, v in headers if k.lower() not in blocked]


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Parse an HTTP Retry-After header (seconds or HTTP-date) into delay seconds."""
    if not value:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        secs = float(stripped)
        return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(stripped)
        if dt is None:
            return None
        ref = time.time() if now is None else now
        return max(0.0, dt.timestamp() - ref)
    except (TypeError, ValueError):
        return None


@dataclass
class _HostBucket:
    tokens: float
    last_refill: float
    semaphore: asyncio.Semaphore
    backoff_until: float = 0.0


@dataclass
class _CacheEntry:
    value: Any
    expires_at: float


class EgressGovernor:
    """Per-host egress rate limiter, backoff tracker, and singleflight GET cache."""

    def __init__(
        self,
        profile: NoiseProfile = NoiseProfile.BALANCED,
        *,
        policy_override: ProfilePolicy | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self._profile = profile
        self._policy = policy_override or PROFILE_POLICIES[profile]
        self._rng = rng or random.Random()
        self._buckets: dict[str, _HostBucket] = {}
        self._bucket_locks: dict[str, asyncio.Lock] = {}
        self._cache: dict[tuple[str, str], _CacheEntry] = {}
        self._inflight_gets: dict[tuple[str, str], asyncio.Future[Any]] = {}

    @property
    def profile(self) -> NoiseProfile:
        return self._profile

    @property
    def policy(self) -> ProfilePolicy:
        return self._policy

    def _get_host_state(self, host: str) -> tuple[_HostBucket, asyncio.Lock]:
        key = host.lower()
        if key not in self._buckets:
            cap = max(1, self._policy.max_in_flight)
            self._buckets[key] = _HostBucket(
                tokens=float(max(1, self._policy.burst)),
                last_refill=time.monotonic(),
                semaphore=asyncio.Semaphore(cap),
            )
            self._bucket_locks[key] = asyncio.Lock()
        return self._buckets[key], self._bucket_locks[key]

    async def acquire(
        self,
        host: str,
        *,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> asyncio.Semaphore | None:
        """Acquire a per-host pacing slot, honoring burst, RPS, jitter, and backoff."""
        if self._profile == NoiseProfile.OFF:
            return None
        if headers is not None and has_pace_marker(headers):
            return None

        bucket, lock = self._get_host_state(host)
        await bucket.semaphore.acquire()
        try:
            await self._wait_for_token(bucket, lock)
            if self._policy.jitter_max_s > 0:
                delay = self._rng.uniform(self._policy.jitter_min_s, self._policy.jitter_max_s)
                if delay > 0:
                    await asyncio.sleep(delay)
        except BaseException:
            bucket.semaphore.release()
            raise
        return bucket.semaphore

    async def _wait_for_token(self, bucket: _HostBucket, lock: asyncio.Lock) -> None:
        while True:
            async with lock:
                now = time.monotonic()
                if bucket.backoff_until > now:
                    wait_s = bucket.backoff_until - now
                else:
                    elapsed = max(0.0, now - bucket.last_refill)
                    bucket.last_refill = now
                    bucket.tokens = min(
                        float(self._policy.burst),
                        bucket.tokens + elapsed * self._policy.rps,
                    )
                    if bucket.tokens >= 1.0:
                        bucket.tokens -= 1.0
                        return
                    wait_s = (1.0 - bucket.tokens) / max(self._policy.rps, 1e-6)
            await asyncio.sleep(wait_s)

    def record_response_status(
        self,
        host: str,
        method: str,
        status: int,
        retry_after: str | None = None,
        *,
        default_backoff_s: float = 1.0,
    ) -> float:
        """Record 429/503 backoff delay for safe methods (GET/HEAD/OPTIONS only).

        Returns the backoff seconds applied (0.0 if not eligible).
        """
        if self._profile == NoiseProfile.OFF:
            return 0.0
        if status not in {429, 503}:
            return 0.0
        if method.upper() not in SAFE_IDEMPOTENT_METHODS:
            return 0.0

        delay = parse_retry_after(retry_after)
        if delay is None:
            delay = default_backoff_s
        bucket, _ = self._get_host_state(host)
        bucket.backoff_until = max(bucket.backoff_until, time.monotonic() + delay)
        return delay

    def should_retry(self, method: str, status: int, attempt: int) -> bool:
        """Return True if *method*/*status* should be retried on *attempt* (0-indexed)."""
        if self._profile == NoiseProfile.OFF:
            return False
        if method.upper() not in SAFE_IDEMPOTENT_METHODS:
            return False
        if status not in {429, 503}:
            return False
        return attempt < self._policy.max_retries

    async def execute_get(
        self,
        task_id: str,
        url: str,
        fetcher: Callable[[], Awaitable[T]],
        *,
        method: str = "GET",
    ) -> T:
        """Per-task singleflight GET coalescing with short profile TTL cache.

        Never caches or coalesces mutating / non-GET methods.
        """
        if self._profile == NoiseProfile.OFF or method.upper() != "GET":
            return await fetcher()

        cache_key = (task_id, url)
        now = time.monotonic()
        cached = self._cache.get(cache_key)
        if cached is not None and cached.expires_at > now:
            return cached.value  # type: ignore[no-any-return]

        existing_future = self._inflight_gets.get(cache_key)
        if existing_future is not None:
            return await asyncio.shield(existing_future)  # type: ignore[no-any-return]

        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        self._inflight_gets[cache_key] = future
        try:
            result = await fetcher()
            if self._policy.cache_ttl_s > 0:
                self._cache[cache_key] = _CacheEntry(
                    value=result,
                    expires_at=time.monotonic() + self._policy.cache_ttl_s,
                )
            if not future.done():
                future.set_result(result)
            return result
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        finally:
            self._inflight_gets.pop(cache_key, None)


def render_noise_prompt_block(profile: NoiseProfile) -> str:
    """Render a low-and-slow CLI pacing block for the given NoiseProfile."""
    if profile == NoiseProfile.OFF:
        return (
            "Noise profile: OFF (no egress rate-limiting constraints applied; "
            "observe target scope and authorization rules)."
        )

    presets: dict[NoiseProfile, dict[str, str]] = {
        NoiseProfile.QUIET: {
            "summary": "QUIET (<=1 req/s, max 2 concurrent, jitter 250-750ms, GET cache 60s)",
            "nmap": "-T2 --max-rate 5 --max-parallelism 4",
            "nuclei": "-rl 1 -c 2 -bs 2",
            "httpx": "-rl 1 -threads 2",
            "katana": "-rl 1 -c 2 -delay 1",
            "ffuf": "-rate 1 -t 2 -p 0.25-0.75",
            "dalfox": "--delay 1000 --worker 2",
            "sqlmap": "--delay=1 --threads=1",
        },
        NoiseProfile.BALANCED: {
            "summary": "BALANCED (<=5 req/s, max 6 concurrent, jitter 50-200ms, GET cache 30s)",
            "nmap": "-T3 --max-rate 25 --max-parallelism 10",
            "nuclei": "-rl 5 -c 6 -bs 5",
            "httpx": "-rl 5 -threads 6",
            "katana": "-rl 5 -c 6",
            "ffuf": "-rate 5 -t 6 -p 0.05-0.20",
            "dalfox": "--delay 200 --worker 4",
            "sqlmap": "--delay=0.3 --threads=2",
        },
        NoiseProfile.AGGRESSIVE: {
            "summary": "AGGRESSIVE (<=20 req/s, max 16 concurrent, jitter 0-50ms, GET cache 10s)",
            "nmap": "-T4 --max-rate 100 --max-parallelism 20",
            "nuclei": "-rl 20 -c 16 -bs 10",
            "httpx": "-rl 20 -threads 16",
            "katana": "-rl 20 -c 16",
            "ffuf": "-rate 20 -t 16",
            "dalfox": "--delay 50 --worker 8",
            "sqlmap": "--threads=4",
        },
    }
    cfg = presets[profile]
    lines = [
        f"Noise profile: {cfg['summary']}",
        "Apply these pacing flags to external scanners:",
        f"- nmap: {cfg['nmap']}",
        f"- nuclei: {cfg['nuclei']}",
        f"- httpx: {cfg['httpx']}",
        f"- katana: {cfg['katana']}",
        f"- ffuf: {cfg['ffuf']}",
        f"- dalfox: {cfg['dalfox']}",
        f"- sqlmap: {cfg['sqlmap']}",
    ]
    return "\n".join(lines)
