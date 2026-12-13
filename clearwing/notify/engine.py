"""Reliable SQLite WAL notification engine with leases, backoff, token bucket, and digests."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from clearwing.notify.filter import NotificationEvent

DEFAULT_LEASE_SECONDS = 180.0
DEFAULT_RETRY_DELAYS: tuple[float, ...] = (1.0, 5.0, 30.0)
DEFAULT_MAX_ATTEMPTS = 3


class TokenBucket:
    """Per-channel token bucket rate limiter."""

    def __init__(
        self,
        *,
        capacity: float,
        refill_rate: float,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if refill_rate <= 0:
            raise ValueError("refill_rate must be positive")
        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self._clock: Callable[[], float] = clock or time.time
        self._tokens = float(capacity)
        self._last_refill = self._clock()
        self._lock = threading.Lock()

    def _refill_locked(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0:
            self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_rate)
            self._last_refill = now

    def try_acquire(self, tokens: float = 1.0) -> bool:
        """Consume ``tokens`` if available; return True on success, False if rate-limited."""
        if tokens <= 0:
            raise ValueError("tokens must be positive")
        with self._lock:
            self._refill_locked(self._clock())
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False

    def time_until_available(self, tokens: float = 1.0) -> float:
        """Return seconds until ``tokens`` will be available (0.0 if available now)."""
        with self._lock:
            self._refill_locked(self._clock())
            if self._tokens >= tokens:
                return 0.0
            deficit = tokens - self._tokens
            return deficit / self.refill_rate


@dataclass(frozen=True)
class QueuedDelivery:
    """Single delivery item (individual event or digest batch) in the SQLite queue."""

    delivery_id: str
    channel: str
    events: tuple[dict[str, Any], ...]
    status: str
    attempts: int
    max_attempts: int
    next_attempt_at: float
    lease_owner: str | None
    lease_expires_at: float | None
    last_error: str | None
    is_digest: bool
    created_at: float
    updated_at: float


DeliverySender = Callable[[QueuedDelivery], None]


class NotificationEngine:
    """SQLite WAL lease-based notification delivery engine."""

    def __init__(
        self,
        db_path: Path,
        *,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
        retry_delays: tuple[float, ...] = DEFAULT_RETRY_DELAYS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if not retry_delays:
            raise ValueError("retry_delays must be non-empty")

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lease_seconds = lease_seconds
        self.retry_delays = tuple(retry_delays)
        self.max_attempts = max_attempts
        self._clock: Callable[[], float] = clock or time.time

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

        self._kill_switch = False
        self._rate_limiters: dict[str, TokenBucket] = {}
        self._digest_windows: dict[str, float] = {}

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS notification_queue (
                    delivery_id TEXT PRIMARY KEY,
                    channel TEXT NOT NULL,
                    events_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL,
                    next_attempt_at REAL NOT NULL,
                    lease_owner TEXT,
                    lease_expires_at REAL,
                    last_error TEXT,
                    is_digest INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_notify_queue_due
                    ON notification_queue (status, next_attempt_at);

                CREATE INDEX IF NOT EXISTS idx_notify_queue_lease
                    ON notification_queue (status, lease_expires_at);

                CREATE TABLE IF NOT EXISTS digest_buffer (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    window_expires_at REAL NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_digest_buffer_channel
                    ON digest_buffer (channel, window_expires_at);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @property
    def kill_switch(self) -> bool:
        """Whether the global delivery kill switch is currently active."""
        return self._kill_switch

    def set_kill_switch(self, enabled: bool) -> None:
        """Enable or disable the global notification delivery kill switch."""
        self._kill_switch = bool(enabled)

    def configure_rate_limit(
        self,
        channel: str,
        *,
        capacity: float,
        refill_rate: float,
    ) -> TokenBucket:
        """Configure a per-channel token bucket rate limiter."""
        bucket = TokenBucket(capacity=capacity, refill_rate=refill_rate, clock=self._clock)
        self._rate_limiters[channel] = bucket
        return bucket

    def configure_digest(self, channel: str, *, window_seconds: float) -> None:
        """Enable digest batching for ``channel`` with the given accumulation window."""
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._digest_windows[channel] = window_seconds

    def backoff_for_attempt(self, attempt_number: int) -> float:
        """Return the configured retry backoff delay for a 1-based failed attempt number."""
        idx = max(0, min(attempt_number - 1, len(self.retry_delays) - 1))
        return self.retry_delays[idx]

    @staticmethod
    def _row_to_delivery(row: sqlite3.Row) -> QueuedDelivery:
        raw_events = json.loads(str(row["events_json"]))
        return QueuedDelivery(
            delivery_id=str(row["delivery_id"]),
            channel=str(row["channel"]),
            events=tuple(raw_events),
            status=str(row["status"]),
            attempts=int(row["attempts"]),
            max_attempts=int(row["max_attempts"]),
            next_attempt_at=float(row["next_attempt_at"]),
            lease_owner=str(row["lease_owner"]) if row["lease_owner"] is not None else None,
            lease_expires_at=(
                float(row["lease_expires_at"]) if row["lease_expires_at"] is not None else None
            ),
            last_error=str(row["last_error"]) if row["last_error"] is not None else None,
            is_digest=bool(row["is_digest"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    def enqueue_event(
        self,
        channel: str,
        event: NotificationEvent,
        *,
        digest: bool | None = None,
        delivery_id: str | None = None,
    ) -> str:
        """Enqueue a notification event, buffering it if digest mode is enabled for the channel."""
        now = self._clock()
        event_dict = asdict(event)
        use_digest = (channel in self._digest_windows) if digest is None else digest

        if use_digest:
            window = self._digest_windows.get(channel, 60.0)
            with self._lock:
                existing = self._conn.execute(
                    "SELECT MIN(window_expires_at) AS min_exp FROM digest_buffer WHERE channel = ?",
                    (channel,),
                ).fetchone()
                expires_at = (
                    float(existing["min_exp"])
                    if existing is not None and existing["min_exp"] is not None
                    else now + window
                )
                self._conn.execute(
                    """
                    INSERT INTO digest_buffer (channel, event_json, window_expires_at, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (channel, json.dumps(event_dict), expires_at, now),
                )
                self._conn.commit()
            return f"digest-buffered:{channel}"

        resolved_id = delivery_id or f"deliv-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO notification_queue (
                    delivery_id, channel, events_json, status, attempts, max_attempts,
                    next_attempt_at, lease_owner, lease_expires_at, last_error,
                    is_digest, created_at, updated_at
                ) VALUES (?, ?, ?, 'pending', 0, ?, ?, NULL, NULL, NULL, 0, ?, ?)
                """,
                (
                    resolved_id,
                    channel,
                    json.dumps([event_dict]),
                    self.max_attempts,
                    now,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return resolved_id

    def flush_due_digests(self, *, force: bool = False) -> list[str]:
        """Materialize due digest buffers into batched queue deliveries."""
        now = self._clock()
        created_ids: list[str] = []
        with self._lock:
            if force:
                channels = [
                    str(r["channel"])
                    for r in self._conn.execute(
                        "SELECT DISTINCT channel FROM digest_buffer"
                    ).fetchall()
                ]
            else:
                channels = [
                    str(r["channel"])
                    for r in self._conn.execute(
                        """
                        SELECT DISTINCT channel FROM digest_buffer
                        WHERE window_expires_at <= ?
                        """,
                        (now,),
                    ).fetchall()
                ]

            for channel in channels:
                rows = self._conn.execute(
                    "SELECT id, event_json FROM digest_buffer WHERE channel = ? ORDER BY id ASC",
                    (channel,),
                ).fetchall()
                if not rows:
                    continue
                events = [json.loads(str(r["event_json"])) for r in rows]
                ids_to_delete = [int(r["id"]) for r in rows]
                delivery_id = f"digest-{uuid.uuid4().hex[:12]}"
                self._conn.execute(
                    """
                    INSERT INTO notification_queue (
                        delivery_id, channel, events_json, status, attempts, max_attempts,
                        next_attempt_at, lease_owner, lease_expires_at, last_error,
                        is_digest, created_at, updated_at
                    ) VALUES (?, ?, ?, 'pending', 0, ?, ?, NULL, NULL, NULL, 1, ?, ?)
                    """,
                    (
                        delivery_id,
                        channel,
                        json.dumps(events),
                        self.max_attempts,
                        now,
                        now,
                        now,
                    ),
                )
                placeholders = ",".join("?" for _ in ids_to_delete)
                self._conn.execute(
                    f"DELETE FROM digest_buffer WHERE id IN ({placeholders})",  # noqa: S608
                    ids_to_delete,
                )
                created_ids.append(delivery_id)
            self._conn.commit()
        return created_ids

    def get_delivery(self, delivery_id: str) -> QueuedDelivery | None:
        """Fetch a single queued delivery by ID."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM notification_queue WHERE delivery_id = ?",
                (delivery_id,),
            ).fetchone()
            return self._row_to_delivery(row) if row is not None else None

    def acquire_leases(
        self,
        worker_id: str,
        *,
        limit: int = 10,
    ) -> list[QueuedDelivery]:
        """Atomically lease due pending items or expired leases for ``worker_id``."""
        now = self._clock()
        lease_until = now + self.lease_seconds
        leased: list[QueuedDelivery] = []

        with self._lock:
            candidates = self._conn.execute(
                """
                SELECT delivery_id FROM notification_queue
                WHERE (status = 'pending' AND next_attempt_at <= ?)
                   OR (status = 'leased' AND lease_expires_at <= ?)
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT ?
                """,
                (now, now, limit),
            ).fetchall()

            for cand in candidates:
                delivery_id = str(cand["delivery_id"])
                cursor = self._conn.execute(
                    """
                    UPDATE notification_queue
                    SET status = 'leased',
                        lease_owner = ?,
                        lease_expires_at = ?,
                        updated_at = ?
                    WHERE delivery_id = ?
                      AND (
                          (status = 'pending' AND next_attempt_at <= ?)
                          OR (status = 'leased' AND lease_expires_at <= ?)
                      )
                    """,
                    (worker_id, lease_until, now, delivery_id, now, now),
                )
                if cursor.rowcount == 1:
                    row = self._conn.execute(
                        "SELECT * FROM notification_queue WHERE delivery_id = ?",
                        (delivery_id,),
                    ).fetchone()
                    if row is not None:
                        leased.append(self._row_to_delivery(row))
            self._conn.commit()
        return leased

    def mark_delivered(self, delivery_id: str, worker_id: str) -> bool:
        """Mark a leased delivery as successfully delivered."""
        now = self._clock()
        with self._lock:
            cursor = self._conn.execute(
                """
                UPDATE notification_queue
                SET status = 'delivered',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE delivery_id = ? AND status = 'leased' AND lease_owner = ?
                """,
                (now, delivery_id, worker_id),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def defer_rate_limited(
        self,
        delivery_id: str,
        worker_id: str,
        delay_seconds: float,
    ) -> bool:
        """Release a leased delivery back to pending without counting a failed attempt."""
        now = self._clock()
        next_at = now + max(0.0, delay_seconds)
        with self._lock:
            cursor = self._conn.execute(
                """
                UPDATE notification_queue
                SET status = 'pending',
                    next_attempt_at = ?,
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE delivery_id = ? AND status = 'leased' AND lease_owner = ?
                """,
                (next_at, now, delivery_id, worker_id),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def mark_failed(
        self,
        delivery_id: str,
        worker_id: str,
        error: str,
    ) -> QueuedDelivery:
        """Record a delivery failure, applying backoff or dead-lettering after max_attempts."""
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM notification_queue WHERE delivery_id = ?",
                (delivery_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown delivery_id: {delivery_id!r}")

            attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            delay = self.backoff_for_attempt(attempts)
            new_status = "dead" if attempts >= max_attempts else "pending"
            next_at = now + delay

            self._conn.execute(
                """
                UPDATE notification_queue
                SET status = ?,
                    attempts = ?,
                    next_attempt_at = ?,
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    last_error = ?,
                    updated_at = ?
                WHERE delivery_id = ? AND status = 'leased' AND lease_owner = ?
                """,
                (new_status, attempts, next_at, error, now, delivery_id, worker_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM notification_queue WHERE delivery_id = ?",
                (delivery_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_delivery(updated)

    def process_due(
        self,
        sender: DeliverySender,
        *,
        worker_id: str = "notify-worker-1",
        limit: int = 20,
    ) -> int:
        """Flush due digests and process due deliveries, respecting kill switch and rate limits.

        Returns the number of deliveries successfully sent.
        """
        if self._kill_switch:
            return 0

        self.flush_due_digests()
        leased = self.acquire_leases(worker_id, limit=limit)
        delivered_count = 0

        for item in leased:
            if self._kill_switch:
                self.defer_rate_limited(item.delivery_id, worker_id, 0.0)
                break

            bucket = self._rate_limiters.get(item.channel)
            if bucket is not None and not bucket.try_acquire(1.0):
                wait_for = bucket.time_until_available(1.0)
                self.defer_rate_limited(item.delivery_id, worker_id, wait_for)
                continue

            try:
                sender(item)
            except Exception as exc:
                self.mark_failed(item.delivery_id, worker_id, str(exc))
            else:
                self.mark_delivered(item.delivery_id, worker_id)
                delivered_count += 1

        return delivered_count
