"""SQLite WAL activity outbox and non-blocking per-session SSE broadcaster."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS activity_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activity_session_event
    ON activity_events(session_id, event_id);

CREATE TABLE IF NOT EXISTS activity_outbox_retry (
    retry_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
"""


@dataclass(frozen=True)
class ActivityEvent:
    """Persisted activity event delivered over SSE with a monotonic event ID."""

    event_id: int
    session_id: str
    kind: str
    payload: dict[str, Any]
    created_at: float

    def format_sse(self) -> str:
        """Format this event in standard Server-Sent Events wire format."""
        serialized = json.dumps(self.payload, separators=(",", ":"), sort_keys=True)
        return f"id: {self.event_id}\nevent: {self.kind}\ndata: {serialized}\n\n"


class ActivityOutbox:
    """SQLite WAL event log with a transactional retry queue for failed writes."""

    def __init__(self, db_path: Path, max_attempts: int = 5) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.db_path = Path(db_path)
        self.max_attempts = max_attempts
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _insert_event_locked(
        self,
        session_id: str,
        kind: str,
        payload_json: str,
        created_at: float,
    ) -> int:
        cur = self._conn.execute(
            "INSERT INTO activity_events (session_id, kind, payload_json, created_at) "
            "VALUES (?, ?, ?, ?)",
            (session_id, kind, payload_json, created_at),
        )
        lastrowid = cur.lastrowid
        if lastrowid is None:
            raise RuntimeError("SQLite did not return a rowid for inserted activity event")
        return int(lastrowid)

    def append(
        self,
        session_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        created_at: float | None = None,
    ) -> ActivityEvent:
        """Persist an activity event and return it with its assigned monotonic ``event_id``."""
        ts = time.time() if created_at is None else created_at
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        with self._lock:
            try:
                with self._conn:
                    event_id = self._insert_event_locked(session_id, kind, payload_json, ts)
            except sqlite3.Error as exc:
                self._enqueue_retry_locked(session_id, kind, payload_json, ts, str(exc))
                raise
        return ActivityEvent(
            event_id=event_id,
            session_id=session_id,
            kind=kind,
            payload=dict(payload),
            created_at=ts,
        )

    def _enqueue_retry_locked(
        self,
        session_id: str,
        kind: str,
        payload_json: str,
        created_at: float,
        error: str,
    ) -> int:
        with self._conn:
            cur = self._conn.execute(
                "INSERT INTO activity_outbox_retry "
                "(session_id, kind, payload_json, created_at, attempts, last_error) "
                "VALUES (?, ?, ?, ?, 1, ?)",
                (session_id, kind, payload_json, created_at, error),
            )
            return int(cur.lastrowid or 0)

    def enqueue_retry(
        self,
        session_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        error: str = "",
        created_at: float | None = None,
    ) -> int:
        """Record a failed event write into the transactional retry queue."""
        ts = time.time() if created_at is None else created_at
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        with self._lock:
            return self._enqueue_retry_locked(session_id, kind, payload_json, ts, error)

    def drain_retries(self) -> list[ActivityEvent]:
        """Transactionally flush pending retries into ``activity_events``.

        Entries whose attempt count reaches ``max_attempts`` are dropped so the
        outbox never grows unboundedly on poison rows.
        """
        flushed: list[ActivityEvent] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT retry_id, session_id, kind, payload_json, created_at, attempts "
                "FROM activity_outbox_retry ORDER BY retry_id ASC"
            ).fetchall()

            for row in rows:
                retry_id = int(row["retry_id"])
                attempts = int(row["attempts"])
                if attempts >= self.max_attempts:
                    with self._conn:
                        self._conn.execute(
                            "DELETE FROM activity_outbox_retry WHERE retry_id = ?",
                            (retry_id,),
                        )
                    continue

                session_id = str(row["session_id"])
                kind = str(row["kind"])
                payload_json = str(row["payload_json"])
                created_at = float(row["created_at"])

                try:
                    payload = json.loads(payload_json)
                    if not isinstance(payload, dict):
                        raise ValueError("Payload must decode to a JSON object")
                    with self._conn:
                        event_id = self._insert_event_locked(
                            session_id, kind, payload_json, created_at
                        )
                        self._conn.execute(
                            "DELETE FROM activity_outbox_retry WHERE retry_id = ?",
                            (retry_id,),
                        )
                    flushed.append(
                        ActivityEvent(
                            event_id=event_id,
                            session_id=session_id,
                            kind=kind,
                            payload=payload,
                            created_at=created_at,
                        )
                    )
                except Exception as exc:
                    next_attempts = attempts + 1
                    with self._conn:
                        if next_attempts >= self.max_attempts:
                            self._conn.execute(
                                "DELETE FROM activity_outbox_retry WHERE retry_id = ?",
                                (retry_id,),
                            )
                        else:
                            self._conn.execute(
                                "UPDATE activity_outbox_retry "
                                "SET attempts = ?, last_error = ? WHERE retry_id = ?",
                                (next_attempts, str(exc), retry_id),
                            )
        return flushed

    def pending_retry_count(self) -> int:
        """Return the number of pending rows in the retry queue."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM activity_outbox_retry"
            ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def since(
        self,
        session_id: str,
        last_event_id: int = 0,
        *,
        limit: int = 500,
    ) -> list[ActivityEvent]:
        """Return persisted events for ``session_id`` with ``event_id > last_event_id``."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, session_id, kind, payload_json, created_at "
                "FROM activity_events "
                "WHERE session_id = ? AND event_id > ? "
                "ORDER BY event_id ASC LIMIT ?",
                (session_id, max(0, int(last_event_id)), max(1, int(limit))),
            ).fetchall()

        events: list[ActivityEvent] = []
        for row in rows:
            parsed = json.loads(str(row["payload_json"]))
            payload = parsed if isinstance(parsed, dict) else {"value": parsed}
            events.append(
                ActivityEvent(
                    event_id=int(row["event_id"]),
                    session_id=str(row["session_id"]),
                    kind=str(row["kind"]),
                    payload=payload,
                    created_at=float(row["created_at"]),
                )
            )
        return events


class SSEBroadcaster:
    """Per-session non-blocking SSE fan-out with slow-consumer eviction and catch-up."""

    def __init__(
        self,
        outbox: ActivityOutbox | None = None,
        *,
        max_queue_size: int = 64,
    ) -> None:
        if max_queue_size < 1:
            raise ValueError("max_queue_size must be >= 1")
        self._outbox = outbox
        self._max_queue_size = max_queue_size
        self._subscribers: dict[str, set[asyncio.Queue[ActivityEvent | None]]] = {}
        self._ephemeral_seq = 0
        self._evicted_count = 0

    @property
    def evicted_count(self) -> int:
        """Total number of slow consumers evicted rather than stalling publish."""
        return self._evicted_count

    def subscriber_count(self, session_id: str) -> int:
        """Return the number of active subscribers for ``session_id``."""
        return len(self._subscribers.get(session_id, set()))

    def register_queue(self, session_id: str) -> asyncio.Queue[ActivityEvent | None]:
        """Create and register a bounded subscriber queue for ``session_id``."""
        queue: asyncio.Queue[ActivityEvent | None] = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers.setdefault(session_id, set()).add(queue)
        return queue

    def unregister_queue(
        self,
        session_id: str,
        queue: asyncio.Queue[ActivityEvent | None],
    ) -> None:
        """Remove a subscriber queue from ``session_id``."""
        subs = self._subscribers.get(session_id)
        if subs is None:
            return
        subs.discard(queue)
        if not subs:
            self._subscribers.pop(session_id, None)

    def publish(
        self,
        session_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        created_at: float | None = None,
    ) -> ActivityEvent:
        """Persist (if outbox configured) and fan out an event without blocking.

        Any subscriber whose queue is full is dropped immediately so slow
        consumers never stall the engine; dropped clients reconnect with
        ``Last-Event-ID`` to catch up from SQLite.
        """
        if self._outbox is not None:
            event = self._outbox.append(session_id, kind, payload, created_at=created_at)
        else:
            self._ephemeral_seq += 1
            event = ActivityEvent(
                event_id=self._ephemeral_seq,
                session_id=session_id,
                kind=kind,
                payload=dict(payload),
                created_at=time.time() if created_at is None else created_at,
            )

        subs = self._subscribers.get(session_id)
        if not subs:
            return event

        evicted: list[asyncio.Queue[ActivityEvent | None]] = []
        for queue in list(subs):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                evicted.append(queue)

        for queue in evicted:
            subs.discard(queue)
            self._evicted_count += 1
            # Drain one slot and push None sentinel so any awaiting reader exits cleanly.
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

        if not subs:
            self._subscribers.pop(session_id, None)

        return event

    def close_session(self, session_id: str) -> None:
        """Signal all active subscribers for ``session_id`` to disconnect cleanly."""
        subs = self._subscribers.pop(session_id, set())
        for queue in subs:
            try:
                queue.put_nowait(None)
            except asyncio.QueueFull:
                try:
                    queue.get_nowait()
                    queue.put_nowait(None)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    pass

    async def subscribe(
        self,
        session_id: str,
        *,
        last_event_id: int = 0,
        once: bool = False,
        heartbeat_seconds: float | None = None,
    ) -> AsyncIterator[str]:
        """Yield SSE-formatted frames for ``session_id``, catching up from ``last_event_id``."""
        queue = self.register_queue(session_id)
        last_sent_id = max(0, int(last_event_id))
        try:
            if self._outbox is not None:
                backlog = self._outbox.since(session_id, last_sent_id)
                for event in backlog:
                    if event.event_id > last_sent_id:
                        last_sent_id = event.event_id
                        yield event.format_sse()

            if once:
                return

            while True:
                if heartbeat_seconds is not None and heartbeat_seconds > 0:
                    try:
                        event_or_none = await asyncio.wait_for(
                            queue.get(), timeout=heartbeat_seconds
                        )
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                else:
                    event_or_none = await queue.get()

                if event_or_none is None:
                    break
                if event_or_none.event_id <= last_sent_id:
                    continue
                last_sent_id = event_or_none.event_id
                yield event_or_none.format_sse()
        finally:
            self.unregister_queue(session_id, queue)


__all__ = [
    "ActivityEvent",
    "ActivityOutbox",
    "SSEBroadcaster",
]
