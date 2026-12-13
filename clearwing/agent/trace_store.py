"""Shared SQLite WAL store for cross-worker tool execution traces."""

from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkerTraceEntry:
    """Single recorded tool execution trace from a worker."""

    trace_id: str
    task_id: str
    worker_id: str
    intent_id: str
    tool_name: str
    summary: str
    output: str
    created_at: float


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class WorkerTraceStore:
    """SQLite WAL-backed shared worker trace store."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS worker_traces (
                    trace_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    output TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_worker_traces_task_time
                    ON worker_traces (task_id, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_worker_traces_task_worker_time
                    ON worker_traces (task_id, worker_id, created_at DESC);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> WorkerTraceEntry:
        return WorkerTraceEntry(
            trace_id=str(row["trace_id"]),
            task_id=str(row["task_id"]),
            worker_id=str(row["worker_id"]),
            intent_id=str(row["intent_id"]),
            tool_name=str(row["tool_name"]),
            summary=str(row["summary"]),
            output=str(row["output"]),
            created_at=float(row["created_at"]),
        )

    def record_trace(
        self,
        task_id: str,
        worker_id: str,
        intent_id: str,
        tool_name: str,
        summary: str,
        output: str,
        *,
        trace_id: str | None = None,
        created_at: float | None = None,
    ) -> WorkerTraceEntry:
        """Persist a new worker trace entry."""
        resolved_id = trace_id or f"trace-{uuid.uuid4().hex[:12]}"
        ts = time.time() if created_at is None else created_at
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO worker_traces (
                    trace_id, task_id, worker_id, intent_id,
                    tool_name, summary, output, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (resolved_id, task_id, worker_id, intent_id, tool_name, summary, output, ts),
            )
            self._conn.commit()
        return WorkerTraceEntry(
            trace_id=resolved_id,
            task_id=task_id,
            worker_id=worker_id,
            intent_id=intent_id,
            tool_name=tool_name,
            summary=summary,
            output=output,
            created_at=ts,
        )

    def list_worker_traces(
        self,
        task_id: str,
        worker_id: str | None = None,
        limit: int = 50,
    ) -> list[WorkerTraceEntry]:
        """List recent traces for ``task_id``, optionally filtered by ``worker_id``."""
        if limit <= 0:
            return []
        with self._lock:
            if worker_id is None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM worker_traces
                    WHERE task_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (task_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM worker_traces
                    WHERE task_id = ? AND worker_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (task_id, worker_id, limit),
                ).fetchall()
            return [self._row_to_entry(r) for r in rows]

    def get_worker_trace(self, trace_id: str) -> WorkerTraceEntry | None:
        """Fetch a single trace entry by ``trace_id``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM worker_traces WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_entry(row)

    def search_all_worker_traces(
        self,
        task_id: str,
        query: str,
        limit: int = 20,
    ) -> list[WorkerTraceEntry]:
        """Search all workers' traces within ``task_id`` by case-insensitive substring."""
        cleaned = query.strip()
        if not cleaned or limit <= 0:
            return []
        pattern = f"%{_escape_like(cleaned.lower())}%"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM worker_traces
                WHERE task_id = ?
                  AND (
                      LOWER(tool_name) LIKE ? ESCAPE '\\'
                      OR LOWER(summary) LIKE ? ESCAPE '\\'
                      OR LOWER(output) LIKE ? ESCAPE '\\'
                  )
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (task_id, pattern, pattern, pattern, limit),
            ).fetchall()
            return [self._row_to_entry(r) for r in rows]
