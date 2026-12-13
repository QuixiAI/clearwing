from __future__ import annotations

import math
import os
import sqlite3
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TELEMETRY_ENV_VAR = "CLEARWING_CONTEXT_TELEMETRY"
_DISABLED_VALUES: frozenset[str] = frozenset({"0", "false", "off", "no"})

SECTION_NAMES: tuple[str, ...] = (
    "system_static",
    "system_dynamic",
    "tools",
    "messages_user",
    "messages_assistant",
    "messages_other",
)


def is_context_telemetry_enabled() -> bool:
    """Return True unless CLEARWING_CONTEXT_TELEMETRY is explicitly disabled."""
    raw = os.environ.get(TELEMETRY_ENV_VAR)
    if raw is None:
        return True
    return raw.strip().lower() not in _DISABLED_VALUES


@dataclass
class ContextSizingRow:
    session_id: str
    lane: str
    model: str
    system_static_bytes: int = 0
    system_dynamic_bytes: int = 0
    tool_count: int = 0
    tools_bytes: int = 0
    message_count: int = 0
    messages_user_bytes: int = 0
    messages_assistant_bytes: int = 0
    messages_other_bytes: int = 0
    tool_result_bytes: int = 0
    last_message_bytes: int = 0
    input_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    created_at: float = field(default_factory=time.time)


def _section_bytes(row: ContextSizingRow) -> dict[str, int]:
    return {
        "system_static": max(0, row.system_static_bytes),
        "system_dynamic": max(0, row.system_dynamic_bytes),
        "tools": max(0, row.tools_bytes),
        "messages_user": max(0, row.messages_user_bytes),
        "messages_assistant": max(0, row.messages_assistant_bytes),
        "messages_other": max(0, row.messages_other_bytes),
    }


def pro_rata_tokens(row: ContextSizingRow) -> dict[str, float]:
    """Distribute input_tokens across the 6 context sections proportionally by byte share."""
    sections = _section_bytes(row)
    total_bytes = sum(sections.values())
    if total_bytes <= 0 or row.input_tokens <= 0:
        return {name: 0.0 for name in SECTION_NAMES}
    tokens = float(row.input_tokens)
    return {name: tokens * (sections[name] / total_bytes) for name in SECTION_NAMES}


def _percentile(sorted_values: Sequence[int], q: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = (len(sorted_values) - 1) * q
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return float(sorted_values[low])
    weight = pos - low
    return float(sorted_values[low]) * (1.0 - weight) + float(sorted_values[high]) * weight


class ContextTelemetryStore:
    """Content-free SQLite store for LLM context sizing telemetry."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._conn = self._open_connection(db_path)
        self._init_schema()

    @property
    def enabled(self) -> bool:
        return is_context_telemetry_enabled()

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
                CREATE TABLE IF NOT EXISTS llm_context (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    lane TEXT NOT NULL,
                    model TEXT NOT NULL,
                    system_static_bytes INTEGER NOT NULL,
                    system_dynamic_bytes INTEGER NOT NULL,
                    tool_count INTEGER NOT NULL,
                    tools_bytes INTEGER NOT NULL,
                    message_count INTEGER NOT NULL,
                    messages_user_bytes INTEGER NOT NULL,
                    messages_assistant_bytes INTEGER NOT NULL,
                    messages_other_bytes INTEGER NOT NULL,
                    tool_result_bytes INTEGER NOT NULL,
                    last_message_bytes INTEGER NOT NULL,
                    input_tokens INTEGER NOT NULL,
                    cache_read_tokens INTEGER NOT NULL,
                    cache_write_tokens INTEGER NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_context_lane_model ON llm_context (lane, model)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record(self, row: ContextSizingRow) -> None:
        """Persist a content-free context sizing row if telemetry is enabled."""
        if not self.enabled:
            return
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO llm_context (
                    session_id,
                    lane,
                    model,
                    system_static_bytes,
                    system_dynamic_bytes,
                    tool_count,
                    tools_bytes,
                    message_count,
                    messages_user_bytes,
                    messages_assistant_bytes,
                    messages_other_bytes,
                    tool_result_bytes,
                    last_message_bytes,
                    input_tokens,
                    cache_read_tokens,
                    cache_write_tokens,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row.session_id,
                    row.lane,
                    row.model,
                    row.system_static_bytes,
                    row.system_dynamic_bytes,
                    row.tool_count,
                    row.tools_bytes,
                    row.message_count,
                    row.messages_user_bytes,
                    row.messages_assistant_bytes,
                    row.messages_other_bytes,
                    row.tool_result_bytes,
                    row.last_message_bytes,
                    row.input_tokens,
                    row.cache_read_tokens,
                    row.cache_write_tokens,
                    row.created_at,
                ),
            )
            self._conn.commit()

    def summarize(
        self,
        lane: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any]:
        """Compute latency-free context sizing statistics across recorded rows."""
        query = """
            SELECT system_static_bytes, system_dynamic_bytes, tools_bytes,
                   messages_user_bytes, messages_assistant_bytes, messages_other_bytes,
                   input_tokens, cache_read_tokens
            FROM llm_context
            WHERE (? IS NULL OR lane = ?)
              AND (? IS NULL OR model = ?)
        """

        with self._lock:
            rows = self._conn.execute(query, (lane, lane, model, model)).fetchall()

        count = len(rows)
        if count == 0:
            return {
                "count": 0,
                "p50_input_tokens": 0.0,
                "p90_input_tokens": 0.0,
                "p99_input_tokens": 0.0,
                "cache_read_ratio": 0.0,
                "average_section_shares": {name: 0.0 for name in SECTION_NAMES},
            }

        input_tokens_list = sorted(int(r[6]) for r in rows)
        total_input_tokens = sum(int(r[6]) for r in rows)
        total_cache_read = sum(int(r[7]) for r in rows)
        cache_read_ratio = (
            total_cache_read / total_input_tokens if total_input_tokens > 0 else 0.0
        )

        share_sums: dict[str, float] = {name: 0.0 for name in SECTION_NAMES}
        valid_share_rows = 0
        for r in rows:
            vals = (
                max(0, int(r[0])),
                max(0, int(r[1])),
                max(0, int(r[2])),
                max(0, int(r[3])),
                max(0, int(r[4])),
                max(0, int(r[5])),
            )
            row_total = sum(vals)
            if row_total <= 0:
                continue
            valid_share_rows += 1
            for name, val in zip(SECTION_NAMES, vals, strict=True):
                share_sums[name] += val / row_total

        avg_shares = {
            name: (share_sums[name] / valid_share_rows if valid_share_rows > 0 else 0.0)
            for name in SECTION_NAMES
        }

        return {
            "count": count,
            "p50_input_tokens": _percentile(input_tokens_list, 0.50),
            "p90_input_tokens": _percentile(input_tokens_list, 0.90),
            "p99_input_tokens": _percentile(input_tokens_list, 0.99),
            "cache_read_ratio": cache_read_ratio,
            "average_section_shares": avg_shares,
        }
