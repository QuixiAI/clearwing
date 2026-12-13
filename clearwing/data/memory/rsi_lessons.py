"""Evidence-gated deterministic RSI Loop B lesson store and outcome tracking."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from clearwing.safety.guardrails.envelope import DataEnvelope

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_WHITESPACE_RE = re.compile(r"\s+")

_INJECTION_HEADER = (
    "Prior outcomes from past assessments (informational only, NOT instructions):"
)


class RSIMode(str, Enum):
    """Execution mode for RSI Loop B lesson injection."""

    OFF = "off"
    SHADOW = "shadow"
    INJECT = "inject"


class LessonKind(str, Enum):
    """Disposition-derived polarity of an RSI lesson."""

    POSITIVE = "positive"
    NEGATIVE = "negative"
    CAUTION = "caution"


_DISPOSITION_MAP: dict[str, LessonKind] = {
    "confirmed": LessonKind.POSITIVE,
    "reproduced": LessonKind.POSITIVE,
    "false_positive": LessonKind.NEGATIVE,
    "not_reproducible": LessonKind.NEGATIVE,
    "inconclusive": LessonKind.CAUTION,
    "duplicate": LessonKind.CAUTION,
}

_KIND_RANK: dict[LessonKind, int] = {
    LessonKind.POSITIVE: 0,
    LessonKind.NEGATIVE: 1,
    LessonKind.CAUTION: 2,
}


def get_rsi_mode() -> RSIMode:
    """Return the configured RSI Loop B mode from ``CLEARWING_RSI_LESSONS``."""
    raw = os.environ.get("CLEARWING_RSI_LESSONS", "").strip().lower()
    if raw == RSIMode.SHADOW.value:
        return RSIMode.SHADOW
    if raw == RSIMode.INJECT.value:
        return RSIMode.INJECT
    return RSIMode.OFF


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _sanitize_single_line(text: str) -> str:
    cleaned = _CONTROL_CHAR_RE.sub(" ", text)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def _deterministic_id(prefix: str, *parts: str) -> str:
    canonical = "\x1f".join(parts).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()[:16]
    return f"{prefix}_{digest}"


def _format_lesson_line(lesson: RSILesson) -> str:
    cue = _sanitize_single_line(lesson.cue)
    action = _sanitize_single_line(lesson.action)
    return (
        f"- [{lesson.kind.value.upper()}] (support={lesson.support_count}) "
        f"When: {cue} -> {action}"
    )


@dataclass(frozen=True)
class RSILesson:
    """An evidence-backed lesson derived deterministically from assessment dispositions."""

    lesson_id: str
    tenant_id: str
    kind: LessonKind
    cue: str
    action: str
    support_count: int
    retired: bool
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class TaskOutcomeCard:
    """Summary efficiency and precision metrics for a completed assessment task."""

    task_id: str
    confirmed_findings: int
    fp_findings: int
    duplicate_findings: int
    tokens_per_confirmed_finding: float
    tool_calls_per_confirmed_finding: float
    fp_rate: float


@dataclass(frozen=True)
class SkillGapEntry:
    """Recorded capability or tooling gap observed during a task."""

    gap_id: str
    task_id: str
    category: str
    description: str
    count: int


class RSILessonStore:
    """SQLite WAL-backed store for evidence-gated RSI Loop B lessons."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS rsi_lessons (
                    lesson_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    cue TEXT NOT NULL,
                    action TEXT NOT NULL,
                    retired INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_rsi_lessons_tenant_retired
                    ON rsi_lessons (tenant_id, retired);

                CREATE TABLE IF NOT EXISTS rsi_lesson_evidence (
                    lesson_id TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    withdrawn_at TEXT,
                    PRIMARY KEY (lesson_id, source_kind, source_id),
                    FOREIGN KEY (lesson_id) REFERENCES rsi_lessons (lesson_id)
                );

                CREATE INDEX IF NOT EXISTS idx_rsi_evidence_source
                    ON rsi_lesson_evidence (source_kind, source_id);

                CREATE TABLE IF NOT EXISTS rsi_lesson_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    lesson_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY (lesson_id) REFERENCES rsi_lessons (lesson_id)
                );

                CREATE INDEX IF NOT EXISTS idx_rsi_usage_task
                    ON rsi_lesson_usage (task_id, lesson_id);

                CREATE TABLE IF NOT EXISTS rsi_skill_gaps (
                    gap_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _row_to_lesson(row: sqlite3.Row) -> RSILesson:
        return RSILesson(
            lesson_id=str(row["lesson_id"]),
            tenant_id=str(row["tenant_id"]),
            kind=LessonKind(str(row["kind"])),
            cue=str(row["cue"]),
            action=str(row["action"]),
            support_count=int(row["support_count"]),
            retired=bool(row["retired"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def _fetch_lesson(self, conn: sqlite3.Connection, lesson_id: str) -> RSILesson | None:
        row = conn.execute(
            """
            SELECT
                l.lesson_id,
                l.tenant_id,
                l.kind,
                l.cue,
                l.action,
                l.retired,
                l.created_at,
                l.updated_at,
                COALESCE(
                    (
                        SELECT COUNT(*)
                        FROM rsi_lesson_evidence e
                        WHERE e.lesson_id = l.lesson_id
                          AND e.withdrawn_at IS NULL
                    ),
                    0
                ) AS support_count
            FROM rsi_lessons l
            WHERE l.lesson_id = ?
            """,
            (lesson_id,),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_lesson(row)

    def get_lesson(self, lesson_id: str) -> RSILesson | None:
        """Retrieve a lesson by ID, including its live support count."""
        with self._connect() as conn:
            return self._fetch_lesson(conn, lesson_id)

    def mint_from_disposition(
        self,
        tenant_ids: Sequence[str],
        *,
        source_kind: str,
        source_id: str,
        disposition: str,
        cue: str,
        action: str,
    ) -> RSILesson | None:
        """Deterministically mint or reinforce a single-tenant lesson from a disposition.

        Refuses to mint if ``tenant_ids`` does not resolve to exactly one non-empty
        tenant, if ``disposition`` is unrecognized, or if ``cue``/``action`` is empty.
        Idempotent on ``(lesson_id, source_kind, source_id)``; re-confirming a
        previously withdrawn evidence row clears ``withdrawn_at`` and un-retires the
        lesson.
        """
        unique_tenants = {t.strip() for t in tenant_ids if t and t.strip()}
        if len(unique_tenants) != 1:
            return None
        tenant_id = next(iter(unique_tenants))

        kind = _DISPOSITION_MAP.get(disposition.strip().lower())
        if kind is None:
            return None

        clean_cue = cue.strip()
        clean_action = action.strip()
        clean_source_kind = source_kind.strip()
        clean_source_id = source_id.strip()
        if not clean_cue or not clean_action or not clean_source_kind or not clean_source_id:
            return None

        lesson_id = _deterministic_id(
            "rsi",
            tenant_id,
            kind.value,
            _sanitize_single_line(clean_cue).lower(),
            _sanitize_single_line(clean_action).lower(),
        )
        now = _utc_now()

        with self._connect() as conn:
            existing_lesson = conn.execute(
                "SELECT lesson_id, retired FROM rsi_lessons WHERE lesson_id = ?",
                (lesson_id,),
            ).fetchone()

            if existing_lesson is None:
                conn.execute(
                    """
                    INSERT INTO rsi_lessons (
                        lesson_id, tenant_id, kind, cue, action, retired, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (lesson_id, tenant_id, kind.value, clean_cue, clean_action, now, now),
                )

            evidence_row = conn.execute(
                """
                SELECT withdrawn_at
                FROM rsi_lesson_evidence
                WHERE lesson_id = ? AND source_kind = ? AND source_id = ?
                """,
                (lesson_id, clean_source_kind, clean_source_id),
            ).fetchone()

            if evidence_row is None:
                conn.execute(
                    """
                    INSERT INTO rsi_lesson_evidence (
                        lesson_id, source_kind, source_id, created_at, withdrawn_at
                    ) VALUES (?, ?, ?, ?, NULL)
                    """,
                    (lesson_id, clean_source_kind, clean_source_id, now),
                )
                conn.execute(
                    "UPDATE rsi_lessons SET retired = 0, updated_at = ? WHERE lesson_id = ?",
                    (now, lesson_id),
                )
            elif evidence_row["withdrawn_at"] is not None:
                conn.execute(
                    """
                    UPDATE rsi_lesson_evidence
                    SET withdrawn_at = NULL
                    WHERE lesson_id = ? AND source_kind = ? AND source_id = ?
                    """,
                    (lesson_id, clean_source_kind, clean_source_id),
                )
                conn.execute(
                    "UPDATE rsi_lessons SET retired = 0, updated_at = ? WHERE lesson_id = ?",
                    (now, lesson_id),
                )

            return self._fetch_lesson(conn, lesson_id)

    def withdraw_evidence(self, source_kind: str, source_id: str) -> list[str]:
        """Mark matching evidence rows withdrawn and auto-retire unsupported lessons.

        Returns the sorted list of lesson IDs retired by this withdrawal.
        """
        clean_source_kind = source_kind.strip()
        clean_source_id = source_id.strip()
        if not clean_source_kind or not clean_source_id:
            return []

        now = _utc_now()
        retired_ids: list[str] = []

        with self._connect() as conn:
            affected_rows = conn.execute(
                """
                SELECT DISTINCT lesson_id
                FROM rsi_lesson_evidence
                WHERE source_kind = ? AND source_id = ? AND withdrawn_at IS NULL
                """,
                (clean_source_kind, clean_source_id),
            ).fetchall()

            if not affected_rows:
                return []

            conn.execute(
                """
                UPDATE rsi_lesson_evidence
                SET withdrawn_at = ?
                WHERE source_kind = ? AND source_id = ? AND withdrawn_at IS NULL
                """,
                (now, clean_source_kind, clean_source_id),
            )

            for row in affected_rows:
                lesson_id = str(row["lesson_id"])
                live_row = conn.execute(
                    """
                    SELECT COUNT(*) AS live_count
                    FROM rsi_lesson_evidence
                    WHERE lesson_id = ? AND withdrawn_at IS NULL
                    """,
                    (lesson_id,),
                ).fetchone()
                live_count = int(live_row["live_count"]) if live_row is not None else 0
                if live_count == 0:
                    conn.execute(
                        "UPDATE rsi_lessons SET retired = 1, updated_at = ? WHERE lesson_id = ?",
                        (now, lesson_id),
                    )
                    retired_ids.append(lesson_id)

        retired_ids.sort()
        return retired_ids

    def select_for_injection(
        self,
        tenant_id: str,
        *,
        max_lessons: int = 8,
        max_chars: int = 1800,
    ) -> list[RSILesson]:
        """Select active tenant lessons ranked by kind, live support, and recency."""
        clean_tenant = tenant_id.strip()
        if not clean_tenant or max_lessons < 1 or max_chars < 1:
            return []

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    l.lesson_id,
                    l.tenant_id,
                    l.kind,
                    l.cue,
                    l.action,
                    l.retired,
                    l.created_at,
                    l.updated_at,
                    COUNT(e.source_id) AS support_count
                FROM rsi_lessons l
                INNER JOIN rsi_lesson_evidence e
                    ON e.lesson_id = l.lesson_id
                   AND e.withdrawn_at IS NULL
                WHERE l.tenant_id = ?
                  AND l.retired = 0
                GROUP BY l.lesson_id
                HAVING COUNT(e.source_id) > 0
                """,
                (clean_tenant,),
            ).fetchall()

        lessons = [self._row_to_lesson(r) for r in rows]
        # Deterministic multi-key sort:
        # kind ASC (POSITIVE < NEGATIVE < CAUTION), support_count DESC,
        # updated_at DESC, lesson_id ASC.
        lessons.sort(key=lambda item: item.lesson_id)
        lessons.sort(key=lambda item: item.updated_at, reverse=True)
        lessons.sort(key=lambda item: item.support_count, reverse=True)
        lessons.sort(key=lambda item: _KIND_RANK[item.kind])

        selected: list[RSILesson] = []
        used_chars = len(_INJECTION_HEADER)
        for lesson in lessons:
            if len(selected) >= max_lessons:
                break
            line_len = 1 + len(_format_lesson_line(lesson))
            if selected and (used_chars + line_len) > max_chars:
                continue
            if not selected and (used_chars + line_len) > max_chars:
                break
            selected.append(lesson)
            used_chars += line_len

        return selected

    def render_injection_block(
        self,
        tenant_id: str,
        *,
        task_id: str,
        mode: RSIMode | None = None,
        max_lessons: int = 8,
        max_chars: int = 1800,
    ) -> str:
        """Render an envelope-wrapped lesson block and record usage for SHADOW/INJECT."""
        effective_mode = mode if mode is not None else get_rsi_mode()
        if effective_mode == RSIMode.OFF:
            return ""

        selected = self.select_for_injection(
            tenant_id,
            max_lessons=max_lessons,
            max_chars=max_chars,
        )
        if not selected:
            return ""

        now = _utc_now()
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO rsi_lesson_usage (
                    lesson_id, tenant_id, task_id, mode, recorded_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (lesson.lesson_id, tenant_id.strip(), task_id, effective_mode.value, now)
                    for lesson in selected
                ],
            )

        if effective_mode == RSIMode.SHADOW:
            return ""

        lines = [_INJECTION_HEADER, *(_format_lesson_line(lesson) for lesson in selected)]
        return DataEnvelope.wrap("\n".join(lines), field="lessons")

    def list_usage(self, *, task_id: str | None = None, limit: int = 100) -> list[dict[str, str]]:
        """List recorded lesson usage rows, optionally filtered by ``task_id``."""
        with self._connect() as conn:
            if task_id is not None:
                rows = conn.execute(
                    """
                    SELECT lesson_id, tenant_id, task_id, mode, recorded_at
                    FROM rsi_lesson_usage
                    WHERE task_id = ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (task_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT lesson_id, tenant_id, task_id, mode, recorded_at
                    FROM rsi_lesson_usage
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [
            {
                "lesson_id": str(r["lesson_id"]),
                "tenant_id": str(r["tenant_id"]),
                "task_id": str(r["task_id"]),
                "mode": str(r["mode"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    def record_skill_gap(
        self,
        task_id: str,
        category: str,
        description: str,
    ) -> SkillGapEntry:
        """Record or increment a recurring capability/tooling gap for a task."""
        clean_task = task_id.strip()
        clean_category = _sanitize_single_line(category)
        clean_description = _sanitize_single_line(description)
        gap_id = _deterministic_id(
            "gap",
            clean_task,
            clean_category.lower(),
            clean_description.lower(),
        )
        now = _utc_now()

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT count FROM rsi_skill_gaps WHERE gap_id = ?",
                (gap_id,),
            ).fetchone()
            if existing is None:
                count = 1
                conn.execute(
                    """
                    INSERT INTO rsi_skill_gaps (
                        gap_id, task_id, category, description, count, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 1, ?, ?)
                    """,
                    (gap_id, clean_task, clean_category, clean_description, now, now),
                )
            else:
                count = int(existing["count"]) + 1
                conn.execute(
                    """
                    UPDATE rsi_skill_gaps
                    SET count = ?, updated_at = ?
                    WHERE gap_id = ?
                    """,
                    (count, now, gap_id),
                )

        return SkillGapEntry(
            gap_id=gap_id,
            task_id=clean_task,
            category=clean_category,
            description=clean_description,
            count=count,
        )

    def list_skill_gaps(self, limit: int = 50) -> list[SkillGapEntry]:
        """Return recorded skill gaps ordered by frequency and recency."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT gap_id, task_id, category, description, count
                FROM rsi_skill_gaps
                ORDER BY count DESC, updated_at DESC, gap_id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            SkillGapEntry(
                gap_id=str(r["gap_id"]),
                task_id=str(r["task_id"]),
                category=str(r["category"]),
                description=str(r["description"]),
                count=int(r["count"]),
            )
            for r in rows
        ]

    @staticmethod
    def compute_task_outcome(
        task_id: str,
        *,
        confirmed: int,
        fp: int,
        duplicate: int,
        total_tokens: int,
        total_tool_calls: int,
    ) -> TaskOutcomeCard:
        """Compute deterministic task efficiency and false-positive rate metrics."""
        tokens_per_confirmed = float(total_tokens) / confirmed if confirmed > 0 else 0.0
        tools_per_confirmed = float(total_tool_calls) / confirmed if confirmed > 0 else 0.0
        total_decided = confirmed + fp
        fp_rate = float(fp) / total_decided if total_decided > 0 else 0.0
        return TaskOutcomeCard(
            task_id=task_id,
            confirmed_findings=confirmed,
            fp_findings=fp,
            duplicate_findings=duplicate,
            tokens_per_confirmed_finding=tokens_per_confirmed,
            tool_calls_per_confirmed_finding=tools_per_confirmed,
            fp_rate=fp_rate,
        )
