from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class CoverageOutcome(str, Enum):
    """Explicit outcome recorded for an investigated surface/risk pair."""

    NO_ISSUE_FOUND = "no_issue_found"
    RULED_OUT = "ruled_out"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_FOLLOW_UP = "needs_follow_up"


class CellState(str, Enum):
    """Active-SLAM frontier state for a (surface, risk_class) cell."""

    UNTESTED = "untested"
    RUNNING = "running"
    VERIFIED_CLEAN = "verified_clean"
    VULNERABLE = "vulnerable"
    OUT_OF_SCOPE = "out_of_scope"
    WAIVED = "waived"


_NEGATIVE_OUTCOMES: frozenset[CoverageOutcome] = frozenset(
    {
        CoverageOutcome.NO_ISSUE_FOUND,
        CoverageOutcome.RULED_OUT,
        CoverageOutcome.NOT_APPLICABLE,
    }
)

_BLOCKING_CELL_STATES: frozenset[CellState] = frozenset(
    {
        CellState.UNTESTED,
        CellState.RUNNING,
    }
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class CoverageRecord:
    """Single immutable coverage ledger entry."""

    surface: str
    risk_area: str
    actor: str
    outcome: CoverageOutcome
    evidence: str
    reason: str
    recorded_at: str = field(default_factory=_utc_now_iso)


class CoverageLedger:
    """Tracks explicit coverage outcomes, including negative results."""

    def __init__(self) -> None:
        self._records: list[CoverageRecord] = []

    def record(
        self,
        surface: str,
        risk_area: str,
        actor: str,
        outcome: CoverageOutcome | str,
        evidence: str,
        reason: str,
    ) -> CoverageRecord:
        """Record a coverage outcome for a (surface, risk_area, actor) tuple."""
        norm_surface = surface.strip()
        norm_risk = risk_area.strip()
        norm_actor = actor.strip()
        norm_reason = reason.strip()

        if not norm_surface:
            raise ValueError("surface must be non-empty")
        if not norm_risk:
            raise ValueError("risk_area must be non-empty")
        if not norm_actor:
            raise ValueError("actor must be non-empty")
        if not norm_reason:
            raise ValueError("reason must be non-empty")

        resolved_outcome = (
            outcome if isinstance(outcome, CoverageOutcome) else CoverageOutcome(outcome)
        )
        entry = CoverageRecord(
            surface=norm_surface,
            risk_area=norm_risk,
            actor=norm_actor,
            outcome=resolved_outcome,
            evidence=evidence.strip(),
            reason=norm_reason,
        )
        self._records.append(entry)
        return entry

    def entries(
        self,
        *,
        surface: str | None = None,
        risk_area: str | None = None,
        actor: str | None = None,
        outcome: CoverageOutcome | None = None,
    ) -> list[CoverageRecord]:
        """Return matching coverage records in insertion order."""
        result: list[CoverageRecord] = []
        for rec in self._records:
            if surface is not None and rec.surface != surface.strip():
                continue
            if risk_area is not None and rec.risk_area != risk_area.strip():
                continue
            if actor is not None and rec.actor != actor.strip():
                continue
            if outcome is not None and rec.outcome != outcome:
                continue
            result.append(rec)
        return result

    def negative_results(self) -> list[CoverageRecord]:
        """Return all explicitly tracked negative coverage entries."""
        return [rec for rec in self._records if rec.outcome in _NEGATIVE_OUTCOMES]

    def has_coverage(
        self,
        surface: str,
        risk_area: str,
        actor: str | None = None,
    ) -> bool:
        """Return True if at least one coverage record matches the query."""
        return bool(self.entries(surface=surface, risk_area=risk_area, actor=actor))

    def latest(
        self,
        surface: str,
        risk_area: str,
        actor: str | None = None,
    ) -> CoverageRecord | None:
        """Return the most recent coverage record for the query, if any."""
        matches = self.entries(surface=surface, risk_area=risk_area, actor=actor)
        return matches[-1] if matches else None

    def summary(self) -> dict[str, int]:
        """Return counts of coverage entries keyed by outcome value."""
        counts: dict[str, int] = {o.value: 0 for o in CoverageOutcome}
        for rec in self._records:
            counts[rec.outcome.value] += 1
        return counts


@dataclass
class CoverageCell:
    """A single cell in the Active-SLAM (surface, risk_class) frontier."""

    surface: str
    risk_class: str
    state: CellState = CellState.UNTESTED
    waiver_reason: str = ""
    notes: str = ""


class CoverageFrontier:
    """Active-SLAM (surface, risk_class) frontier matrix gating task completion."""

    def __init__(self) -> None:
        self._cells: dict[tuple[str, str], CoverageCell] = {}

    def register_cell(
        self,
        surface: str,
        risk_class: str,
        state: CellState = CellState.UNTESTED,
        *,
        notes: str = "",
    ) -> CoverageCell:
        """Register a (surface, risk_class) cell if not already present."""
        key = self._normalize_key(surface, risk_class)
        existing = self._cells.get(key)
        if existing is not None:
            return existing
        cell = CoverageCell(
            surface=key[0],
            risk_class=key[1],
            state=state,
            notes=notes.strip(),
        )
        self._cells[key] = cell
        return cell

    def register_matrix(
        self,
        surfaces: Iterable[str],
        risk_classes: Iterable[str],
    ) -> list[CoverageCell]:
        """Register the Cartesian product of surfaces and risk classes."""
        risk_list = list(risk_classes)
        created: list[CoverageCell] = []
        for surface in surfaces:
            for risk_class in risk_list:
                created.append(self.register_cell(surface, risk_class))
        return created

    def set_state(
        self,
        surface: str,
        risk_class: str,
        state: CellState | str,
        *,
        waiver_reason: str = "",
        notes: str = "",
    ) -> CoverageCell:
        """Set the state of a (surface, risk_class) cell, creating it if absent."""
        key = self._normalize_key(surface, risk_class)
        resolved_state = state if isinstance(state, CellState) else CellState(state)
        cell = self._cells.get(key)
        if cell is None:
            cell = CoverageCell(surface=key[0], risk_class=key[1], state=resolved_state)
            self._cells[key] = cell
        else:
            cell.state = resolved_state
        if waiver_reason.strip():
            cell.waiver_reason = waiver_reason.strip()
        if notes.strip():
            cell.notes = notes.strip()
        return cell

    def get_state(self, surface: str, risk_class: str) -> CellState | None:
        """Return the current state of a cell, or None if unregistered."""
        key = self._normalize_key(surface, risk_class)
        cell = self._cells.get(key)
        return cell.state if cell is not None else None

    def uncovered_cells(self, limit: int = 10) -> list[tuple[str, str]]:
        """Return up to `limit` cells still in UNTESTED or RUNNING state.

        UNTESTED cells are prioritized ahead of RUNNING cells.
        """
        if limit <= 0:
            return []
        untested: list[tuple[str, str]] = []
        running: list[tuple[str, str]] = []
        for key, cell in self._cells.items():
            if cell.state == CellState.UNTESTED:
                untested.append(key)
            elif cell.state == CellState.RUNNING:
                running.append(key)
        return (untested + running)[:limit]

    def can_complete_task(self) -> tuple[bool, list[tuple[str, str]]]:
        """Return (True, []) iff no UNTESTED or RUNNING cells remain."""
        blocking = [
            key for key, cell in self._cells.items() if cell.state in _BLOCKING_CELL_STATES
        ]
        return (len(blocking) == 0, blocking)

    def stats(self) -> dict[str, int]:
        """Return counts of cells per CellState."""
        counts: dict[str, int] = {s.value: 0 for s in CellState}
        for cell in self._cells.values():
            counts[cell.state.value] += 1
        return counts

    @staticmethod
    def _normalize_key(surface: str, risk_class: str) -> tuple[str, str]:
        norm_surface = surface.strip()
        norm_risk = risk_class.strip()
        if not norm_surface:
            raise ValueError("surface must be non-empty")
        if not norm_risk:
            raise ValueError("risk_class must be non-empty")
        return (norm_surface, norm_risk)


__all__ = [
    "CellState",
    "CoverageCell",
    "CoverageFrontier",
    "CoverageLedger",
    "CoverageOutcome",
    "CoverageRecord",
]
