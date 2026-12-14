"""Engagement finish gate enforcing coverage completeness, active workers, and attack chaining."""

from __future__ import annotations

from dataclasses import dataclass

from clearwing.agent.coverage import CoverageFrontier, CoverageLedger, CoverageOutcome


@dataclass(frozen=True)
class FinishGateDecision:
    allowed: bool
    blockers: tuple[str, ...] = ()


class FinishGate:
    """Refuses engagement closure until coverage, workers, chaining, and report checks pass."""

    def evaluate(
        self,
        *,
        active_workers: int = 0,
        coverage_ledger: CoverageLedger | None = None,
        coverage_frontier: CoverageFrontier | None = None,
        attack_chaining_considered: bool = True,
        required_report_sections: dict[str, str] | None = None,
    ) -> FinishGateDecision:
        blockers: list[str] = []

        if active_workers > 0:
            blockers.append(f"{active_workers} child worker(s) are still active")

        if coverage_ledger is not None:
            followups = coverage_ledger.entries(outcome=CoverageOutcome.NEEDS_FOLLOW_UP)
            if followups:
                surfaces = ", ".join(f"{e.surface}:{e.risk_area}" for e in followups[:5])
                blockers.append(f"{len(followups)} coverage item(s) still need follow-up: {surfaces}")

        if coverage_frontier is not None:
            can_complete, uncovered = coverage_frontier.can_complete_task()
            if not can_complete:
                cells = ", ".join(f"{s}:{r}" for s, r in uncovered[:5])
                blockers.append(f"{len(uncovered)} frontier cell(s) untested/running: {cells}")

        if not attack_chaining_considered:
            blockers.append("attack_chaining_considered is False — evaluate finding chains before closing")

        if required_report_sections:
            empty = [k for k, v in required_report_sections.items() if not (v or "").strip()]
            if empty:
                blockers.append(f"required report section(s) empty: {', '.join(sorted(empty))}")

        return FinishGateDecision(allowed=not blockers, blockers=tuple(blockers))
