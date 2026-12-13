from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RetestVerdict(str, Enum):
    """Outcome of an independent finding retest."""

    REPRODUCED = "reproduced"
    FIXED = "fixed"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class FiveAxisCounterArgument:
    """Five mandatory counter-argument axes for definitive retest verdicts."""

    reachability: str
    preconditions: str
    reproducibility: str
    scope: str
    claimed_impact: str

    def missing_axes(self) -> list[str]:
        """Return names of any axes that are empty or whitespace-only."""
        missing: list[str] = []
        if not self.reachability.strip():
            missing.append("reachability")
        if not self.preconditions.strip():
            missing.append("preconditions")
        if not self.reproducibility.strip():
            missing.append("reproducibility")
        if not self.scope.strip():
            missing.append("scope")
        if not self.claimed_impact.strip():
            missing.append("claimed_impact")
        return missing


@dataclass(frozen=True)
class RetestSubmission:
    """Structured retest submission evaluated by `RetesterAgent`."""

    finding_id: str
    verdict: RetestVerdict
    negative_control_evidence: str
    counter_argument: FiveAxisCounterArgument
    notes: str = ""


class RetesterAgent:
    """Validates retest rigor and applies finding status transitions."""

    def validate_and_apply(
        self,
        submission: RetestSubmission,
        current_finding_status: str,
    ) -> tuple[str, list[str]]:
        """Validate a retest submission and return ``(new_status, validation_errors)``.

        For ``REPRODUCED`` and ``FIXED`` verdicts, both ``negative_control_evidence``
        and all 5 counter-argument axes must be non-empty. A valid ``FIXED`` verdict
        auto-transitions the finding status to ``"fixed"``; ``INCONCLUSIVE`` preserves
        ``current_finding_status``; any validation failure preserves ``current_finding_status``
        and returns the list of specific errors.
        """
        errors: list[str] = []

        if not submission.finding_id.strip():
            errors.append("missing finding_id")

        verdict = (
            submission.verdict
            if isinstance(submission.verdict, RetestVerdict)
            else RetestVerdict(submission.verdict)
        )

        if verdict == RetestVerdict.INCONCLUSIVE:
            return (current_finding_status, errors)

        if not submission.negative_control_evidence.strip():
            errors.append("missing negative_control_evidence")

        for axis in submission.counter_argument.missing_axes():
            errors.append(f"missing counter_argument.{axis}")

        if errors:
            return (current_finding_status, errors)

        if verdict == RetestVerdict.FIXED:
            return ("fixed", [])

        # RetestVerdict.REPRODUCED
        if current_finding_status.strip().lower() == "fixed":
            return ("open", [])
        return (current_finding_status, [])


__all__ = [
    "FiveAxisCounterArgument",
    "RetestSubmission",
    "RetestVerdict",
    "RetesterAgent",
]
