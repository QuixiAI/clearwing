from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class HypothesisStatus(str, Enum):
    """Lifecycle status for an investigative hypothesis."""

    OPEN = "open"
    CLOSED = "closed"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Hypothesis:
    """Tracked investigative hypothesis with lifecycle audit history."""

    hypothesis_id: str
    task_id: str
    title: str
    status: HypothesisStatus = HypothesisStatus.OPEN
    close_reason: str = ""
    reopen_count: int = 0
    history: list[dict[str, str]] = field(default_factory=list)


class HypothesisStore:
    """In-memory lifecycle store enforcing hypothesis close/reopen/dispatch discipline."""

    def __init__(self) -> None:
        self._hypotheses: dict[str, Hypothesis] = {}

    def upsert_hypothesis(
        self,
        hypothesis_id: str,
        task_id: str,
        title: str,
        *,
        status: HypothesisStatus | str = HypothesisStatus.OPEN,
        close_reason: str = "",
    ) -> Hypothesis:
        """Create or update a hypothesis. Closing requires a non-empty `close_reason`."""
        norm_id = hypothesis_id.strip()
        norm_task = task_id.strip()
        norm_title = title.strip()
        norm_close_reason = close_reason.strip()

        if not norm_id:
            raise ValueError("hypothesis_id must be non-empty")
        if not norm_task:
            raise ValueError("task_id must be non-empty")
        if not norm_title:
            raise ValueError("title must be non-empty")

        resolved_status = (
            status if isinstance(status, HypothesisStatus) else HypothesisStatus(status)
        )
        if resolved_status == HypothesisStatus.CLOSED and not norm_close_reason:
            raise ValueError("close_reason must be non-empty when closing a hypothesis")

        existing = self._hypotheses.get(norm_id)
        if existing is not None:
            if existing.status == HypothesisStatus.CLOSED and resolved_status == HypothesisStatus.OPEN:
                raise ValueError(
                    f"Hypothesis '{norm_id}' is closed; use reopen_hypothesis() "
                    "with new_evidence and reopen_reason to reopen it"
                )
            existing.task_id = norm_task
            existing.title = norm_title
            existing.status = resolved_status
            existing.close_reason = (
                norm_close_reason if resolved_status == HypothesisStatus.CLOSED else ""
            )
            existing.history.append(
                {
                    "action": "close" if resolved_status == HypothesisStatus.CLOSED else "update",
                    "status": resolved_status.value,
                    "reason": norm_close_reason,
                    "timestamp": _utc_now_iso(),
                }
            )
            return existing

        hyp = Hypothesis(
            hypothesis_id=norm_id,
            task_id=norm_task,
            title=norm_title,
            status=resolved_status,
            close_reason=norm_close_reason if resolved_status == HypothesisStatus.CLOSED else "",
            reopen_count=0,
            history=[
                {
                    "action": "create_closed"
                    if resolved_status == HypothesisStatus.CLOSED
                    else "create",
                    "status": resolved_status.value,
                    "reason": norm_close_reason,
                    "timestamp": _utc_now_iso(),
                }
            ],
        )
        self._hypotheses[norm_id] = hyp
        return hyp

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        """Return a hypothesis by ID, or None if not found."""
        return self._hypotheses.get(hypothesis_id.strip())

    def list_hypotheses(
        self,
        *,
        task_id: str | None = None,
        status: HypothesisStatus | None = None,
    ) -> list[Hypothesis]:
        """List hypotheses filtered optionally by task_id and/or status."""
        results: list[Hypothesis] = []
        for hyp in self._hypotheses.values():
            if task_id is not None and hyp.task_id != task_id.strip():
                continue
            if status is not None and hyp.status != status:
                continue
            results.append(hyp)
        return results

    def can_dispatch_intent(self, hypothesis_id: str) -> tuple[bool, str]:
        """Check whether an execution intent may target `hypothesis_id`."""
        norm_id = hypothesis_id.strip()
        hyp = self._hypotheses.get(norm_id)
        if hyp is None:
            return (False, f"Hypothesis '{norm_id}' does not exist")
        if hyp.status == HypothesisStatus.CLOSED:
            return (
                False,
                f"Cannot dispatch intent for closed hypothesis '{norm_id}': {hyp.close_reason}",
            )
        return (True, "")

    def reopen_hypothesis(
        self,
        hypothesis_id: str,
        *,
        new_evidence: str,
        reopen_reason: str,
    ) -> Hypothesis:
        """Reopen a closed hypothesis, requiring BOTH `new_evidence` and `reopen_reason`."""
        norm_id = hypothesis_id.strip()
        hyp = self._hypotheses.get(norm_id)
        if hyp is None:
            raise KeyError(f"Hypothesis '{norm_id}' not found")
        if hyp.status != HypothesisStatus.CLOSED:
            raise ValueError(f"Hypothesis '{norm_id}' is not closed")

        norm_evidence = new_evidence.strip()
        norm_reason = reopen_reason.strip()
        if not norm_evidence:
            raise ValueError("new_evidence must be non-empty to reopen a closed hypothesis")
        if not norm_reason:
            raise ValueError("reopen_reason must be non-empty to reopen a closed hypothesis")

        hyp.status = HypothesisStatus.OPEN
        hyp.close_reason = ""
        hyp.reopen_count += 1
        hyp.history.append(
            {
                "action": "reopen",
                "status": HypothesisStatus.OPEN.value,
                "new_evidence": norm_evidence,
                "reopen_reason": norm_reason,
                "timestamp": _utc_now_iso(),
            }
        )
        return hyp


__all__ = [
    "Hypothesis",
    "HypothesisStatus",
    "HypothesisStore",
]
