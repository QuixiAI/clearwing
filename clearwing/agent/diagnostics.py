from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class TerminalReason(str, Enum):
    """Canonical reason why an agent run terminated."""

    COMPLETED = "completed"
    MAX_STEPS = "max_steps"
    MAX_TOOL_CALLS = "max_tool_calls"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAIL_LOOP = "fail_loop"
    POLL_LOOP = "poll_loop"
    PROVIDER_REFUSAL = "provider_refusal"
    TIMEOUT = "timeout"
    OPERATOR_CANCEL = "operator_cancel"
    OPERATOR_HANDOFF = "operator_handoff"
    ERROR = "error"


@dataclass(frozen=True)
class InFlightToolTrace:
    """Snapshot of the currently executing tool call."""

    call_id: str
    tool_name: str
    args_preview: str
    started_at: float


class RunDiagnostics:
    """Mutable diagnostics state for an agent run."""

    def __init__(
        self,
        *,
        terminal_reason: TerminalReason | None = None,
        cancel_cause: str | None = None,
        in_flight: InFlightToolTrace | None = None,
        provider_refusal_reason: str | None = None,
    ) -> None:
        self.terminal_reason = terminal_reason
        self.cancel_cause = cancel_cause
        self.in_flight = in_flight
        self.provider_refusal_reason = provider_refusal_reason

    def start_tool(
        self,
        call_id: str,
        tool_name: str,
        args_preview: str = "",
        *,
        started_at: float | None = None,
    ) -> InFlightToolTrace:
        """Record a tool call as currently in flight."""
        trace = InFlightToolTrace(
            call_id=call_id,
            tool_name=tool_name,
            args_preview=args_preview,
            started_at=time.time() if started_at is None else started_at,
        )
        self.in_flight = trace
        return trace

    def finish_tool(self) -> InFlightToolTrace | None:
        """Clear and return the currently in-flight tool trace, if any."""
        finished = self.in_flight
        self.in_flight = None
        return finished

    def to_dict(self) -> dict[str, Any]:
        """Serialize diagnostics into a JSON-compatible dictionary."""
        return {
            "terminal_reason": self.terminal_reason.value if self.terminal_reason is not None else None,
            "cancel_cause": self.cancel_cause,
            "in_flight": asdict(self.in_flight) if self.in_flight is not None else None,
            "provider_refusal_reason": self.provider_refusal_reason,
        }
