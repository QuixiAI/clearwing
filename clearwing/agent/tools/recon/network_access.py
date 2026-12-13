"""Recon tool for declaring pending network-access scope requests without DNS."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from clearwing.agent.tooling import AgentTool, tool

_DEFAULT_SCOPE_STORE = Path.home() / ".clearwing" / "pending_scope_requests.jsonl"


def _persist_request(store_path: Path, record: dict[str, Any]) -> None:
    store_path.parent.mkdir(parents=True, exist_ok=True)
    if store_path.suffix.lower() == ".json":
        existing: list[dict[str, Any]] = []
        if store_path.exists():
            raw = store_path.read_text(encoding="utf-8").strip()
            if raw:
                loaded = json.loads(raw)
                if isinstance(loaded, list):
                    existing = [item for item in loaded if isinstance(item, dict)]
        existing.append(record)
        store_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        return

    with store_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


@tool
def declare_network_access(
    target: str,
    reason: str,
    *,
    scope_store_path: str | None = None,
) -> str:
    """Record a pending network-access request awaiting operator approval.

    Performs zero DNS lookups and opens zero network connections. The recorded
    entry always has ``approved_by_operator=False`` until explicitly approved
    by a human operator.

    Args:
        target: Hostname, URL, IP, or CIDR being requested.
        reason: Justification explaining why access to the target is needed.
        scope_store_path: Optional path to persist pending scope requests.

    Returns:
        Confirmation message describing the pending request.
    """
    cleaned_target = target.strip()
    cleaned_reason = reason.strip()
    if not cleaned_target:
        raise ValueError("target must be a non-empty string")
    if not cleaned_reason:
        raise ValueError("reason must be a non-empty string")

    record: dict[str, Any] = {
        "target": cleaned_target,
        "reason": cleaned_reason,
        "approved_by_operator": False,
        "status": "pending_operator_approval",
        "requested_at": datetime.now(timezone.utc).isoformat(),
    }

    store_path = Path(scope_store_path) if scope_store_path else _DEFAULT_SCOPE_STORE
    _persist_request(store_path, record)

    return (
        f"Recorded pending network access request for {cleaned_target!r} "
        f"(approved_by_operator=False) at {store_path}. "
        f"Operator approval is required before connecting."
    )


def get_network_access_tools() -> list[AgentTool]:
    """Return network-access declaration tools for agent registration."""
    return [declare_network_access]
