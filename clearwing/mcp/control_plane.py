"""Engagement-level MCP Control Plane with RoE materialization, workspace pinning, and SARIF export."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from clearwing.sandbox.roe_policy import RoESpec, compile_roe_policy


@dataclass
class EngagementRecord:
    engagement_id: str
    workspace: str
    target: str
    goals: list[str]
    status: str = "running"
    binding_digest: str = ""
    transcript: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)


class EngagementControlPlane:
    """High-level engagement lifecycle & steering plane exposed over MCP."""

    def __init__(self, *, pinned_engagement_id: str | None = None) -> None:
        self._pinned = pinned_engagement_id
        self._engagements: dict[str, EngagementRecord] = {}

    def tool_definitions(self) -> list[dict[str, Any]]:
        """Return MCP tool schemas with explicit readOnlyHint / destructiveHint annotations."""
        return [
            {
                "name": "clearwing_start_engagement",
                "description": "Start a scoped engagement after fail-closed RoE validation.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            {
                "name": "clearwing_engagement_status",
                "description": "Inspect engagement status, target, and binding digest.",
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "clearwing_engagement_findings",
                "description": "Return finding counts and optional SARIF 2.1.0 payload.",
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "clearwing_send_message",
                "description": "Steer an active engagement or switch model live.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            {
                "name": "clearwing_transcript",
                "description": "Read cursor-paginated engagement transcript.",
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "clearwing_cancel_engagement",
                "description": "Cancel a running engagement.",
                "annotations": {"readOnlyHint": False, "destructiveHint": True},
            },
        ]

    def _get_checked(self, engagement_id: str) -> EngagementRecord:
        if self._pinned and engagement_id != self._pinned:
            raise PermissionError(
                f"Workspace-pinned MCP server forbids access to engagement {engagement_id!r}"
            )
        rec = self._engagements.get(engagement_id)
        if rec is None:
            raise KeyError(f"Unknown engagement: {engagement_id!r}")
        return rec

    def start_engagement(
        self,
        *,
        workspace: Path,
        in_scope: list[str],
        out_of_scope: list[str] | None = None,
        goals: list[str],
        approval_hash: str = "",
    ) -> dict[str, Any]:
        """Fail-closed RoE compilation before creating the engagement record."""
        compiled = compile_roe_policy(
            RoESpec(
                in_scope=tuple(in_scope),
                out_of_scope=tuple(out_of_scope or ()),
                approval_hash=approval_hash,
            ),
            workspace,
        )
        eid = self._pinned or f"eng-{uuid.uuid4().hex[:8]}"
        rec = EngagementRecord(
            engagement_id=eid,
            workspace=str(workspace.resolve()),
            target=in_scope[0],
            goals=list(goals),
            binding_digest=compiled.binding_digest,
        )
        self._engagements[eid] = rec
        return {
            "engagement_id": eid,
            "status": rec.status,
            "sandbox_name": compiled.sandbox_name,
            "binding_digest": compiled.binding_digest,
        }

    def engagement_status(self, engagement_id: str) -> dict[str, Any]:
        rec = self._get_checked(engagement_id)
        return {
            "engagement_id": rec.engagement_id,
            "status": rec.status,
            "target": rec.target,
            "binding_digest": rec.binding_digest,
            "findings_count": len(rec.findings),
            "transcript_length": len(rec.transcript),
        }

    def send_message(self, engagement_id: str, content: str) -> dict[str, Any]:
        rec = self._get_checked(engagement_id)
        idx = len(rec.transcript)
        rec.transcript.append({"index": idx, "role": "operator", "content": content})
        return {"engagement_id": engagement_id, "index": idx, "status": "queued"}

    def transcript(
        self, engagement_id: str, *, after_index: int = -1, limit: int = 50
    ) -> dict[str, Any]:
        rec = self._get_checked(engagement_id)
        page = [m for m in rec.transcript if m["index"] > after_index][: max(1, min(200, limit))]
        next_idx = page[-1]["index"] if page else after_index
        return {"engagement_id": engagement_id, "messages": page, "next_index": next_idx}

    def engagement_findings(
        self, engagement_id: str, *, include_sarif: bool = False
    ) -> dict[str, Any]:
        rec = self._get_checked(engagement_id)
        res: dict[str, Any] = {
            "engagement_id": engagement_id,
            "count": len(rec.findings),
            "findings": list(rec.findings),
        }
        if include_sarif:
            res["sarif"] = {
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Clearwing"}},
                        "results": [
                            {
                                "ruleId": f.get("cwe") or f.get("finding_type", "CW-FINDING"),
                                "message": {"text": f.get("description", "")},
                                "level": "error"
                                if f.get("severity") in ("critical", "high")
                                else "warning",
                            }
                            for f in rec.findings
                        ],
                    }
                ],
            }
        return res

    def cancel_engagement(self, engagement_id: str) -> dict[str, Any]:
        rec = self._get_checked(engagement_id)
        rec.status = "cancelled"
        return {"engagement_id": engagement_id, "status": "cancelled"}
