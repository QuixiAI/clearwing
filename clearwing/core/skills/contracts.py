"""Machine-checkable Capability Contracts and held-out lane scorecards."""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median
from typing import Any

CAPABILITY_LANES: frozenset[str] = frozenset(
    {
        "web",
        "web3",
        "reverse-engineering",
        "active-directory",
        "windows-internals",
        "game-security",
        "cloud",
        "crypto",
        "llm-redteam",
    }
)
SCOPE_CLASSES: frozenset[str] = frozenset({"authorized-target", "isolated-lab"})


@dataclass(frozen=True)
class CapabilityContract:
    """Validated metadata.capability_contract declared on lane-root skills."""

    lane: str
    scope: str
    required_tools: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    verification: str = ""
    negative_control: str = ""


def validate_contract_metadata(raw: Any) -> tuple[CapabilityContract | None, list[str]]:
    """Validate optional ``metadata.capability_contract`` mapping."""
    if not isinstance(raw, dict):
        return None, ["capability_contract must be a mapping"]
    errors: list[str] = []
    lane = str(raw.get("lane", "")).strip()
    scope = str(raw.get("scope", "")).strip()
    if lane not in CAPABILITY_LANES:
        errors.append(f"invalid capability_contract.lane: {lane!r}")
    if scope not in SCOPE_CLASSES:
        errors.append(f"invalid capability_contract.scope: {scope!r}")
    if not raw.get("negative_control"):
        errors.append("capability_contract.negative_control is required")
    if errors:
        return None, errors
    req_tools = raw.get("required_tools") or ()
    ev = raw.get("evidence") or ()
    return (
        CapabilityContract(
            lane=lane,
            scope=scope,
            required_tools=tuple(str(x) for x in req_tools) if isinstance(req_tools, (list, tuple)) else (str(req_tools),),
            evidence=tuple(str(x) for x in ev) if isinstance(ev, (list, tuple)) else (str(ev),),
            verification=str(raw.get("verification", "")),
            negative_control=str(raw.get("negative_control", "")),
        ),
        [],
    )


@dataclass(frozen=True)
class EvaluationRecord:
    lane: str
    root_cause_id: str
    validated: bool
    visible_validated: bool
    duration_seconds: float
    cost_usd: float | None = None


@dataclass(frozen=True)
class LaneScorecard:
    lane: str
    attempts: int
    validated: int
    validated_rate: float
    visible_validated: int
    visible_validated_rate: float
    unique_root_causes: int
    median_duration_seconds: float
    total_cost_usd: float | None


def aggregate_lane_scorecard(lane: str, records: list[EvaluationRecord]) -> LaneScorecard:
    """Aggregate lane evaluation records; returns None cost if any record lacks cost attribution."""
    lane_recs = [r for r in records if r.lane == lane]
    if not lane_recs:
        return LaneScorecard(lane, 0, 0, 0.0, 0, 0.0, 0, 0.0, 0.0)
    attempts = len(lane_recs)
    val = sum(1 for r in lane_recs if r.validated)
    vis = sum(1 for r in lane_recs if r.visible_validated)
    roots = len({r.root_cause_id for r in lane_recs if r.validated})
    med_dur = float(median(r.duration_seconds for r in lane_recs))
    total_cost: float | None = (
        None if any(r.cost_usd is None for r in lane_recs) else sum(r.cost_usd or 0.0 for r in lane_recs)
    )
    return LaneScorecard(
        lane=lane,
        attempts=attempts,
        validated=val,
        validated_rate=val / attempts,
        visible_validated=vis,
        visible_validated_rate=vis / attempts,
        unique_root_causes=roots,
        median_duration_seconds=med_dur,
        total_cost_usd=total_cost,
    )
