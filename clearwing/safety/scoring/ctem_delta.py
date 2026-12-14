"""Incremental Re-Assessment / CTEM Delta engine using stable finding fingerprints."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from clearwing.safety.scoring.dedup import compute_finding_fingerprint


class DeltaStatus(str, Enum):
    NEW = "NEW"
    RESOLVED = "RESOLVED"
    UNCHANGED = "UNCHANGED"
    REGRESSED = "REGRESSED"


@dataclass(frozen=True)
class FindingDelta:
    fingerprint: str
    status: DeltaStatus
    finding: dict[str, Any]


@dataclass(frozen=True)
class CTEMDeltaReport:
    run_complete: bool
    new: tuple[FindingDelta, ...]
    resolved: tuple[FindingDelta, ...]
    unchanged: tuple[FindingDelta, ...]
    regressed: tuple[FindingDelta, ...]
    unresolved_skipped_due_to_incomplete_run: int = 0


def _fingerprint_for(finding: dict[str, Any]) -> str:
    vuln_class = str(finding.get("finding_type") or finding.get("cwe") or finding.get("title") or "")
    asset_key = str(finding.get("target") or finding.get("file") or "")
    endpoint = str(
        finding.get("endpoint")
        or finding.get("service")
        or finding.get("line_number")
        or finding.get("port")
        or ""
    )
    fp = compute_finding_fingerprint(vuln_class, asset_key, endpoint)
    return fp or f"fallback:{vuln_class}:{asset_key}:{endpoint}"


def compute_ctem_delta(
    previous_findings: Sequence[dict[str, Any]],
    current_findings: Sequence[dict[str, Any]],
    *,
    historical_resolved_fingerprints: frozenset[str] = frozenset(),
    run_complete: bool = True,
) -> CTEMDeltaReport:
    """Compute NEW / RESOLVED / UNCHANGED / REGRESSED deltas between runs.

    Explicitly refuses to mark missing findings as ``RESOLVED`` when ``run_complete=False``
    (e.g. paused, timed-out, or interrupted runs).
    """
    prev_map = {_fingerprint_for(f): f for f in previous_findings}
    curr_map = {_fingerprint_for(f): f for f in current_findings}

    new_items: list[FindingDelta] = []
    unchanged_items: list[FindingDelta] = []
    regressed_items: list[FindingDelta] = []
    resolved_items: list[FindingDelta] = []

    for fp, finding in curr_map.items():
        if fp in prev_map:
            unchanged_items.append(FindingDelta(fp, DeltaStatus.UNCHANGED, finding))
        elif fp in historical_resolved_fingerprints:
            regressed_items.append(FindingDelta(fp, DeltaStatus.REGRESSED, finding))
        else:
            new_items.append(FindingDelta(fp, DeltaStatus.NEW, finding))

    missing_fps = [fp for fp in prev_map if fp not in curr_map]
    skipped_resolved = 0
    if run_complete:
        for fp in missing_fps:
            resolved_items.append(FindingDelta(fp, DeltaStatus.RESOLVED, prev_map[fp]))
    else:
        skipped_resolved = len(missing_fps)

    return CTEMDeltaReport(
        run_complete=run_complete,
        new=tuple(new_items),
        resolved=tuple(resolved_items),
        unchanged=tuple(unchanged_items),
        regressed=tuple(regressed_items),
        unresolved_skipped_due_to_incomplete_run=skipped_resolved,
    )
