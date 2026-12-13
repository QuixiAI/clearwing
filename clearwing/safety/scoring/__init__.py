from __future__ import annotations

from clearwing.safety.scoring.cvss import VULN_PRESETS, CVSSCalculator, CVSSVector
from clearwing.safety.scoring.dedup import (
    DedupRecord,
    FindingDeduplicator,
    compute_finding_fingerprint,
)

__all__ = [
    "CVSSVector",
    "CVSSCalculator",
    "VULN_PRESETS",
    "DedupRecord",
    "FindingDeduplicator",
    "compute_finding_fingerprint",
]
