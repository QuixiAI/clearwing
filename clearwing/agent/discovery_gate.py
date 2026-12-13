from __future__ import annotations

import re
from dataclasses import dataclass

_RISK_AREA_RE = re.compile(r"(route|discovery|enumeration)", re.IGNORECASE)

_EXHAUSTION_REASON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bno\s+(?:other|more|further|additional|hidden|undocumented)?\s*"
        r"(?:routes?|endpoints?|paths?|urls?|apis?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:routes?|endpoints?|paths?|discovery|enumeration)\b.{0,40}"
        r"\b(?:exhausted|complete|completed|finished|ruled\s+out|none\s+found|nothing\s+else)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:exhausted|completed|finished)\b.{0,30}"
        r"\b(?:routes?|endpoints?|paths?|discovery|enumeration)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\ball\s+(?:routes?|endpoints?|paths?)\s+"
        r"(?:checked|tested|enumerated|covered|discovered)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bonly\s+(?:known|documented|public)\s+(?:routes?|endpoints?|paths?)\b",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class DiscoveryArtifact:
    """Evidence bundle proving 5-point route/surface discovery rigor."""

    wordlist_entries: int
    nested_paths_checked: bool
    params_discovered: bool
    http_methods_tested: bool
    static_docs_js_reviewed: bool
    notes: str = ""


class DiscoveryGate:
    """5-point gate that rejects premature route-exhaustion claims."""

    MIN_WORDLIST_ENTRIES: int = 50

    def __init__(self, min_wordlist_entries: int = MIN_WORDLIST_ENTRIES) -> None:
        if min_wordlist_entries < 1:
            raise ValueError("min_wordlist_entries must be >= 1")
        self.min_wordlist_entries = min_wordlist_entries

    def is_route_exhaustion_claim(self, *, reason: str = "", risk_area: str = "") -> bool:
        """Return True if the risk_area or close reason claims route/discovery exhaustion."""
        if risk_area and _RISK_AREA_RE.search(risk_area):
            return True
        if reason:
            for pattern in _EXHAUSTION_REASON_PATTERNS:
                if pattern.search(reason):
                    return True
        return False

    def missing_checks(self, artifact: DiscoveryArtifact | None) -> list[str]:
        """Return the specific discovery checks not satisfied by `artifact`."""
        if artifact is None:
            return [
                f"wordlist_entries (< {self.min_wordlist_entries})",
                "nested_paths_checked",
                "params_discovered",
                "http_methods_tested",
                "static_docs_js_reviewed",
            ]

        missing: list[str] = []
        if artifact.wordlist_entries < self.min_wordlist_entries:
            missing.append(
                f"wordlist_entries ({artifact.wordlist_entries} < {self.min_wordlist_entries})"
            )
        if not artifact.nested_paths_checked:
            missing.append("nested_paths_checked")
        if not artifact.params_discovered:
            missing.append("params_discovered")
        if not artifact.http_methods_tested:
            missing.append("http_methods_tested")
        if not artifact.static_docs_js_reviewed:
            missing.append("static_docs_js_reviewed")
        return missing

    def evaluate(
        self,
        *,
        reason: str = "",
        risk_area: str = "",
        artifact: DiscoveryArtifact | None = None,
    ) -> tuple[bool, list[str]]:
        """Evaluate whether a closure/coverage claim passes the 5-point discovery gate.

        Returns ``(True, [])`` if the gate does not apply or all 5 checks pass;
        otherwise returns ``(False, missing_checks)``.
        """
        if not self.is_route_exhaustion_claim(reason=reason, risk_area=risk_area):
            return (True, [])
        missing = self.missing_checks(artifact)
        return (len(missing) == 0, missing)


__all__ = [
    "DiscoveryArtifact",
    "DiscoveryGate",
]
