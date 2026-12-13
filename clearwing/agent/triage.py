from __future__ import annotations

import math
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class TriageCandidate:
    """Candidate finding representation for advisory duplicate triage."""

    finding_id: str
    title: str
    vuln_class: str = ""
    asset_key: str = ""
    endpoint_or_param: str = ""
    summary: str = ""


@dataclass(frozen=True)
class TriageDecision:
    """Result of advisory duplicate classification against a closed candidate list."""

    is_duplicate: bool
    matched_finding_id: str | None
    probability: float
    threshold: float
    reason: str
    failed_open: bool = False


ClassifierFn = Callable[[TriageCandidate, Sequence[TriageCandidate]], dict[str, float]]


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def _default_heuristic_classifier(
    candidate: TriageCandidate,
    existing: Sequence[TriageCandidate],
) -> dict[str, float]:
    """Deterministic lexical fallback scorer over the closed candidate list."""
    scores: dict[str, float] = {}
    cand_title = _tokens(candidate.title)
    cand_vuln = _tokens(candidate.vuln_class)
    cand_asset = _tokens(candidate.asset_key)
    cand_ep = _tokens(candidate.endpoint_or_param)

    for item in existing:
        parts: list[tuple[float, float]] = []
        if cand_title and _tokens(item.title):
            parts.append((0.35, _jaccard(cand_title, _tokens(item.title))))
        if cand_vuln and _tokens(item.vuln_class):
            parts.append((0.25, _jaccard(cand_vuln, _tokens(item.vuln_class))))
        if cand_asset and _tokens(item.asset_key):
            parts.append((0.20, _jaccard(cand_asset, _tokens(item.asset_key))))
        if cand_ep and _tokens(item.endpoint_or_param):
            parts.append((0.20, _jaccard(cand_ep, _tokens(item.endpoint_or_param))))

        if not parts:
            scores[item.finding_id] = 0.0
            continue
        weight_sum = sum(w for w, _ in parts)
        score = sum(w * s for w, s in parts) / weight_sum
        scores[item.finding_id] = max(0.0, min(1.0, score))

    return scores


class AdvisoryTriageClient:
    """Fail-open closed-list probability classifier over top-N existing findings."""

    DEFAULT_THRESHOLD: float = 0.5
    DEFAULT_MAX_CANDIDATES: int = 10

    def __init__(
        self,
        *,
        threshold: float = DEFAULT_THRESHOLD,
        max_candidates: int = DEFAULT_MAX_CANDIDATES,
        classifier_fn: ClassifierFn | None = None,
    ) -> None:
        if not (0.0 <= threshold <= 1.0):
            raise ValueError("threshold must be between 0.0 and 1.0")
        if max_candidates < 1:
            raise ValueError("max_candidates must be >= 1")
        self.threshold = threshold
        self.max_candidates = max_candidates
        self._classifier_fn: ClassifierFn = (
            classifier_fn if classifier_fn is not None else _default_heuristic_classifier
        )

    def classify(
        self,
        candidate: TriageCandidate,
        existing_findings: Sequence[TriageCandidate],
    ) -> TriageDecision:
        """Classify whether `candidate` duplicates one of the top-N `existing_findings`.

        Strictly enforces the closed candidate list (scores for unknown IDs are ignored)
        and fails open (returning ``is_duplicate=False, failed_open=True``) if the
        underlying classifier raises an exception.
        """
        shortlist = tuple(existing_findings[: self.max_candidates])
        if not shortlist:
            return TriageDecision(
                is_duplicate=False,
                matched_finding_id=None,
                probability=0.0,
                threshold=self.threshold,
                reason="No candidate findings available for comparison",
                failed_open=False,
            )

        allowed_ids = {item.finding_id for item in shortlist}
        try:
            raw_scores = self._classifier_fn(candidate, shortlist)
            if not isinstance(raw_scores, dict):
                raise TypeError("classifier_fn must return a dict[str, float]")
        except Exception as exc:
            return TriageDecision(
                is_duplicate=False,
                matched_finding_id=None,
                probability=0.0,
                threshold=self.threshold,
                reason=f"Advisory triage failed open: {exc}",
                failed_open=True,
            )

        best_id: str | None = None
        best_prob = 0.0
        for finding_id, raw_prob in raw_scores.items():
            if finding_id not in allowed_ids:
                continue
            if not isinstance(raw_prob, (int, float)) or isinstance(raw_prob, bool):
                continue
            prob = float(raw_prob)
            if math.isnan(prob) or math.isinf(prob):
                continue
            prob = max(0.0, min(1.0, prob))
            if best_id is None or prob > best_prob:
                best_id = finding_id
                best_prob = prob

        if best_id is not None and best_prob >= self.threshold:
            return TriageDecision(
                is_duplicate=True,
                matched_finding_id=best_id,
                probability=best_prob,
                threshold=self.threshold,
                reason=(
                    f"Matched candidate '{best_id}' with probability "
                    f"{best_prob:.3f} >= {self.threshold:.3f}"
                ),
                failed_open=False,
            )

        return TriageDecision(
            is_duplicate=False,
            matched_finding_id=None,
            probability=best_prob,
            threshold=self.threshold,
            reason=(
                f"Highest candidate probability {best_prob:.3f} "
                f"below threshold {self.threshold:.3f}"
            ),
            failed_open=False,
        )


def check_finding_proof_binding(
    is_http: bool,
    traffic_refs: Sequence[str],
    observed_fact_ids: Sequence[str],
) -> tuple[bool, str]:
    """Enforce proof binding for HTTP and non-HTTP findings.

    - HTTP findings require at least one non-empty ``traffic_ref``.
    - Non-HTTP findings require at least one non-empty ``observed_fact_id`` or ``traffic_ref``.
    """
    clean_traffic = [ref.strip() for ref in traffic_refs if ref and ref.strip()]
    clean_facts = [fid.strip() for fid in observed_fact_ids if fid and fid.strip()]

    if is_http:
        if not clean_traffic:
            return (False, "HTTP finding requires at least one traffic_ref proof binding")
        return (True, "")

    if not clean_facts and not clean_traffic:
        return (
            False,
            "Non-HTTP finding requires at least one observed_fact_id or traffic_ref proof binding",
        )
    return (True, "")


__all__ = [
    "AdvisoryTriageClient",
    "ClassifierFn",
    "TriageCandidate",
    "TriageDecision",
    "check_finding_proof_binding",
]
