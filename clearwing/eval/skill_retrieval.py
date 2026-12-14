"""Versioned skill retrieval evaluation harness (Recall@1/3/10, abstention, forbidden@3, latency)."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass

from clearwing.core.skills.index import SkillIndex


@dataclass(frozen=True)
class RetrievalCase:
    case_id: str
    query: str
    expected_names: tuple[str, ...] = ()
    forbidden_names: tuple[str, ...] = ()
    allowed_path_prefixes: tuple[str, ...] = ()
    should_abstain: bool = False


@dataclass(frozen=True)
class RetrievalEvalReport:
    total_cases: int
    recall_at_1: float
    recall_at_3: float
    recall_at_10: float
    abstention_precision: float
    abstention_recall: float
    forbidden_at_3_rate: float
    p95_latency_ms: float
    avg_loaded_tokens: float


def evaluate_skill_retrieval(
    index: SkillIndex,
    cases: Sequence[RetrievalCase],
) -> RetrievalEvalReport:
    """Evaluate a SkillIndex against a suite of positive and negative retrieval cases."""
    if not cases:
        return RetrievalEvalReport(0, 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0)

    pos_cases = 0
    r1 = r3 = r10 = 0
    forb_hits = 0
    abstain_tp = abstain_fp = abstain_fn = 0
    latencies: list[float] = []
    loaded_bytes = 0

    for case in cases:
        t0 = time.perf_counter()
        hits = index.find(
            case.query,
            allowed_path_prefixes=case.allowed_path_prefixes or None,
            limit=10,
        )
        latencies.append((time.perf_counter() - t0) * 1000.0)
        names = [h.skill.name for h in hits]
        if hits:
            loaded_bytes += len(hits[0].skill.description.encode("utf-8"))

        if case.should_abstain:
            if not names:
                abstain_tp += 1
            else:
                abstain_fn += 1
        else:
            pos_cases += 1
            if not names:
                abstain_fp += 1
            expected = set(case.expected_names)
            if expected & set(names[:1]):
                r1 += 1
            if expected & set(names[:3]):
                r3 += 1
            if expected & set(names[:10]):
                r10 += 1

        if case.forbidden_names and (set(case.forbidden_names) & set(names[:3])):
            forb_hits += 1

    latencies.sort()
    p95_idx = min(len(latencies) - 1, int(len(latencies) * 0.95))
    denom = max(1, pos_cases)
    ab_prec = abstain_tp / (abstain_tp + abstain_fp) if (abstain_tp + abstain_fp) else 1.0
    ab_rec = abstain_tp / (abstain_tp + abstain_fn) if (abstain_tp + abstain_fn) else 1.0

    return RetrievalEvalReport(
        total_cases=len(cases),
        recall_at_1=r1 / denom,
        recall_at_3=r3 / denom,
        recall_at_10=r10 / denom,
        abstention_precision=ab_prec,
        abstention_recall=ab_rec,
        forbidden_at_3_rate=forb_hits / len(cases),
        p95_latency_ms=latencies[p95_idx],
        avg_loaded_tokens=(loaded_bytes / len(cases)) / 4.0,
    )
