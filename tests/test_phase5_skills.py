"""Tests for Phase 5 300+ Hub/Leaf skills catalog, hybrid FTS5+vector RRF index, ACLs, audit, and retrieval eval."""

from __future__ import annotations

from pathlib import Path

import pytest

from clearwing.core.skills.audit import audit_skills_directory
from clearwing.core.skills.contracts import (
    EvaluationRecord,
    aggregate_lane_scorecard,
    validate_contract_metadata,
)
from clearwing.core.skills.loader import SkillLoader
from clearwing.eval.skill_retrieval import RetrievalCase, evaluate_skill_retrieval


def test_skill_loader_discovers_300_plus_skills_and_hybrid_index():
    loader = SkillLoader()
    skills = loader.list_skills()
    assert len(skills) >= 320

    index = loader.get_index()
    try:
        assert index.count() >= 320
        hits = index.find("sql injection bypass waf union", limit=5)
        assert hits
        assert "lexical" in hits[0].matched_by

        # Post-resolution ACL blocks loading out-of-scope skills
        first = hits[0].skill
        with pytest.raises(PermissionError):
            index.load(first.name, allowed_path_prefixes=("/skills/only-this-role/",))
    finally:
        index.close()


def test_skill_audit_on_imported_catalog():
    catalog_root = Path(__file__).resolve().parents[1] / "clearwing" / "core" / "skills" / "catalog"
    issues = audit_skills_directory(catalog_root)
    errors = [i for i in issues if i.severity == "error"]
    # Every imported SKILL.md should have valid frontmatter & unique name
    assert errors == []


def test_capability_contract_and_lane_scorecard():
    contract, errs = validate_contract_metadata(
        {
            "lane": "web",
            "scope": "authorized-target",
            "required_tools": ["httpx", "ffuf"],
            "negative_control": "baseline 403 check",
        }
    )
    assert errs == [] and contract is not None and contract.lane == "web"

    sc = aggregate_lane_scorecard(
        "web",
        [
            EvaluationRecord("web", "rc-1", True, True, 12.0, 0.25),
            EvaluationRecord("web", "rc-2", False, False, 18.0, None),
        ],
    )
    assert sc.attempts == 2
    assert sc.validated_rate == 0.5
    assert sc.total_cost_usd is None  # hides nothing if any record lacks cost


def test_skill_retrieval_evaluation_harness():
    loader = SkillLoader()
    index = loader.get_index()
    try:
        cases = [
            RetrievalCase(
                case_id="c1",
                query="kerberoasting active directory spn",
                expected_names=("kerberoasting", "active-directory", "ad"),
            ),
            RetrievalCase(
                case_id="c2",
                query="xyzzy_nonexistent_nonsense_99999",
                should_abstain=True,
            ),
        ]
        report = evaluate_skill_retrieval(index, cases)
        assert report.total_cases == 2
        assert report.abstention_recall == 1.0
        assert report.p95_latency_ms >= 0.0
    finally:
        index.close()
