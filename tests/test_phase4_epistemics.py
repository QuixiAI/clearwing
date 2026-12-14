"""Tests for Phase 4 finding epistemics, 3-way evidence gate, OPPLAN DAG, time windows, finish gate, and CTEM delta."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from clearwing.agent.coverage import CellState, CoverageFrontier, CoverageLedger, CoverageOutcome
from clearwing.agent.finish_gate import FinishGate
from clearwing.agent.specialists.planner_agent import Plan, PlanRevisionConflict, Subtask
from clearwing.evidence.gate import (
    EvidenceCustodyChain,
    validate_evidence_files,
    validate_evidence_gate,
)
from clearwing.findings.types import Finding
from clearwing.runners.workflow.engine import WorkflowEngine
from clearwing.safety.scoring.ctem_delta import DeltaStatus, compute_ctem_delta
from clearwing.safety.time_window import TimeWindow, TimeWindowPolicy


def test_finding_epistemics_cvss_and_reporter_immutability():
    f = Finding(
        finding_type="sqli",
        target="10.0.0.1",
        confidence="medium",
        description="SQL injection in login",
    )
    errs = f.validate_epistemics()
    assert any("counterevidence" in e for e in errs)
    assert any("confidence_rationale" in e for e in errs)

    score = f.compute_cvss_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8
    f.counterevidence = "Could be WAF-blocked from external IP ranges"
    f.confidence_rationale = "Reproduced via blind time-based payload, no error banner"
    assert f.validate_epistemics() == []

    # Verifier sets verdict; reporter cannot overwrite verifier-protected fields
    f.mark_verified(is_real=True, severity_verified="critical", evidence_level="exploit_demonstrated")
    f.apply_reporter_update({"description": "Updated executive prose"})
    assert f.description == "Updated executive prose"
    with pytest.raises(PermissionError):
        f.apply_reporter_update({"verified": False})


def test_three_way_evidence_gate_and_custody_chain(tmp_path):
    ok = validate_evidence_gate(
        success_output="HTTP/1.1 200 OK\nuid=0(root)",
        negative_output="HTTP/1.1 403 Forbidden\naccess denied",
        success_patterns=[r"uid=0\(root\)"],
        negative_patterns=[r"403 Forbidden"],
    )
    assert ok.passed is True

    # Noise match (success pattern also matches negative output) must fail
    noisy = validate_evidence_gate(
        success_output="HTTP/1.1 200 OK",
        negative_output="HTTP/1.1 200 OK\nnot found",
        success_patterns=[r"HTTP/1\.1 200 OK"],
        negative_patterns=[r"not found"],
    )
    assert noisy.passed is False and noisy.noise_matches

    (tmp_path / "pos.txt").write_text("uid=0(root)\n", encoding="utf-8")
    (tmp_path / "neg.txt").write_text("403 Forbidden\n", encoding="utf-8")
    res = validate_evidence_files(
        workspace_root=tmp_path,
        success_file="pos.txt",
        negative_file="neg.txt",
        success_patterns=[r"uid=0"],
        negative_patterns=[r"403"],
    )
    assert res.passed is True

    # Symlink escape must fail
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("uid=0(root)\n", encoding="utf-8")
    (tmp_path / "sym.txt").symlink_to(outside)
    sym_res = validate_evidence_files(
        workspace_root=tmp_path,
        success_file="sym.txt",
        negative_file="neg.txt",
        success_patterns=[r"uid=0"],
        negative_patterns=[r"403"],
    )
    assert sym_res.passed is False

    chain = EvidenceCustodyChain(hmac_key=b"audit-secret")
    chain.append("f-1", b"proof-1")
    chain.append("f-2", b"proof-2")
    assert chain.verify() is True
    chain.entries[0].artifact_sha256 = "0" * 64
    assert chain.verify() is False


def test_versioned_opplan_dag_and_fact_revocation():
    plan = Plan(
        goal="Assess target",
        subtasks=[
            Subtask(id=1, description="Recon", agent="recon"),
            Subtask(id=2, description="Exploit", agent="exploit", blocked_by=[1], required_fact_ids=["fact-sqli"]),
            Subtask(id=3, description="Post-exploit", agent="exploit", blocked_by=[2]),
        ],
    )
    assert [t.id for t in plan.next_actionable_tasks()] == [1]
    plan.mark_complete(1, "found sqli", expected_revision=1)
    assert plan.plan_revision == 2
    assert plan.next_actionable_tasks() == []  # fact-sqli not yet recorded

    plan.add_fact("fact-sqli", "SQLi confirmed on /login", expected_revision=2)
    assert [t.id for t in plan.next_actionable_tasks()] == [2]

    with pytest.raises(PlanRevisionConflict):
        plan.mark_complete(2, "done", expected_revision=1)

    plan.mark_complete(2, "got shell", expected_revision=3)
    blocked = plan.revoke_plan_fact("fact-sqli", expected_revision=4)
    assert blocked == [2, 3]
    assert plan.subtasks[1].status == "blocked"
    assert plan.subtasks[2].status == "blocked"


def test_time_window_policy_and_finish_gate():
    base = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
    policy = TimeWindowPolicy(
        authorized_windows=(TimeWindow(base, base + timedelta(hours=4), "day-window"),),
        blackout_windows=(
            TimeWindow(base + timedelta(hours=1), base + timedelta(hours=2), "maintenance"),
        ),
    )
    assert policy.evaluate(base + timedelta(minutes=30)).allowed is True
    bw = policy.evaluate(base + timedelta(hours=1, minutes=15))
    assert bw.allowed is False and bw.resume_at == base + timedelta(hours=2)
    before = policy.evaluate(base - timedelta(hours=1))
    assert before.allowed is False and before.resume_at == base

    ledger = CoverageLedger()
    ledger.record("/api/login", "auth", "recon", CoverageOutcome.NEEDS_FOLLOW_UP, "ev", "check MFA")
    frontier = CoverageFrontier()
    frontier.register_cell("/api/login", "sqli", CellState.UNTESTED)

    gate = FinishGate()
    dec = gate.evaluate(
        active_workers=1,
        coverage_ledger=ledger,
        coverage_frontier=frontier,
        attack_chaining_considered=False,
        required_report_sections={"executive_summary": ""},
    )
    assert dec.allowed is False
    assert len(dec.blockers) == 5


def test_ctem_delta_refuses_resolved_on_incomplete_run():
    prev = [
        {"finding_type": "sqli", "target": "10.0.0.1", "endpoint": "/login"},
        {"finding_type": "xss", "target": "10.0.0.1", "endpoint": "/search"},
    ]
    curr = [
        {"finding_type": "sqli", "target": "10.0.0.1", "endpoint": "/login"},
        {"finding_type": "ssrf", "target": "10.0.0.1", "endpoint": "/fetch"},
    ]

    full = compute_ctem_delta(prev, curr, run_complete=True)
    assert len(full.unchanged) == 1
    assert len(full.new) == 1 and full.new[0].status == DeltaStatus.NEW
    assert len(full.resolved) == 1 and full.resolved[0].status == DeltaStatus.RESOLVED

    partial = compute_ctem_delta(prev, curr, run_complete=False)
    assert len(partial.resolved) == 0
    assert partial.unresolved_skipped_due_to_incomplete_run == 1


def test_workflow_engine_atomic_snapshot_checkpoint(tmp_path):
    WorkflowEngine.CHECKPOINT_DIR = tmp_path
    eng = WorkflowEngine(name="test-wf", target="10.0.0.1")
    eng.add_step("s1", "Scan", handler=lambda step, state: "ok")
    state = eng.run()
    assert state.status == "completed"
    assert (tmp_path / f"{eng.workflow_id}.json").exists()
    assert not (tmp_path / f"{eng.workflow_id}.json.tmp").exists()
