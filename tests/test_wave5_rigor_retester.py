from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from enum import Enum

import pytest

from clearwing.agent.capability_ledger import (
    CapabilityLedger,
    CapabilityStatus,
)
from clearwing.agent.coverage import (
    CellState,
    CoverageFrontier,
    CoverageLedger,
    CoverageOutcome,
)
from clearwing.agent.discovery_gate import (
    DiscoveryArtifact,
    DiscoveryGate,
)
from clearwing.agent.hypothesis import (
    HypothesisStatus,
    HypothesisStore,
)
from clearwing.agent.planner_progress import (
    PlannerProgressValidator,
)
from clearwing.agent.specialists.retester_agent import (
    FiveAxisCounterArgument,
    RetesterAgent,
    RetestSubmission,
    RetestVerdict,
)
from clearwing.agent.triage import (
    AdvisoryTriageClient,
    TriageCandidate,
    check_finding_proof_binding,
)
from clearwing.safety.scoring.dedup import (
    DedupRecord,
    FindingDeduplicator,
    compute_finding_fingerprint,
)

# ---------------------------------------------------------------------------
# 1. CoverageLedger & Active-SLAM CoverageFrontier
# ---------------------------------------------------------------------------


class TestCoverageLedgerAndFrontier:
    def test_coverage_ledger_records_negative_results_explicitly(self) -> None:
        ledger = CoverageLedger()
        r1 = ledger.record(
            surface="/api/v1/users",
            risk_area="idor",
            actor="alice",
            outcome=CoverageOutcome.NO_ISSUE_FOUND,
            evidence="tx-101: 403 Forbidden on cross-tenant GET",
            reason="Ownership check enforced server-side",
        )
        r2 = ledger.record(
            surface="/api/v1/export",
            risk_area="ssrf",
            actor="alice",
            outcome=CoverageOutcome.RULED_OUT,
            evidence="tx-102: allowlist rejects non-S3 hosts",
            reason="Host allowlist verified",
        )
        r3 = ledger.record(
            surface="/api/v1/upload",
            risk_area="xxe",
            actor="alice",
            outcome=CoverageOutcome.NOT_APPLICABLE,
            evidence="JSON-only parser",
            reason="Endpoint does not parse XML",
        )
        r4 = ledger.record(
            surface="/api/v1/admin",
            risk_area="authz",
            actor="bob",
            outcome=CoverageOutcome.NEEDS_FOLLOW_UP,
            evidence="tx-103: 500 error on role header",
            reason="Investigate 500 with debug headers",
        )

        assert r1.outcome == CoverageOutcome.NO_ISSUE_FOUND
        assert r2.outcome == CoverageOutcome.RULED_OUT
        assert r3.outcome == CoverageOutcome.NOT_APPLICABLE
        assert r4.outcome == CoverageOutcome.NEEDS_FOLLOW_UP

        negatives = ledger.negative_results()
        assert len(negatives) == 3
        assert all(n.outcome != CoverageOutcome.NEEDS_FOLLOW_UP for n in negatives)

        assert ledger.has_coverage("/api/v1/users", "idor", actor="alice") is True
        assert ledger.has_coverage("/api/v1/users", "idor", actor="bob") is False
        assert ledger.latest("/api/v1/admin", "authz") == r4
        assert ledger.summary() == {
            "no_issue_found": 1,
            "ruled_out": 1,
            "not_applicable": 1,
            "needs_follow_up": 1,
        }

    def test_coverage_ledger_rejects_empty_required_fields(self) -> None:
        ledger = CoverageLedger()
        with pytest.raises(ValueError, match="surface"):
            ledger.record("", "idor", "alice", CoverageOutcome.RULED_OUT, "ev", "reason")
        with pytest.raises(ValueError, match="reason"):
            ledger.record("/api", "idor", "alice", CoverageOutcome.RULED_OUT, "ev", "   ")

    def test_frontier_blocks_until_zero_untested_or_running_cells(self) -> None:
        frontier = CoverageFrontier()
        frontier.register_cell("/login", "sqli")
        frontier.register_cell("/login", "brute_force")
        frontier.register_cell("/profile", "idor")
        frontier.register_cell("/legacy", "xss")

        # Duplicate registration does not reset state
        frontier.set_state("/login", "sqli", CellState.RUNNING)
        frontier.register_cell("/login", "sqli")
        assert frontier.get_state("/login", "sqli") == CellState.RUNNING

        # UNTESTED prioritized before RUNNING
        uncovered = frontier.uncovered_cells(limit=2)
        assert uncovered == [("/login", "brute_force"), ("/profile", "idor")]
        assert frontier.uncovered_cells(limit=10) == [
            ("/login", "brute_force"),
            ("/profile", "idor"),
            ("/legacy", "xss"),
            ("/login", "sqli"),
        ]

        can_finish, blocking = frontier.can_complete_task()
        assert can_finish is False
        assert len(blocking) == 4

        # Transition all cells to terminal/waived states
        frontier.set_state("/login", "sqli", CellState.VERIFIED_CLEAN)
        frontier.set_state("/login", "brute_force", CellState.VULNERABLE)
        frontier.set_state("/profile", "idor", CellState.OUT_OF_SCOPE)

        # Still blocked by /legacy xss
        can_finish, blocking = frontier.can_complete_task()
        assert can_finish is False
        assert blocking == [("/legacy", "xss")]

        # Waiving the last cell allows completion
        frontier.set_state("/legacy", "xss", CellState.WAIVED, waiver_reason="Decommissioned")
        can_finish, blocking = frontier.can_complete_task()
        assert can_finish is True
        assert blocking == []
        assert frontier.uncovered_cells() == []


# ---------------------------------------------------------------------------
# 2. 5-Point Discovery Gate
# ---------------------------------------------------------------------------


class TestDiscoveryGate:
    def test_non_route_claims_bypass_gate(self) -> None:
        gate = DiscoveryGate()
        ok, missing = gate.evaluate(
            reason="Parameterized queries verified in handler",
            risk_area="sqli",
            artifact=None,
        )
        assert ok is True
        assert missing == []

    def test_route_exhaustion_claim_refused_without_artifact(self) -> None:
        gate = DiscoveryGate()
        ok, missing = gate.evaluate(
            reason="No other routes exist on this host",
            risk_area="auth",
            artifact=None,
        )
        assert ok is False
        assert len(missing) == 5
        assert any("wordlist_entries" in m for m in missing)
        assert "nested_paths_checked" in missing
        assert "params_discovered" in missing
        assert "http_methods_tested" in missing
        assert "static_docs_js_reviewed" in missing

    def test_risk_area_triggers_gate_and_reports_specific_missing_checks(self) -> None:
        gate = DiscoveryGate()
        partial = DiscoveryArtifact(
            wordlist_entries=25,
            nested_paths_checked=True,
            params_discovered=False,
            http_methods_tested=True,
            static_docs_js_reviewed=False,
        )
        ok, missing = gate.evaluate(
            reason="Done testing",
            risk_area="route_enumeration",
            artifact=partial,
        )
        assert ok is False
        assert missing == [
            "wordlist_entries (25 < 50)",
            "params_discovered",
            "static_docs_js_reviewed",
        ]

    def test_complete_five_point_artifact_passes_gate(self) -> None:
        gate = DiscoveryGate()
        full = DiscoveryArtifact(
            wordlist_entries=50,
            nested_paths_checked=True,
            params_discovered=True,
            http_methods_tested=True,
            static_docs_js_reviewed=True,
            notes="ffuf + swagger + app.bundle.js parsed",
        )
        ok, missing = gate.evaluate(
            reason="All endpoints enumerated and discovery exhausted",
            risk_area="api_discovery",
            artifact=full,
        )
        assert ok is True
        assert missing == []


# ---------------------------------------------------------------------------
# 3. Hypothesis Lifecycle
# ---------------------------------------------------------------------------


class TestHypothesisStore:
    def test_upsert_close_rejects_empty_close_reason(self) -> None:
        store = HypothesisStore()
        with pytest.raises(ValueError, match="close_reason"):
            store.upsert_hypothesis(
                "H-1",
                "T-1",
                "JWT alg=none bypass",
                status=HypothesisStatus.CLOSED,
                close_reason="   ",
            )

    def test_closed_hypothesis_blocks_dispatch_and_requires_dual_reopen_proof(self) -> None:
        store = HypothesisStore()
        hyp = store.upsert_hypothesis("H-1", "T-1", "IDOR on /orders/{id}")
        assert hyp.status == HypothesisStatus.OPEN
        assert store.can_dispatch_intent("H-1") == (True, "")

        store.upsert_hypothesis(
            "H-1",
            "T-1",
            "IDOR on /orders/{id}",
            status=HypothesisStatus.CLOSED,
            close_reason="403 enforced for all tested tenant IDs",
        )
        allowed, msg = store.can_dispatch_intent("H-1")
        assert allowed is False
        assert "closed" in msg.lower()

        # Cannot silently reopen via upsert_hypothesis
        with pytest.raises(ValueError, match="reopen_hypothesis"):
            store.upsert_hypothesis(
                "H-1",
                "T-1",
                "IDOR on /orders/{id}",
                status=HypothesisStatus.OPEN,
            )

        # Reopen requires BOTH new_evidence and reopen_reason
        with pytest.raises(ValueError, match="new_evidence"):
            store.reopen_hypothesis("H-1", new_evidence="", reopen_reason="Try PATCH method")
        with pytest.raises(ValueError, match="reopen_reason"):
            store.reopen_hypothesis("H-1", new_evidence="Found v2 route", reopen_reason="  ")

        reopened = store.reopen_hypothesis(
            "H-1",
            new_evidence="Discovered /api/v2/orders/{id} in bundle.js",
            reopen_reason="v2 endpoint may lack tenant check",
        )
        assert reopened.status == HypothesisStatus.OPEN
        assert reopened.reopen_count == 1
        assert reopened.close_reason == ""
        assert len(reopened.history) == 3
        assert store.can_dispatch_intent("H-1") == (True, "")


# ---------------------------------------------------------------------------
# 4. Exploitation Capability Ledger
# ---------------------------------------------------------------------------


class TestCapabilityLedger:
    def test_held_without_proof_is_unverified_and_cannot_satisfy_goal(self) -> None:
        ledger = CapabilityLedger(strict=False)
        rec = ledger.record_capability(
            "cap-1",
            status=CapabilityStatus.HELD,
            holder="unauth",
            verb="read",
            obj="admin_tokens",
            evidence="claimed without reference",
        )
        assert rec.verified is False
        assert ledger.can_satisfy_goal("cap-1") is False

    def test_held_with_unknown_proving_id_is_unverified(self) -> None:
        ledger = CapabilityLedger(strict=False)
        rec = ledger.record_capability(
            "cap-2",
            status=CapabilityStatus.HELD,
            holder="user_a",
            verb="impersonate",
            obj="admin",
            proving_ids=["fact-999"],
            traffic_refs=["tx-999"],
            known_proving_ids={"fact-1"},
            known_traffic_refs={"tx-1"},
        )
        assert rec.verified is False
        assert ledger.can_satisfy_goal("cap-2") is False

    def test_held_with_valid_proving_id_or_traffic_ref_satisfies_goal(self) -> None:
        ledger = CapabilityLedger(strict=True)
        rec_fact = ledger.record_capability(
            "cap-3",
            status=CapabilityStatus.HELD,
            holder="user_a",
            verb="read",
            obj="user_b_invoice",
            proving_ids=["fact-1"],
            known_proving_ids={"fact-1", "fact-2"},
        )
        rec_tx = ledger.record_capability(
            "cap-4",
            status=CapabilityStatus.HELD,
            holder="user_a",
            verb="write",
            obj="webhook_url",
            traffic_refs=["tx-42"],
            known_traffic_refs={"tx-42"},
        )
        assert rec_fact.verified is True
        assert rec_tx.verified is True
        assert ledger.can_satisfy_goal("cap-3") is True
        assert ledger.can_satisfy_goal("cap-4") is True

        # Strict mode rejects unverified HELD
        with pytest.raises(ValueError, match="unverified HELD"):
            ledger.record_capability(
                "cap-5",
                status=CapabilityStatus.HELD,
                holder="user_a",
                verb="exec",
                obj="shell",
                proving_ids=["missing-fact"],
                known_proving_ids={"fact-1"},
            )

        # REQUIRED / CLOSED cannot satisfy goals
        req = ledger.record_capability(
            "cap-req",
            status=CapabilityStatus.REQUIRED,
            holder="user_a",
            verb="exec",
            obj="root_shell",
        )
        assert req.verified is False
        assert ledger.can_satisfy_goal("cap-req") is False


# ---------------------------------------------------------------------------
# 5. Planner Progress Validator
# ---------------------------------------------------------------------------


class _FakeTaskStatus(str, Enum):
    RUNNING = "running"
    BLOCKED = "blocked"
    PAUSED = "paused"
    COMPLETED = "completed"
    PENDING = "pending"


@dataclass
class _FakeTask:
    task_id: str
    title: str
    status: _FakeTaskStatus
    checkpoint: str = ""
    cold_eligible: bool = False
    parent_id: str | None = None


class _SQLiteTaskGraph:
    """Minimal DB-backed task graph for testing live DB verification."""

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")
        self._conn.execute(
            """
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                checkpoint TEXT NOT NULL,
                cold_eligible INTEGER NOT NULL,
                parent_id TEXT
            )
            """
        )

    def add(self, task: _FakeTask) -> None:
        self._conn.execute(
            "INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?)",
            (
                task.task_id,
                task.title,
                task.status.value,
                task.checkpoint,
                1 if task.cold_eligible else 0,
                task.parent_id,
            ),
        )
        self._conn.commit()

    def get_task(self, task_id: str) -> _FakeTask | None:
        row = self._conn.execute(
            "SELECT task_id, title, status, checkpoint, cold_eligible, parent_id "
            "FROM tasks WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        if row is None:
            return None
        return _FakeTask(
            task_id=row[0],
            title=row[1],
            status=_FakeTaskStatus(row[2]),
            checkpoint=row[3],
            cold_eligible=bool(row[4]),
            parent_id=row[5],
        )

    def list_tasks(self, *, include_cold: bool = False) -> list[_FakeTask]:
        sql = (
            "SELECT task_id, title, status, checkpoint, cold_eligible, parent_id FROM tasks"
            if include_cold
            else (
                "SELECT task_id, title, status, checkpoint, cold_eligible, parent_id "
                "FROM tasks WHERE cold_eligible = 0"
            )
        )
        rows = self._conn.execute(sql).fetchall()
        return [
            _FakeTask(
                task_id=r[0],
                title=r[1],
                status=_FakeTaskStatus(r[2]),
                checkpoint=r[3],
                cold_eligible=bool(r[4]),
                parent_id=r[5],
            )
            for r in rows
        ]


class TestPlannerProgressValidator:
    def test_report_planning_wait_verifies_db_existence_and_status(self) -> None:
        graph = _SQLiteTaskGraph()
        graph.add(_FakeTask("T-plan", "Planner", _FakeTaskStatus.RUNNING))
        graph.add(_FakeTask("T-run", "Active scan", _FakeTaskStatus.RUNNING))
        graph.add(_FakeTask("T-blk", "Blocked auth", _FakeTaskStatus.BLOCKED))
        graph.add(_FakeTask("T-pau", "Paused fuzzer", _FakeTaskStatus.PAUSED))
        graph.add(_FakeTask("T-done", "Finished recon", _FakeTaskStatus.COMPLETED))

        validator = PlannerProgressValidator()

        # Valid wait on RUNNING + BLOCKED + PAUSED
        ok = validator.report_planning_wait(
            graph,
            "T-plan",
            ["T-run", "T-blk", "T-pau"],
            "Waiting for prerequisite scans to settle",
        )
        assert ok.accepted is True
        assert ok.missing_ids == ()
        assert ok.non_waiting_ids == ()

        # Rejects missing and COMPLETED prerequisites
        bad = validator.report_planning_wait(
            graph,
            "T-plan",
            ["T-run", "T-missing", "T-done"],
            "Waiting on stale prereqs",
        )
        assert bad.accepted is False
        assert bad.missing_ids == ("T-missing",)
        assert bad.non_waiting_ids == ("T-done",)

    def test_list_planning_continuations_searches_graph_wide_including_cold(self) -> None:
        graph = _SQLiteTaskGraph()
        graph.add(_FakeTask("T-plan", "Planner", _FakeTaskStatus.RUNNING))
        graph.add(
            _FakeTask(
                "T-cold",
                "GraphQL introspection",
                _FakeTaskStatus.BLOCKED,
                checkpoint="Paused after rate limit on /graphql",
                cold_eligible=True,
                parent_id="T-other-branch",
            )
        )
        graph.add(
            _FakeTask(
                "T-warm",
                "OAuth callback",
                _FakeTaskStatus.PAUSED,
                checkpoint="Pending redirect_uri test",
                cold_eligible=False,
            )
        )
        graph.add(_FakeTask("T-done", "Completed port scan", _FakeTaskStatus.COMPLETED))

        validator = PlannerProgressValidator()
        all_conts = validator.list_planning_continuations(graph, "T-plan")
        ids = {c.task_id for c in all_conts}
        assert ids == {"T-cold", "T-warm"}
        cold_item = next(c for c in all_conts if c.task_id == "T-cold")
        assert cold_item.cold_eligible is True

        filtered = validator.list_planning_continuations(graph, "T-plan", query="graphql")
        assert [c.task_id for c in filtered] == ["T-cold"]


# ---------------------------------------------------------------------------
# 6. RetesterAgent
# ---------------------------------------------------------------------------


class TestRetesterAgent:
    @staticmethod
    def _full_counter() -> FiveAxisCounterArgument:
        return FiveAxisCounterArgument(
            reachability="Endpoint /api/v1/export reachable over HTTPS from standard user",
            preconditions="Requires low-privilege authenticated session token",
            reproducibility="Reproduced 3/3 times with clean session",
            scope="Target host api.example.com explicitly in scope",
            claimed_impact="Cross-tenant PII disclosure confirmed in response body",
        )

    def test_retest_fixed_auto_transitions_when_valid(self) -> None:
        agent = RetesterAgent()
        sub = RetestSubmission(
            finding_id="F-100",
            verdict=RetestVerdict.FIXED,
            negative_control_evidence="Control user receives 200 on own record; 403 on other",
            counter_argument=self._full_counter(),
        )
        new_status, errors = agent.validate_and_apply(sub, "open")
        assert new_status == "fixed"
        assert errors == []

    def test_retest_rejects_missing_negative_control_and_axes(self) -> None:
        agent = RetesterAgent()
        incomplete = FiveAxisCounterArgument(
            reachability="reachable",
            preconditions="",
            reproducibility="reproducible",
            scope="   ",
            claimed_impact="high",
        )
        sub = RetestSubmission(
            finding_id="F-101",
            verdict=RetestVerdict.REPRODUCED,
            negative_control_evidence="",
            counter_argument=incomplete,
        )
        new_status, errors = agent.validate_and_apply(sub, "open")
        assert new_status == "open"
        assert errors == [
            "missing negative_control_evidence",
            "missing counter_argument.preconditions",
            "missing counter_argument.scope",
        ]

    def test_retest_inconclusive_preserves_status_without_requiring_axes(self) -> None:
        agent = RetesterAgent()
        empty_axes = FiveAxisCounterArgument("", "", "", "", "")
        sub = RetestSubmission(
            finding_id="F-102",
            verdict=RetestVerdict.INCONCLUSIVE,
            negative_control_evidence="",
            counter_argument=empty_axes,
            notes="Staging environment returned 503 during retest window",
        )
        new_status, errors = agent.validate_and_apply(sub, "confirmed")
        assert new_status == "confirmed"
        assert errors == []

    def test_retest_reproduced_reopens_previously_fixed_finding(self) -> None:
        agent = RetesterAgent()
        sub = RetestSubmission(
            finding_id="F-103",
            verdict=RetestVerdict.REPRODUCED,
            negative_control_evidence="Benign input returns 200; payload triggers leak",
            counter_argument=self._full_counter(),
        )
        new_status, errors = agent.validate_and_apply(sub, "fixed")
        assert new_status == "open"
        assert errors == []


# ---------------------------------------------------------------------------
# 7. 3-Axis Fingerprint, AdvisoryTriageClient & Proof Binding
# ---------------------------------------------------------------------------


class TestDedupFingerprintAndTriage:
    def test_compute_finding_fingerprint_deterministic_and_returns_none_on_ambiguous(self) -> None:
        fp1 = compute_finding_fingerprint(
            "SQL Injection", "https://api.example.com/", "/v1//users/"
        )
        fp2 = compute_finding_fingerprint(
            "sql-injection", "HTTPS://API.EXAMPLE.COM", "/v1/users"
        )
        assert fp1 is not None
        assert len(fp1) == 64
        assert fp1 == fp2

        assert compute_finding_fingerprint("", "api.example.com", "/v1/users") is None
        assert compute_finding_fingerprint("xss", "unknown", "/v1/users") is None
        assert compute_finding_fingerprint("xss", "api.example.com", "N/A") is None
        assert compute_finding_fingerprint("idor", "api.example.com", "multiple") is None

    def test_existing_deduplicator_remains_compatible(self) -> None:
        dedup = FindingDeduplicator()
        f1 = DedupRecord(
            id="1", title="SQL Injection in login", description="d", severity="high", target="t"
        )
        f2 = DedupRecord(
            id="2", title="SQL Injection in login", description="d", severity="high", target="t"
        )
        result = dedup.deduplicate([f1, f2])
        assert len(result) == 1
        assert f2.duplicate_of == "1"

    def test_advisory_triage_closed_list_top10_and_threshold(self) -> None:
        existing = [
            TriageCandidate(
                finding_id=f"F-{i}",
                title=f"Finding {i}",
                vuln_class="idor",
                asset_key="api.example.com",
                endpoint_or_param=f"/v1/item/{i}",
            )
            for i in range(15)
        ]
        candidate = TriageCandidate(
            finding_id="NEW-1",
            title="Finding 2",
            vuln_class="idor",
            asset_key="api.example.com",
            endpoint_or_param="/v1/item/2",
        )

        # Classifier attempts to return an out-of-list ID (F-14) and an in-list ID (F-2)
        seen_shortlist_len: list[int] = []

        def _mock_classifier(
            _cand: TriageCandidate, shortlist: object
        ) -> dict[str, float]:
            assert isinstance(shortlist, tuple)
            seen_shortlist_len.append(len(shortlist))
            return {"F-14": 0.99, "F-2": 0.62, "INVENTED": 1.0}

        client = AdvisoryTriageClient(threshold=0.5, classifier_fn=_mock_classifier)
        decision = client.classify(candidate, existing)
        assert seen_shortlist_len == [10]
        assert decision.is_duplicate is True
        assert decision.matched_finding_id == "F-2"
        assert decision.probability == pytest.approx(0.62)
        assert decision.failed_open is False

        # Below calibrated threshold 0.5 -> not duplicate
        low_client = AdvisoryTriageClient(
            threshold=0.5, classifier_fn=lambda _c, _s: {"F-2": 0.49}
        )
        low_decision = low_client.classify(candidate, existing)
        assert low_decision.is_duplicate is False
        assert low_decision.matched_finding_id is None

    def test_advisory_triage_fails_open_on_classifier_error(self) -> None:
        def _boom(_cand: TriageCandidate, _shortlist: object) -> dict[str, float]:
            raise RuntimeError("LLM timeout")

        client = AdvisoryTriageClient(classifier_fn=_boom)
        candidate = TriageCandidate(finding_id="NEW", title="XSS")
        existing = [TriageCandidate(finding_id="F-1", title="XSS")]

        decision = client.classify(candidate, existing)
        assert decision.is_duplicate is False
        assert decision.matched_finding_id is None
        assert decision.failed_open is True
        assert "failed open" in decision.reason.lower()

    def test_check_finding_proof_binding(self) -> None:
        # HTTP finding requires traffic_ref
        ok, err = check_finding_proof_binding(
            is_http=True, traffic_refs=[], observed_fact_ids=["fact-1"]
        )
        assert ok is False
        assert "traffic_ref" in err

        ok, err = check_finding_proof_binding(
            is_http=True, traffic_refs=["tx-100"], observed_fact_ids=[]
        )
        assert ok is True
        assert err == ""

        # Non-HTTP finding accepts observed_fact_id or traffic_ref, rejects neither
        ok, err = check_finding_proof_binding(
            is_http=False, traffic_refs=[], observed_fact_ids=[]
        )
        assert ok is False
        assert "observed_fact_id" in err

        ok, err = check_finding_proof_binding(
            is_http=False, traffic_refs=[], observed_fact_ids=["fact-42"]
        )
        assert ok is True
        assert err == ""
