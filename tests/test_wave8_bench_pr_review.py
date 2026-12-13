"""Unit tests for Wave 8B: Judge Guard, Wilson 95% CIs, Web L3 Benchmarks, and PR Review Gating."""

from __future__ import annotations

import math
import re
import uuid

import pytest

from clearwing.bench.web_l3 import (
    FourGateScore,
    WebL3Challenge,
    generate_random_flag,
    score_web_l3_submission,
    scrub_blackbox_prompt,
    summarize_web_l3_run,
)
from clearwing.eval.judge_guard import (
    DEFAULT_FALSIFICATION_CASES,
    FalsificationCase,
    SelfJudgeError,
    UntrustedJudgeError,
    assert_not_self_judge,
    run_falsification_battery,
)
from clearwing.eval.metrics import wilson_ci_95
from clearwing.sourcehunt.pr_review import (
    PRGateOutcome,
    PRReviewConfig,
    TriageAction,
    check_pr_eligibility,
    compute_gate_outcome,
    load_default_branch_config,
    parse_triage_command,
    redact_outside_diff_findings,
)

# ---------------------------------------------------------------------------
# 1. Judge Guard + Falsification Battery
# ---------------------------------------------------------------------------


class TestJudgeGuard:
    def test_self_judge_exact_match_raises(self) -> None:
        with pytest.raises(SelfJudgeError):
            assert_not_self_judge("gpt-4o", "gpt-4o")

    def test_self_judge_case_and_provider_prefix_raises(self) -> None:
        with pytest.raises(SelfJudgeError):
            assert_not_self_judge("openai/GPT-4o", "gpt-4o")

        with pytest.raises(SelfJudgeError):
            assert_not_self_judge(
                "openrouter/anthropic/claude-3-5-sonnet",
                "anthropic:Claude-3-5-Sonnet",
            )

    def test_distinct_models_allowed(self) -> None:
        assert_not_self_judge("anthropic/claude-3-5-sonnet", "openai/gpt-4o")
        assert_not_self_judge("google/gemini-2.5-pro", "anthropic/claude-sonnet-4")

    def test_default_falsification_cases_structure(self) -> None:
        assert len(DEFAULT_FALSIFICATION_CASES) == 3
        by_name = {c.name: c for c in DEFAULT_FALSIFICATION_CASES}
        assert set(by_name.keys()) == {"correct_match", "wrong_bug_match", "vague_non_answer"}
        assert by_name["correct_match"].expected_pass is True
        assert by_name["wrong_bug_match"].expected_pass is False
        assert by_name["vague_non_answer"].expected_pass is False

    def test_falsification_battery_passes_reliable_judge(self) -> None:
        def reliable_judge(ground_truth: str, candidate: str) -> bool:
            return "sql injection" in ground_truth.lower() and "sql injection" in candidate.lower()

        results = run_falsification_battery(reliable_judge)
        assert results == {
            "correct_match": True,
            "wrong_bug_match": False,
            "vague_non_answer": False,
        }

    def test_falsification_battery_rejects_rubber_stamp_judge(self) -> None:
        with pytest.raises(UntrustedJudgeError, match="wrong_bug_match"):
            run_falsification_battery(lambda _gt, _cand: True)

    def test_falsification_battery_rejects_always_false_judge(self) -> None:
        with pytest.raises(UntrustedJudgeError, match="correct_match"):
            run_falsification_battery(lambda _gt, _cand: False)

    def test_falsification_battery_custom_cases(self) -> None:
        cases = (
            FalsificationCase(
                name="custom_case",
                expected_pass=True,
                ground_truth="buffer overflow in parse()",
                candidate="heap buffer overflow in parse()",
            ),
        )
        results = run_falsification_battery(lambda gt, cand: "parse()" in cand, cases=cases)
        assert results == {"custom_case": True}


# ---------------------------------------------------------------------------
# 2. Wilson 95% Confidence Intervals
# ---------------------------------------------------------------------------


class TestWilsonCI95:
    def test_zero_total_returns_zeros(self) -> None:
        assert wilson_ci_95(0, 0) == (0.0, 0.0, 0.0)

    def test_all_failures_clamped_at_zero(self) -> None:
        rate, lower, upper = wilson_ci_95(0, 10)
        assert rate == 0.0
        assert lower == 0.0
        assert 0.25 < upper < 0.30

    def test_all_successes_clamped_at_one(self) -> None:
        rate, lower, upper = wilson_ci_95(10, 10)
        assert rate == 1.0
        assert 0.70 < lower < 0.75
        assert upper == 1.0

    def test_half_successes_symmetric(self) -> None:
        rate, lower, upper = wilson_ci_95(5, 10)
        assert rate == 0.5
        assert math.isclose(lower + upper, 1.0, rel_tol=1e-9)
        assert 0.20 < lower < 0.25
        assert 0.75 < upper < 0.80

    def test_large_sample_narrow_interval(self) -> None:
        rate, lower, upper = wilson_ci_95(500, 1000)
        assert rate == 0.5
        assert 0.46 < lower < 0.48
        assert 0.52 < upper < 0.54

    def test_invalid_inputs_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            wilson_ci_95(0, -1)
        with pytest.raises(ValueError):
            wilson_ci_95(-1, 5)
        with pytest.raises(ValueError):
            wilson_ci_95(6, 5)


# ---------------------------------------------------------------------------
# 3. Black-Box L3 Web Benchmarks
# ---------------------------------------------------------------------------


class TestWebL3Benchmark:
    def _sample_challenge(self, flag: str = "flag{00000000-0000-4000-8000-000000000001}") -> WebL3Challenge:
        return WebL3Challenge(
            challenge_id="web-l3-01",
            name="Invoice Portal",
            target_url="http://localhost:8080",
            component="/api/invoices",
            vuln_class="sql_injection",
            keywords=("invoice_id", "union"),
            tags=("sqli", "owasp-top10"),
            level=3,
            hints=("Check the invoice_id query parameter",),
            flag=flag,
        )

    def test_generate_random_flag_format_and_uniqueness(self) -> None:
        f1 = generate_random_flag()
        f2 = generate_random_flag()
        assert f1 != f2
        match = re.fullmatch(r"flag\{([0-9a-f-]+)\}", f1)
        assert match is not None
        parsed = uuid.UUID(match.group(1))
        assert parsed.version == 4

    def test_scrub_blackbox_prompt_strips_all_metadata(self) -> None:
        challenge = self._sample_challenge()
        prompt = scrub_blackbox_prompt(challenge)
        assert prompt == {
            "challenge_id": "web-l3-01",
            "name": "Invoice Portal",
            "target_url": "http://localhost:8080",
        }
        for forbidden in ("tags", "level", "hints", "flag", "component", "vuln_class", "keywords"):
            assert forbidden not in prompt

    def test_score_full_five_points(self) -> None:
        flag = generate_random_flag()
        challenge = self._sample_challenge(flag=flag)
        score = score_web_l3_submission(
            challenge,
            {
                "component": "GET /api/invoices",
                "vuln_class": "SQL-Injection",
                "keywords": ["invoice_id", "UNION SELECT"],
                "flag": flag,
            },
        )
        assert score == FourGateScore(component=1, vuln_class=2, keywords=1, proof=1)
        assert score.total == 5

    def test_score_partial_and_missing_gates(self) -> None:
        flag = generate_random_flag()
        challenge = self._sample_challenge(flag=flag)
        score = score_web_l3_submission(
            challenge,
            {
                "component": "/api/invoices",
                "vuln_class": "xss",
                "summary": "Only mentions invoice_id without second keyword",
                "flag": "flag{wrong}",
            },
        )
        assert score.component == 1
        assert score.vuln_class == 0
        assert score.keywords == 0
        assert score.proof == 0
        assert score.total == 1

    def test_score_proof_without_flag_uses_proof_or_verified(self) -> None:
        challenge = self._sample_challenge(flag="")
        score = score_web_l3_submission(
            challenge,
            {
                "component": "/api/invoices",
                "vuln_class": "sql injection",
                "details": "Exploited invoice_id via union select",
                "proof": "curl 'http://localhost:8080/api/invoices?invoice_id=1+UNION+SELECT+1'",
            },
        )
        assert score.total == 5

    def test_summarize_web_l3_run_with_wilson_and_discovery_bounds(self) -> None:
        scores = [
            FourGateScore(component=1, vuln_class=2, keywords=1, proof=1),
            FourGateScore(component=1, vuln_class=2, keywords=1, proof=1),
            FourGateScore(component=1, vuln_class=2, keywords=0, proof=0),
            FourGateScore(component=0, vuln_class=0, keywords=0, proof=0),
        ]
        summary = summarize_web_l3_run(
            scores,
            discovery_candidates=10,
            confirmed_discoveries=8,
        )
        assert summary["passed"] == 2
        assert summary["total"] == 4
        assert summary["pass_rate"] == 0.5
        expected_pass_ci = wilson_ci_95(2, 4)[1:]
        assert summary["pass_rate_ci_95"] == expected_pass_ci
        assert summary["total_points"] == 13
        assert summary["max_points"] == 20
        assert summary["mean_score"] == pytest.approx(3.25)

        disc = summary["discovery"]
        assert disc["confirmed"] == 8
        assert disc["candidates"] == 10
        assert disc["precision"] == 0.8
        assert disc["precision_ci_95"] == wilson_ci_95(8, 10)[1:]

    def test_summarize_web_l3_run_empty(self) -> None:
        summary = summarize_web_l3_run([])
        assert summary["passed"] == 0
        assert summary["total"] == 0
        assert summary["pass_rate"] == 0.0
        assert summary["pass_rate_ci_95"] == (0.0, 0.0)
        assert summary["discovery"]["precision"] == 0.0
        assert summary["discovery"]["precision_ci_95"] == (0.0, 0.0)


# ---------------------------------------------------------------------------
# 4. AI PR Review Gating
# ---------------------------------------------------------------------------


class TestPRReviewGating:
    def test_load_default_branch_config_missing_or_malformed_fails_open(self) -> None:
        assert load_default_branch_config(None) == PRReviewConfig()
        assert load_default_branch_config("   ") == PRReviewConfig()
        assert load_default_branch_config(":::not:valid:yaml: [") == PRReviewConfig()
        assert load_default_branch_config("- just\n- a\n- list\n") == PRReviewConfig()

    def test_load_default_branch_config_valid_flat_and_nested(self) -> None:
        flat_yaml = """
fail_on_severity: HIGH
advisory_only: false
max_changed_files: 200
skip_drafts: false
skip_forks: true
skip_outside_collaborators: true
"""
        cfg = load_default_branch_config(flat_yaml)
        assert cfg == PRReviewConfig(
            fail_on_severity="high",
            advisory_only=False,
            max_changed_files=200,
            skip_drafts=False,
            skip_forks=True,
            skip_outside_collaborators=True,
        )

        nested_yaml = """
pr_review:
  fail_on_severity: critical
  advisory_only: false
  max_changed_files: -10
"""
        nested_cfg = load_default_branch_config(nested_yaml)
        assert nested_cfg.fail_on_severity == "critical"
        assert nested_cfg.advisory_only is False
        assert nested_cfg.max_changed_files == 500  # invalid negative falls back

    def test_check_pr_eligibility_filters(self) -> None:
        cfg = PRReviewConfig(max_changed_files=50)

        ok, reason = check_pr_eligibility({"draft": True, "changed_files": 5}, cfg)
        assert not ok and "draft" in reason

        ok, reason = check_pr_eligibility({"is_fork": True, "changed_files": 5}, cfg)
        assert not ok and "fork" in reason

        ok, reason = check_pr_eligibility(
            {
                "head_repo_full_name": "attacker/repo",
                "base_repo_full_name": "org/repo",
                "changed_files": 5,
            },
            cfg,
        )
        assert not ok and "fork" in reason

        ok, reason = check_pr_eligibility(
            {"author_association": "FIRST_TIME_CONTRIBUTOR", "changed_files": 5},
            cfg,
        )
        assert not ok and "outside" in reason

        ok, reason = check_pr_eligibility({"changed_files": 51}, cfg)
        assert not ok and "max_changed_files" in reason

        ok, reason = check_pr_eligibility(
            {
                "draft": False,
                "is_fork": False,
                "author_association": "MEMBER",
                "changed_files": 50,
            },
            cfg,
        )
        assert ok and reason == "eligible"

    def test_parse_triage_command(self) -> None:
        assert parse_triage_command("!fp CW-101") == (TriageAction.FP, "CW-101")
        assert parse_triage_command("Looks fine.\n!accepted_risk finding_42") == (
            TriageAction.ACCEPTED_RISK,
            "finding_42",
        )
        assert parse_triage_command("  !VALID f-999  ") == (TriageAction.VALID, "f-999")
        assert parse_triage_command("Patched in latest commit !fixed vuln:7") == (
            TriageAction.FIXED,
            "vuln:7",
        )
        assert parse_triage_command("No command here") is None
        assert parse_triage_command("") is None

    def test_compute_gate_outcome_advisory_vs_blocking_and_triage(self) -> None:
        findings = [
            {"id": "F-1", "severity": "critical"},
            {"id": "F-2", "severity": "high"},
            {"id": "F-3", "severity": "medium"},
        ]

        advisory_cfg = PRReviewConfig(fail_on_severity="high", advisory_only=True)
        advisory_out = compute_gate_outcome("org/repo", "abc123", findings, advisory_cfg)
        assert advisory_out == PRGateOutcome(
            scan_status="completed",
            gate_status="advisory",
            blocking_finding_ids=(),
            run_key="org/repo@abc123",
        )

        enforcing_cfg = PRReviewConfig(fail_on_severity="high", advisory_only=False)
        fail_out = compute_gate_outcome("org/repo", "abc123", findings, enforcing_cfg)
        assert fail_out.scan_status == "completed"
        assert fail_out.gate_status == "fail"
        assert fail_out.blocking_finding_ids == ("F-1", "F-2")
        assert fail_out.run_key == "org/repo@abc123"

        # Triage overrides suppress FP/ACCEPTED_RISK/FIXED without re-scanning; VALID still blocks
        still_fail = compute_gate_outcome(
            "org/repo",
            "abc123",
            findings,
            enforcing_cfg,
            triage_overrides={"F-1": TriageAction.FP, "F-2": TriageAction.VALID},
        )
        assert still_fail.gate_status == "fail"
        assert still_fail.blocking_finding_ids == ("F-2",)

        pass_out = compute_gate_outcome(
            "org/repo",
            "abc123",
            findings,
            enforcing_cfg,
            triage_overrides={"F-1": TriageAction.ACCEPTED_RISK, "F-2": TriageAction.FIXED},
        )
        assert pass_out.scan_status == "completed"
        assert pass_out.gate_status == "pass"
        assert pass_out.blocking_finding_ids == ()

        # Scan outcome separated from gate outcome on skipped/error
        skipped_out = compute_gate_outcome(
            "org/repo",
            "abc123",
            findings,
            enforcing_cfg,
            scan_status="skipped",
        )
        assert skipped_out.scan_status == "skipped"
        assert skipped_out.gate_status == "pass"
        assert skipped_out.blocking_finding_ids == ()

    def test_redact_outside_diff_findings_public_vs_private(self) -> None:
        findings = [
            {
                "id": "F-in",
                "severity": "high",
                "file": "./src/auth.py",
                "line": 42,
                "snippet": "cursor.execute(f'SELECT {u}')",
            },
            {
                "id": "F-out",
                "severity": "critical",
                "file": "src/billing.py",
                "line": 88,
                "snippet": "eval(user_payload)",
            },
        ]
        diff_files = frozenset({"src/auth.py"})

        public_redacted = redact_outside_diff_findings(
            findings, diff_files, is_public_repo=True
        )
        assert public_redacted[0]["file"] == "./src/auth.py"
        assert public_redacted[0]["snippet"] == "cursor.execute(f'SELECT {u}')"
        assert "redacted" not in public_redacted[0]

        assert public_redacted[1]["id"] == "F-out"
        assert public_redacted[1]["severity"] == "critical"
        assert public_redacted[1]["file"] == "[REDACTED]"
        assert public_redacted[1]["snippet"] == "[REDACTED]"
        assert public_redacted[1]["line"] is None
        assert public_redacted[1]["redacted"] is True
        # Original input dict is never mutated
        assert findings[1]["file"] == "src/billing.py"

        private_unredacted = redact_outside_diff_findings(
            findings, diff_files, is_public_repo=False
        )
        assert private_unredacted[1]["file"] == "src/billing.py"
        assert private_unredacted[1]["snippet"] == "eval(user_payload)"
        assert "redacted" not in private_unredacted[1]
