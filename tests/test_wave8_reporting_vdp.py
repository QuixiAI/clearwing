"""Unit tests for Wave 8A: reporting honesty, serialization hardening, VDP reviewer, verify.sh."""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from clearwing.reporting.quality import (
    ProofQuality,
    VerificationTriState,
    csv_safe_cell,
    export_findings_csv,
    fenced_block,
    is_stale,
    render_coverage_gaps,
    render_quality_bullets,
    safe_finding_filename,
    truncate_markdown_balanced,
)
from clearwing.reporting.report_generator import ReportGenerator
from clearwing.sourcehunt.vdp_reviewer import (
    VDP_CRITERIA,
    ProgramRuleFile,
    VDPReviewer,
    load_program_rules,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestProofQualityAndHonesty:
    def test_is_stale(self) -> None:
        fresh = ProofQuality(
            verification_state=VerificationTriState.PRESENT,
            poe_level="PoE-3",
            evidence_version=2,
            report_evidence_version=2,
        )
        stale = ProofQuality(
            verification_state=VerificationTriState.PRESENT,
            poe_level="PoE-3",
            evidence_version=3,
            report_evidence_version=2,
        )
        assert is_stale(fresh) is False
        assert is_stale(stale) is True

    def test_unavailable_never_renders_as_unverified(self) -> None:
        quality = ProofQuality(
            verification_state=VerificationTriState.UNAVAILABLE,
            poe_level="PoE-1",
            confidence_rationale="Static taint path confirmed; sandbox offline",
            counterevidence="No live exploit execution observed",
            evidence_version=4,
            report_evidence_version=2,
            bound_traffic_count=0,
        )
        rendered = render_quality_bullets(quality)
        assert "unverified" not in rendered.lower()
        assert "unavailable" in rendered.lower()
        assert "no bound traffic evidence" in rendered.lower()
        assert "stale" in rendered.lower()
        assert "v2" in rendered and "v4" in rendered
        assert "Static taint path confirmed; sandbox offline" in rendered
        assert "No live exploit execution observed" in rendered

    def test_present_and_missing_states(self) -> None:
        present = ProofQuality(
            verification_state=VerificationTriState.PRESENT,
            poe_level="PoE-4",
            bound_traffic_count=3,
        )
        rendered_present = render_quality_bullets(present)
        assert "verified" in rendered_present.lower()
        assert "3 bound traffic record(s)" in rendered_present
        assert "stale" not in rendered_present.lower()

        missing = ProofQuality(
            verification_state=VerificationTriState.MISSING,
            poe_level="PoE-0",
        )
        rendered_missing = render_quality_bullets(missing)
        assert "unverified" in rendered_missing.lower()
        assert "no bound traffic evidence" in rendered_missing.lower()

    def test_render_coverage_gaps_and_limit(self) -> None:
        assert "No coverage gaps" in render_coverage_gaps([])
        gaps = [(f"/api/v{i}", f"timeout {i}") for i in range(5)]
        rendered = render_coverage_gaps(gaps, limit=2)
        assert "/api/v0" in rendered
        assert "/api/v1" in rendered
        assert "/api/v2" not in rendered
        assert "3 more coverage gap(s) omitted (limit=2)" in rendered


class TestMarkdownAndCsvHardening:
    def test_fenced_block_expands_beyond_inner_backticks(self) -> None:
        plain = fenced_block("print(1)", lang="python")
        assert plain.startswith("```python\n")
        assert plain.endswith("\n```")

        nested = fenced_block("before\n```\ninside\n```\nafter", lang="md")
        assert nested.startswith("````md\n")
        assert nested.endswith("\n````")

        deep = fenced_block("`````five`````", lang="txt")
        assert deep.startswith("``````txt\n")
        assert deep.endswith("\n``````")

    def test_truncate_markdown_balanced_closes_open_fence(self) -> None:
        body = "Intro\n```python\n" + ("x = 1\n" * 100) + "```\n"
        truncated = truncate_markdown_balanced(body, max_bytes=120)
        assert len(truncated.encode("utf-8")) <= 120
        assert truncated.count("```") % 2 == 0
        assert "Truncated" in truncated

    def test_truncate_markdown_balanced_utf8_boundary(self) -> None:
        # 4-byte emoji + 3-byte CJK characters
        text = "🔒安全テスト" * 40
        truncated = truncate_markdown_balanced(text, max_bytes=100)
        encoded = truncated.encode("utf-8")
        assert len(encoded) <= 100
        # Decodes cleanly without surrogate/replacement errors
        assert encoded.decode("utf-8") == truncated

    def test_truncate_markdown_balanced_short_unchanged(self) -> None:
        text = "Short markdown\n```py\npass\n```"
        assert truncate_markdown_balanced(text, max_bytes=1024) == text

    @pytest.mark.parametrize(
        "raw",
        ["=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1:A2)", "\t=1", "\r=1"],
    )
    def test_csv_safe_cell_neutralizes_formulas(self, raw: str) -> None:
        safe = csv_safe_cell(raw)
        assert safe == "'" + raw

    def test_csv_safe_cell_leaves_benign_values(self) -> None:
        assert csv_safe_cell("normal text") == "normal text"
        assert csv_safe_cell(42) == "42"
        assert csv_safe_cell(None) == ""

    def test_export_findings_csv_bom_and_formula_neutralization(self) -> None:
        assert export_findings_csv([]) == "\ufeff"
        findings = [
            {"id": "F-1", "title": '=HYPERLINK("http://evil")', "severity": "high"},
            {"id": "F-2", "title": "+SUM(1,2)", "extra": "@evil"},
        ]
        csv_text = export_findings_csv(findings)
        assert csv_text.startswith("\ufeff")
        rows = list(csv.reader(io.StringIO(csv_text.lstrip("\ufeff"))))
        assert rows[0] == ["id", "title", "severity", "extra"]
        assert rows[1] == ["F-1", '\'=HYPERLINK("http://evil")', "high", ""]
        assert rows[2] == ["F-2", "'+SUM(1,2)", "", "'@evil"]

    def test_safe_finding_filename_unicode_bidi_traversal_and_bounds(self) -> None:
        # NFD 'e' + combining acute, stray combining mark, BiDi RLO (U+202E), path traversal
        nasty = "../../etc/passwd\u202e_Cafe\u0301_Z\u0300\u0301\u0302/..\\secret"
        name = safe_finding_filename(nasty, "../id/123", max_bytes=80, ext=".md")
        assert "/" not in name
        assert "\\" not in name
        assert ".." not in name
        assert "\u202e" not in name
        assert name.endswith("-id_123.md")
        assert len(name.encode("utf-8")) <= 80
        assert os.path.basename(name) == name

    def test_safe_finding_filename_utf8_truncation_preserves_id_and_ext(self) -> None:
        cjk_title = "脆弱性レポート" * 20
        name = safe_finding_filename(cjk_title, "FIND-42", max_bytes=48, ext=".md")
        assert len(name.encode("utf-8")) <= 48
        assert name.endswith("-FIND-42.md")
        assert name.encode("utf-8").decode("utf-8") == name

    def test_report_generator_helpers(self) -> None:
        gen = ReportGenerator()
        csv_out = gen.generate_csv([{"id": "1", "val": "=1+1"}])
        assert csv_out.startswith("\ufeff")
        assert "'=1+1" in csv_out

        quality = ProofQuality(
            verification_state=VerificationTriState.UNAVAILABLE,
            poe_level="PoE-2",
        )
        bullets = gen.render_proof_quality(quality)
        assert "unverified" not in bullets.lower()

        gaps_md = gen.render_coverage_gaps([("host-a", "filtered")], limit=10)
        assert "host-a" in gaps_md


class TestVDPReviewer:
    @pytest.fixture
    def rules(self) -> ProgramRuleFile:
        return ProgramRuleFile(
            program_name="Acme VDP",
            in_scope_assets=["*.example.com", "api.acme.io"],
            out_of_scope_types=["self-xss", "missing-headers"],
            requires_remote_poc=True,
            ban_risk_patterns=[r"sqlmap", r"denial of service", r"50,000 requests"],
            notes="No automated DoS testing.",
        )

    @pytest.fixture
    def valid_finding(self) -> dict[str, Any]:
        return {
            "asset": "app.example.com",
            "vuln_type": "sql_injection",
            "poc_remote": True,
            "poc": "curl -s 'https://app.example.com/item?id=1%27'",
            "reproduction_steps": ["Send crafted GET request", "Observe SQL error and data leak"],
            "measured_impact": "Read-only access to 3 benign canary rows in users table",
            "consolidated": True,
            "version": "v3.1.0",
            "version_current": True,
        }

    def test_vdp_criteria_constant(self) -> None:
        assert VDP_CRITERIA == (
            "eligibility",
            "poc_remote",
            "reproduction",
            "impact_measured",
            "consolidation",
            "version_current",
            "ban_risk",
        )

    def test_load_program_rules_yaml_and_json(self, tmp_path: Path) -> None:
        yaml_path = tmp_path / "rules.yaml"
        yaml_path.write_text(
            "program_name: Test Prog\n"
            "in_scope_assets:\n"
            "  - '*.test.org'\n"
            "out_of_scope_types:\n"
            "  - self-xss\n"
            "requires_remote_poc: false\n"
            "ban_risk_patterns:\n"
            "  - dos\n"
            "notes: Be nice\n",
            encoding="utf-8",
        )
        loaded = load_program_rules(yaml_path)
        assert loaded.program_name == "Test Prog"
        assert loaded.in_scope_assets == ["*.test.org"]
        assert loaded.out_of_scope_types == ["self-xss"]
        assert loaded.requires_remote_poc is False
        assert loaded.ban_risk_patterns == ["dos"]
        assert loaded.notes == "Be nice"

        json_path = tmp_path / "rules.json"
        json_path.write_text(json.dumps({"program_name": "JSON Prog"}), encoding="utf-8")
        assert load_program_rules(json_path).program_name == "JSON Prog"

        bad_path = tmp_path / "bad.yaml"
        bad_path.write_text("- not-a-mapping\n", encoding="utf-8")
        with pytest.raises(ValueError, match="mapping"):
            load_program_rules(bad_path)

    def test_submit_ready_deterministic(
        self, rules: ProgramRuleFile, valid_finding: dict[str, Any]
    ) -> None:
        result = VDPReviewer().review(valid_finding, rules)
        assert result.status == "SUBMIT-READY"
        assert result.exit_code == 0
        assert all(result.criteria[c] for c in VDP_CRITERIA)
        assert result.gaps == []

    def test_gaps_detected_across_criteria(
        self, rules: ProgramRuleFile, valid_finding: dict[str, Any]
    ) -> None:
        bad = dict(valid_finding)
        bad["asset"] = "other.org"
        bad["vuln_type"] = "self-xss"
        bad["poc_remote"] = False
        bad["reproduction_steps"] = []
        bad["measured_impact"] = ""
        bad["is_duplicate"] = True
        bad["version_current"] = False
        bad["poc"] = "ran sqlmap --batch against prod"

        result = VDPReviewer().review(bad, rules)
        assert result.status == "GAPS"
        assert result.exit_code == 2
        assert all(result.criteria[c] is False for c in VDP_CRITERIA)
        assert len(result.gaps) >= 7

    def test_anti_self_judge_rejected(
        self, rules: ProgramRuleFile, valid_finding: dict[str, Any]
    ) -> None:
        reviewer = VDPReviewer(
            judge_fn=lambda _prompt: {"submit_ready": True},
            judge_model="claude-opus-4",
            subject_model="Claude-Opus-4",
        )
        result = reviewer.review(valid_finding, rules)
        assert result.status == "UNTRUSTED_JUDGE"
        assert result.exit_code == 3
        assert any("self-judge" in g for g in result.gaps)

    def test_uncalibrated_rubber_stamp_judge_fails_falsification(
        self, rules: ProgramRuleFile, valid_finding: dict[str, Any]
    ) -> None:
        reviewer = VDPReviewer(
            judge_fn=lambda _prompt: {"submit_ready": True},
            judge_model="judge-model",
            subject_model="subject-model",
        )
        result = reviewer.review(valid_finding, rules)
        assert result.status == "UNTRUSTED_JUDGE"
        assert result.exit_code == 3
        assert any("falsification" in g for g in result.gaps)

    def test_calibrated_judge_passes_and_can_flag_gap(
        self, rules: ProgramRuleFile, valid_finding: dict[str, Any]
    ) -> None:
        def calibrated_judge(prompt: str) -> Mapping[str, Any]:
            if "CALIBRATION CASE 1" in prompt or "CALIBRATION CASE 2" in prompt:
                return {"submit_ready": False}
            if "CALIBRATION CASE 3" in prompt:
                return {"submit_ready": True}
            return {
                "submit_ready": False,
                "criteria": {"impact_measured": False},
                "gaps": ["impact_measured: judge requires screenshot of canary query"],
            }

        reviewer = VDPReviewer(
            judge_fn=calibrated_judge,
            judge_model="judge-v2",
            subject_model="hunter-v1",
        )
        result = reviewer.review(valid_finding, rules)
        assert result.status == "GAPS"
        assert result.exit_code == 2
        assert result.criteria["impact_measured"] is False
        assert any("canary query" in g for g in result.gaps)


class TestVerifyScript:
    def test_verify_script_exists_executable_and_valid_syntax(self) -> None:
        script = REPO_ROOT / "scripts" / "verify.sh"
        assert script.is_file()
        assert os.access(script, os.X_OK)
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        content = script.read_text(encoding="utf-8")
        assert "ruff check" in content
        assert "build_knowledge_pack.py --check" in content
        assert "mypy" in content
        assert "pytest" in content
