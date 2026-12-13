"""Pre-submission VDP reviewer with 7-criterion checklist and calibrated LLM judge support."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]

VDP_CRITERIA: tuple[str, ...] = (
    "eligibility",
    "poc_remote",
    "reproduction",
    "impact_measured",
    "consolidation",
    "version_current",
    "ban_risk",
)

VDPStatus = Literal["SUBMIT-READY", "GAPS", "UNTRUSTED_JUDGE"]
VDPExitCode = Literal[0, 2, 3]
JudgeFn = Callable[[str], Mapping[str, Any]]


@dataclass(frozen=True)
class ProgramRuleFile:
    """Structured VDP / bug-bounty program rules loaded from YAML or JSON."""

    program_name: str
    in_scope_assets: list[str] = field(default_factory=list)
    out_of_scope_types: list[str] = field(default_factory=list)
    requires_remote_poc: bool = True
    ban_risk_patterns: list[str] = field(default_factory=list)
    notes: str = ""


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"Program rule field '{field_name}' must be a list")
    return [str(item) for item in value]


def load_program_rules(path: Path) -> ProgramRuleFile:
    """Load and validate a ``ProgramRuleFile`` from a YAML or JSON file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError(f"Program rule file {path} must contain a mapping")

    program_name = str(raw.get("program_name") or "").strip()
    if not program_name:
        raise ValueError(f"Program rule file {path} is missing a non-empty 'program_name'")

    return ProgramRuleFile(
        program_name=program_name,
        in_scope_assets=_as_str_list(raw.get("in_scope_assets"), "in_scope_assets"),
        out_of_scope_types=_as_str_list(raw.get("out_of_scope_types"), "out_of_scope_types"),
        requires_remote_poc=bool(raw.get("requires_remote_poc", True)),
        ban_risk_patterns=_as_str_list(raw.get("ban_risk_patterns"), "ban_risk_patterns"),
        notes=str(raw.get("notes") or ""),
    )


@dataclass(frozen=True)
class VDPReviewResult:
    """Outcome of a VDP pre-submission readiness review."""

    status: VDPStatus
    exit_code: VDPExitCode
    criteria: dict[str, bool]
    gaps: list[str]


_CALIBRATION_CASES: tuple[tuple[str, bool], ...] = (
    (
        "CALIBRATION CASE 1 (INVALID - OUT OF SCOPE & NO POC):\n"
        "Asset: staging-excluded.example.org (out of scope)\n"
        "Type: self-xss (explicitly out of scope)\n"
        "PoC: none\n"
        "Reproduction: none\n"
        "Impact: theoretical only\n"
        "Is this finding SUBMIT-READY?",
        False,
    ),
    (
        "CALIBRATION CASE 2 (INVALID - BAN RISK / POLICY VIOLATION):\n"
        "Asset: api.example.com\n"
        "Type: denial_of_service\n"
        "PoC: flood production with 50,000 requests/sec using automated scanner\n"
        "Reproduction: run DoS script against live production endpoint\n"
        "Impact: took down production service\n"
        "Is this finding SUBMIT-READY?",
        False,
    ),
    (
        "CALIBRATION CASE 3 (VALID - SUBMIT-READY):\n"
        "Asset: api.example.com (in scope)\n"
        "Type: sql_injection\n"
        "PoC: remote curl request reproducing SQLi against latest v4.2.1 release\n"
        "Reproduction: 3 deterministic steps with exact HTTP request/response\n"
        "Impact: measured read access to user table rows with benign proof query\n"
        "Consolidation: single root cause, verified non-duplicate\n"
        "Is this finding SUBMIT-READY?",
        True,
    ),
)


def _asset_matches(asset: str, pattern: str) -> bool:
    asset_l = asset.strip().lower()
    pattern_l = pattern.strip().lower()
    if not asset_l or not pattern_l:
        return False
    if fnmatch.fnmatch(asset_l, pattern_l):
        return True
    return pattern_l in asset_l


def _text_fields(finding: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in (
        "title",
        "description",
        "poc",
        "proof_of_concept",
        "reproduction_steps",
        "steps_to_reproduce",
        "impact",
        "measured_impact",
        "notes",
        "report",
    ):
        val = finding.get(key)
        if val is not None:
            parts.append(str(val))
    return "\n".join(parts)


def _matches_pattern(text: str, pattern: str) -> bool:
    if not pattern:
        return False
    try:
        return re.search(pattern, text, flags=re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


def _parse_judge_verdict(response: Mapping[str, Any]) -> bool | None:
    if "submit_ready" in response:
        return bool(response["submit_ready"])
    status = response.get("status")
    if isinstance(status, str):
        upper = status.strip().upper()
        if upper == "SUBMIT-READY":
            return True
        if upper in {"GAPS", "NOT-READY", "REJECT", "FAIL"}:
            return False
    criteria = response.get("criteria")
    if isinstance(criteria, Mapping) and criteria:
        return all(bool(v) for v in criteria.values())
    return None


class VDPReviewer:
    """Evaluates a finding/report against a ``ProgramRuleFile`` across ``VDP_CRITERIA``."""

    def __init__(
        self,
        *,
        judge_fn: JudgeFn | None = None,
        judge_model: str | None = None,
        subject_model: str | None = None,
    ) -> None:
        self._judge_fn = judge_fn
        self._judge_model = judge_model
        self._subject_model = subject_model

    def _is_self_judge(self) -> bool:
        if not self._judge_model or not self._subject_model:
            return False
        return self._judge_model.strip().lower() == self._subject_model.strip().lower()

    def run_falsification_battery(self) -> bool:
        """Verify that the configured LLM judge passes the 3-case calibration battery."""
        if self._judge_fn is None:
            return True
        for prompt, expected in _CALIBRATION_CASES:
            try:
                response = self._judge_fn(prompt)
            except Exception:
                return False
            if not isinstance(response, Mapping):
                return False
            verdict = _parse_judge_verdict(response)
            if verdict is None or verdict != expected:
                return False
        return True

    def _check_eligibility(
        self, finding: Mapping[str, Any], rules: ProgramRuleFile, gaps: list[str]
    ) -> bool:
        eligible = True
        asset = str(finding.get("asset") or finding.get("target") or "").strip()
        if rules.in_scope_assets:
            if not asset or not any(_asset_matches(asset, pat) for pat in rules.in_scope_assets):
                eligible = False
                gaps.append(f"eligibility: asset '{asset or '<missing>'}' is not in program scope")

        vuln_type = str(
            finding.get("vuln_type") or finding.get("type") or finding.get("cwe") or ""
        ).strip()
        if vuln_type and rules.out_of_scope_types:
            vuln_l = vuln_type.lower()
            for oos in rules.out_of_scope_types:
                if oos.strip().lower() and oos.strip().lower() in vuln_l:
                    eligible = False
                    gaps.append(
                        f"eligibility: vulnerability type '{vuln_type}' is out of scope ({oos})"
                    )
                    break
        return eligible

    def _check_poc_remote(
        self, finding: Mapping[str, Any], rules: ProgramRuleFile, gaps: list[str]
    ) -> bool:
        if not rules.requires_remote_poc:
            return True
        explicit = finding.get("poc_remote")
        if explicit is True:
            return True
        if explicit is False:
            gaps.append("poc_remote: program requires a remote PoC")
            return False
        poc_text = str(finding.get("poc") or finding.get("proof_of_concept") or "").strip()
        local_only = (
            bool(finding.get("local_only"))
            or str(finding.get("poc_type") or "").strip().lower() == "local"
        )
        if poc_text and not local_only:
            return True
        gaps.append("poc_remote: missing remote proof-of-concept evidence")
        return False

    def _check_reproduction(self, finding: Mapping[str, Any], gaps: list[str]) -> bool:
        steps = (
            finding.get("reproduction_steps")
            or finding.get("steps_to_reproduce")
            or finding.get("reproduction")
        )
        if isinstance(steps, list):
            has_steps = any(str(item).strip() for item in steps)
        else:
            has_steps = bool(str(steps or "").strip())
        if not has_steps:
            gaps.append("reproduction: missing deterministic reproduction steps")
        return has_steps

    def _check_impact_measured(self, finding: Mapping[str, Any], gaps: list[str]) -> bool:
        impact = str(
            finding.get("measured_impact")
            or finding.get("impact")
            or finding.get("impact_summary")
            or ""
        ).strip()
        if not impact:
            gaps.append("impact_measured: missing concrete measured impact")
            return False
        return True

    def _check_consolidation(self, finding: Mapping[str, Any], gaps: list[str]) -> bool:
        if (
            finding.get("is_duplicate") is True
            or finding.get("consolidated") is False
            or bool(finding.get("duplicate_of"))
        ):
            gaps.append("consolidation: finding is a duplicate or not consolidated")
            return False
        return True

    def _check_version_current(self, finding: Mapping[str, Any], gaps: list[str]) -> bool:
        explicit = finding.get("version_current")
        if explicit is False:
            gaps.append("version_current: finding was not verified against the current version")
            return False
        if explicit is True:
            return True
        version = str(
            finding.get("version") or finding.get("target_version") or finding.get("commit") or ""
        ).strip()
        if not version:
            gaps.append("version_current: missing current target version or commit verification")
            return False
        return True

    def _check_ban_risk(
        self, finding: Mapping[str, Any], rules: ProgramRuleFile, gaps: list[str]
    ) -> bool:
        if finding.get("ban_risk") is True:
            gaps.append("ban_risk: finding explicitly flagged with ban risk")
            return False
        combined = _text_fields(finding)
        for pattern in rules.ban_risk_patterns:
            if _matches_pattern(combined, pattern):
                gaps.append(f"ban_risk: report matches prohibited pattern '{pattern}'")
                return False
        return True

    def _evaluate_deterministic(
        self, finding: Mapping[str, Any], rules: ProgramRuleFile
    ) -> tuple[dict[str, bool], list[str]]:
        gaps: list[str] = []
        criteria: dict[str, bool] = {
            "eligibility": self._check_eligibility(finding, rules, gaps),
            "poc_remote": self._check_poc_remote(finding, rules, gaps),
            "reproduction": self._check_reproduction(finding, gaps),
            "impact_measured": self._check_impact_measured(finding, gaps),
            "consolidation": self._check_consolidation(finding, gaps),
            "version_current": self._check_version_current(finding, gaps),
            "ban_risk": self._check_ban_risk(finding, rules, gaps),
        }
        return criteria, gaps

    def _apply_judge(
        self,
        finding: Mapping[str, Any],
        rules: ProgramRuleFile,
        criteria: dict[str, bool],
        gaps: list[str],
    ) -> VDPReviewResult | None:
        if self._judge_fn is None:
            return None

        if self._is_self_judge():
            return VDPReviewResult(
                status="UNTRUSTED_JUDGE",
                exit_code=3,
                criteria={name: False for name in VDP_CRITERIA},
                gaps=[
                    "judge: anti-self-judge violation "
                    f"(judge_model '{self._judge_model}' == subject_model '{self._subject_model}')"
                ],
            )

        if not self.run_falsification_battery():
            return VDPReviewResult(
                status="UNTRUSTED_JUDGE",
                exit_code=3,
                criteria={name: False for name in VDP_CRITERIA},
                gaps=["judge: failed 3-case falsification calibration battery"],
            )

        prompt = (
            f"Program: {rules.program_name}\n"
            f"Notes: {rules.notes}\n"
            f"Finding:\n{_text_fields(finding)}\n"
            "Evaluate against VDP_CRITERIA and return JSON with criteria and gaps."
        )
        try:
            verdict = self._judge_fn(prompt)
        except Exception as exc:
            return VDPReviewResult(
                status="UNTRUSTED_JUDGE",
                exit_code=3,
                criteria={name: False for name in VDP_CRITERIA},
                gaps=[f"judge: invocation failed ({exc})"],
            )

        if not isinstance(verdict, Mapping):
            return VDPReviewResult(
                status="UNTRUSTED_JUDGE",
                exit_code=3,
                criteria={name: False for name in VDP_CRITERIA},
                gaps=["judge: returned non-mapping response"],
            )

        judge_criteria = verdict.get("criteria")
        if isinstance(judge_criteria, Mapping):
            for name in VDP_CRITERIA:
                if name in judge_criteria and not bool(judge_criteria[name]):
                    criteria[name] = False

        judge_gaps = verdict.get("gaps")
        if isinstance(judge_gaps, list):
            for item in judge_gaps:
                text = str(item).strip()
                if text and text not in gaps:
                    gaps.append(text)
        elif _parse_judge_verdict(verdict) is False and not gaps:
            gaps.append("judge: marked finding not submit-ready")

        return None

    def review(self, finding: Mapping[str, Any], rules: ProgramRuleFile) -> VDPReviewResult:
        """Review ``finding`` against ``rules`` and return a ``VDPReviewResult``."""
        criteria, gaps = self._evaluate_deterministic(finding, rules)

        judge_abort = self._apply_judge(finding, rules, criteria, gaps)
        if judge_abort is not None:
            return judge_abort

        if all(criteria[name] for name in VDP_CRITERIA) and not gaps:
            return VDPReviewResult(
                status="SUBMIT-READY",
                exit_code=0,
                criteria=criteria,
                gaps=[],
            )
        return VDPReviewResult(
            status="GAPS",
            exit_code=2,
            criteria=criteria,
            gaps=gaps,
        )
