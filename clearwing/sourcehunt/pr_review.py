"""AI pull-request review gating, triage commands, and public-repo redaction.

Enforces default-branch policy loading (preventing PRs from weakening their own
gates), PR eligibility filtering, idempotent scan-vs-gate separation with
triage overrides, and redaction of out-of-diff findings on public repositories.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]

_SEVERITY_RANK: Mapping[str, int] = MappingProxyType(
    {
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
)

_TRUSTED_AUTHOR_ASSOCIATIONS: frozenset[str] = frozenset(
    {
        "OWNER",
        "MEMBER",
        "COLLABORATOR",
    }
)

_TRIAGE_CMD_RE = re.compile(
    r"(?:^|[\s])!(fp|accepted_risk|valid|fixed)\s+([A-Za-z0-9._:/-]+)",
    re.IGNORECASE,
)

_REDACT_STRING_FIELDS: tuple[str, ...] = (
    "file",
    "file_path",
    "path",
    "snippet",
    "code_snippet",
    "evidence",
    "poc",
    "function",
    "symbol",
)

_REDACT_NULL_FIELDS: tuple[str, ...] = (
    "line",
    "line_number",
    "start_line",
    "end_line",
)


class TriageAction(str, Enum):
    """Supported PR comment triage commands for findings."""

    FP = "fp"
    ACCEPTED_RISK = "accepted_risk"
    VALID = "valid"
    FIXED = "fixed"


_SUPPRESSING_ACTIONS: frozenset[TriageAction] = frozenset(
    {
        TriageAction.FP,
        TriageAction.ACCEPTED_RISK,
        TriageAction.FIXED,
    }
)

_EMPTY_TRIAGE_OVERRIDES: Mapping[str, TriageAction] = MappingProxyType({})


@dataclass(frozen=True)
class PRReviewConfig:
    """PR review gate configuration loaded strictly from the default branch."""

    fail_on_severity: str | None = None
    advisory_only: bool = True
    max_changed_files: int = 500
    skip_drafts: bool = True
    skip_forks: bool = True
    skip_outside_collaborators: bool = True


@dataclass(frozen=True)
class PRGateOutcome:
    """Separated scan outcome and gate outcome for an idempotent PR check run."""

    scan_status: Literal["completed", "skipped", "error"]
    gate_status: Literal["pass", "fail", "advisory"]
    blocking_finding_ids: tuple[str, ...]
    run_key: str


def _parse_bool(raw: Mapping[str, Any], key: str, default: bool) -> bool:
    """Extract a strict boolean from a YAML mapping, falling back to default."""
    val = raw.get(key)
    return val if isinstance(val, bool) else default


def _parse_positive_int(raw: Mapping[str, Any], key: str, default: int) -> int:
    """Extract a positive integer (excluding bool) from a YAML mapping."""
    val = raw.get(key)
    if isinstance(val, int) and not isinstance(val, bool) and val > 0:
        return val
    return default


def _parse_severity(raw: Mapping[str, Any], key: str) -> str | None:
    """Extract a valid severity threshold string, or None."""
    val = raw.get(key)
    if isinstance(val, str):
        normalized = val.strip().lower()
        if normalized in _SEVERITY_RANK:
            return normalized
    return None


def load_default_branch_config(default_branch_yaml: str | None) -> PRReviewConfig:
    """Parse PRReviewConfig strictly from the repository's default branch YAML.

    Fails open to safe defaults (``PRReviewConfig()``) when the YAML is missing,
    empty, malformed, or does not represent a mapping.
    """
    if not default_branch_yaml or not default_branch_yaml.strip():
        return PRReviewConfig()

    try:
        parsed = yaml.safe_load(default_branch_yaml)
    except yaml.YAMLError:
        return PRReviewConfig()

    if not isinstance(parsed, Mapping):
        return PRReviewConfig()

    section = parsed.get("pr_review")
    source: Mapping[str, Any] = section if isinstance(section, Mapping) else parsed

    return PRReviewConfig(
        fail_on_severity=_parse_severity(source, "fail_on_severity"),
        advisory_only=_parse_bool(source, "advisory_only", True),
        max_changed_files=_parse_positive_int(source, "max_changed_files", 500),
        skip_drafts=_parse_bool(source, "skip_drafts", True),
        skip_forks=_parse_bool(source, "skip_forks", True),
        skip_outside_collaborators=_parse_bool(source, "skip_outside_collaborators", True),
    )


def _is_fork_pr(pr_meta: Mapping[str, Any]) -> bool:
    """Determine whether PR metadata indicates a fork pull request."""
    if bool(pr_meta.get("is_fork", False)):
        return True
    head_repo = str(pr_meta.get("head_repo_full_name") or "").strip().lower()
    base_repo = str(pr_meta.get("base_repo_full_name") or "").strip().lower()
    return bool(head_repo and base_repo and head_repo != base_repo)


def _is_outside_contributor(pr_meta: Mapping[str, Any]) -> bool:
    """Determine whether PR metadata indicates an outside contributor."""
    if bool(pr_meta.get("is_outside_collaborator", False)):
        return True
    association = pr_meta.get("author_association")
    if isinstance(association, str) and association.strip():
        return association.strip().upper() not in _TRUSTED_AUTHOR_ASSOCIATIONS
    return False


def check_pr_eligibility(
    pr_meta: Mapping[str, Any],
    config: PRReviewConfig,
) -> tuple[bool, str]:
    """Check whether a PR is eligible for scanning under the given config."""
    if config.skip_drafts and bool(pr_meta.get("draft", False)):
        return (False, "draft PR skipped")

    if config.skip_forks and _is_fork_pr(pr_meta):
        return (False, "fork PR skipped")

    if config.skip_outside_collaborators and _is_outside_contributor(pr_meta):
        return (False, "outside contributor PR skipped")

    raw_changed = pr_meta.get("changed_files", 0)
    changed_files = (
        raw_changed
        if isinstance(raw_changed, int) and not isinstance(raw_changed, bool)
        else 0
    )
    if changed_files > config.max_changed_files:
        return (
            False,
            f"changed_files ({changed_files}) exceeds max_changed_files "
            f"({config.max_changed_files})",
        )

    return (True, "eligible")


def parse_triage_command(comment_body: str) -> tuple[TriageAction, str] | None:
    """Parse the first triage command (!fp, !accepted_risk, !valid, !fixed) in a comment."""
    if not comment_body:
        return None
    match = _TRIAGE_CMD_RE.search(comment_body)
    if match is None:
        return None
    action = TriageAction(match.group(1).lower())
    finding_id = match.group(2)
    return (action, finding_id)


def _finding_id(finding: Mapping[str, Any]) -> str:
    """Extract canonical finding identifier from a finding mapping."""
    return str(finding.get("id") or finding.get("finding_id") or "").strip()


def _finding_severity_rank(finding: Mapping[str, Any]) -> int:
    """Extract numeric severity rank for a finding mapping."""
    raw = str(
        finding.get("severity_verified") or finding.get("severity") or "info"
    ).strip().lower()
    return _SEVERITY_RANK.get(raw, 0)


def compute_gate_outcome(
    repo: str,
    head_sha: str,
    findings: Sequence[Mapping[str, Any]],
    config: PRReviewConfig,
    *,
    triage_overrides: Mapping[str, TriageAction] = _EMPTY_TRIAGE_OVERRIDES,
    scan_status: Literal["completed", "skipped", "error"] = "completed",
) -> PRGateOutcome:
    """Compute idempotent PR gate outcome separated from scan execution status.

    Respects ``!fp``, ``!accepted_risk``, and ``!fixed`` triage overrides without
    requiring a re-scan.
    """
    run_key = f"{repo}@{head_sha}"

    if scan_status != "completed":
        gate: Literal["pass", "fail", "advisory"] = (
            "advisory" if config.advisory_only else "pass"
        )
        return PRGateOutcome(
            scan_status=scan_status,
            gate_status=gate,
            blocking_finding_ids=(),
            run_key=run_key,
        )

    if config.advisory_only:
        return PRGateOutcome(
            scan_status="completed",
            gate_status="advisory",
            blocking_finding_ids=(),
            run_key=run_key,
        )

    if config.fail_on_severity is None:
        return PRGateOutcome(
            scan_status="completed",
            gate_status="pass",
            blocking_finding_ids=(),
            run_key=run_key,
        )

    threshold_rank = _SEVERITY_RANK.get(config.fail_on_severity.strip().lower())
    if threshold_rank is None:
        return PRGateOutcome(
            scan_status="completed",
            gate_status="pass",
            blocking_finding_ids=(),
            run_key=run_key,
        )

    blocking: list[str] = []
    for finding in findings:
        fid = _finding_id(finding)
        if fid and triage_overrides.get(fid) in _SUPPRESSING_ACTIONS:
            continue
        if _finding_severity_rank(finding) >= threshold_rank:
            blocking.append(fid)

    gate_status: Literal["pass", "fail", "advisory"] = "fail" if blocking else "pass"
    return PRGateOutcome(
        scan_status="completed",
        gate_status=gate_status,
        blocking_finding_ids=tuple(blocking),
        run_key=run_key,
    )


def _normalize_repo_path(path: str) -> str:
    """Normalize a repository-relative path for diff membership checks."""
    normalized = path.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def _extract_finding_path(finding: Mapping[str, Any]) -> str:
    """Extract the file path field from a finding mapping."""
    for key in ("file", "file_path", "path"):
        val = finding.get(key)
        if isinstance(val, str) and val.strip():
            return _normalize_repo_path(val)
    return ""


def redact_outside_diff_findings(
    findings: Sequence[Mapping[str, Any]],
    diff_files: frozenset[str],
    *,
    is_public_repo: bool,
) -> list[dict[str, Any]]:
    """Redact file and snippet details of findings outside the PR diff on public repos."""
    normalized_diff = frozenset(_normalize_repo_path(p) for p in diff_files if p.strip())
    result: list[dict[str, Any]] = []

    for finding in findings:
        copied = dict(finding)
        if not is_public_repo:
            result.append(copied)
            continue

        finding_path = _extract_finding_path(copied)
        if finding_path and finding_path in normalized_diff:
            result.append(copied)
            continue

        for field_name in _REDACT_STRING_FIELDS:
            if field_name in copied:
                copied[field_name] = "[REDACTED]"
        for field_name in _REDACT_NULL_FIELDS:
            if field_name in copied:
                copied[field_name] = None
        copied["redacted"] = True
        copied["redaction_reason"] = "outside_pr_diff_public_repo"
        result.append(copied)

    return result
