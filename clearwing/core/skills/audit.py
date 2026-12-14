"""Static linter validating SKILL.md frontmatter, MITRE IDs, uniqueness, relations, and contracts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .contracts import validate_contract_metadata
from .index import RELATION_MAP, parse_skill_frontmatter

_MITRE_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4})$")


@dataclass(frozen=True)
class AuditIssue:
    rule_id: str
    path: str
    message: str
    severity: str = "error"  # "error" | "warn"


def _audit_single_skill(
    rel: str,
    text: str,
    seen_names: dict[str, str],
    parsed_relations: list[tuple[str, str, str, list[str]]],
) -> list[AuditIssue]:
    issues: list[AuditIssue] = []
    fm, _body = parse_skill_frontmatter(text)
    if not fm:
        return [AuditIssue("R-parse-error", rel, "missing or invalid YAML frontmatter")]

    name = str(fm.get("name") or "").strip()
    desc = str(fm.get("description") or "").strip()
    if not name or not desc:
        issues.append(
            AuditIssue("R-missing-required", rel, "frontmatter requires non-empty name and description")
        )
    elif name in seen_names:
        issues.append(
            AuditIssue(
                "R-duplicate-name",
                rel,
                f"duplicate skill name {name!r} (already defined in {seen_names[name]})",
            )
        )
    else:
        seen_names[name] = rel

    raw_meta = fm.get("metadata")
    meta: dict[str, object] = raw_meta if isinstance(raw_meta, dict) else {}
    mitre_raw = meta.get("mitre_attack") or []
    if isinstance(mitre_raw, str):
        mitre_raw = [p.strip() for p in mitre_raw.split(",") if p.strip()]
    if isinstance(mitre_raw, list):
        expanded: list[str] = []
        for item in mitre_raw:
            expanded.extend(p.strip() for p in str(item).split(",") if p.strip())
        for s in expanded:
            if s and not _MITRE_RE.match(s):
                issues.append(
                    AuditIssue("R-bad-mitre-format", rel, f"invalid MITRE ATT&CK ID: {s!r}", severity="warn")
                )

    if "capability_contract" in meta:
        _contract, cerrs = validate_contract_metadata(meta["capability_contract"])
        for err in cerrs:
            issues.append(AuditIssue("R-bad-capability-contract", rel, err))

    raw_rel_obj = meta.get("skillogy")
    raw_rel: dict[str, object] = raw_rel_obj if isinstance(raw_rel_obj, dict) else {}
    for rkey in RELATION_MAP:
        targets = raw_rel.get(rkey)
        if isinstance(targets, list) and targets:
            parsed_relations.append((rel, name, rkey, [str(t).strip() for t in targets]))
    return issues


def audit_skills_directory(root: Path) -> list[AuditIssue]:
    """Audit all SKILL.md files under ``root`` and return structured findings."""
    issues: list[AuditIssue] = []
    seen_names: dict[str, str] = {}
    parsed_relations: list[tuple[str, str, str, list[str]]] = []

    if not root.is_dir():
        return [AuditIssue("R-missing-root", str(root), "skills root directory does not exist")]

    for skill_file in sorted(root.rglob("SKILL.md")):
        rel = str(skill_file.relative_to(root))
        text = skill_file.read_text(encoding="utf-8", errors="replace")
        issues.extend(_audit_single_skill(rel, text, seen_names, parsed_relations))

    for rel, src_name, rkey, targets in parsed_relations:
        for target in targets:
            if target == src_name:
                issues.append(
                    AuditIssue("R-bad-relation", rel, f"self-referential {rkey} target {target!r}")
                )
            elif target not in seen_names:
                issues.append(
                    AuditIssue(
                        "R-bad-relation",
                        rel,
                        f"unknown {rkey} target {target!r}",
                        severity="warn",
                    )
                )

    return issues
