"""CLI subcommand: `clearwing skill-audit`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from clearwing.core.skills.audit import audit_skills_directory

ALIASES = ("skill-audit",)


def add_parser(subparsers):
    parser = subparsers.add_parser(
        "skill-audit",
        aliases=["skill_audit"],
        help="Validate SKILL.md frontmatter, MITRE IDs, relations, and capability contracts",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=None,
        help="Skills directory to audit (defaults to clearwing/core/skills/catalog)",
    )
    parser.add_argument(
        "--mode",
        choices=("warn", "strict"),
        default="warn",
        help="In strict mode, exit 1 on any error-severity issue",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    return parser


def handle(cli, args) -> None:
    root = args.path or (Path(__file__).resolve().parents[2] / "core" / "skills" / "catalog")
    issues = audit_skills_directory(root)
    errors = [i for i in issues if i.severity == "error"]
    warnings = [i for i in issues if i.severity == "warn"]

    if args.json:
        cli.console.file.write(
            json.dumps(
                {
                    "root": str(root),
                    "errors": len(errors),
                    "warnings": len(warnings),
                    "issues": [i.__dict__ for i in issues],
                },
                indent=2,
            )
            + "\n"
        )
    else:
        cli.console.print(
            f"[bold]Skill Audit ({root}):[/bold] "
            f"[red]{len(errors)} error(s)[/red], [yellow]{len(warnings)} warning(s)[/yellow]"
        )
        for issue in issues[:30]:
            color = "red" if issue.severity == "error" else "yellow"
            cli.console.print(f"  [{color}]{issue.rule_id}[/{color}] {issue.path}: {issue.message}")

    if args.mode == "strict" and errors:
        sys.exit(1)
