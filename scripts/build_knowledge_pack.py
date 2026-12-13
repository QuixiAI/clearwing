#!/usr/bin/env python3
"""Reproducible schema validator and SHA-256 manifest builder for the offline knowledge pack."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "clearwing" / "knowledge" / "data"

PACK_METADATA: dict[str, dict[str, str]] = {
    "attack": {
        "file": "attack.json",
        "name": "MITRE ATT&CK Enterprise",
        "version": "15.1",
        "license": "Apache-2.0",
        "attribution": "MITRE ATT&CK is a registered trademark of The MITRE Corporation.",
        "upstream_url": "https://attack.mitre.org/",
    },
    "wstg": {
        "file": "wstg.json",
        "name": "OWASP Web Security Testing Guide",
        "version": "4.2",
        "license": "CC-BY-SA-4.0",
        "attribution": "OWASP Web Security Testing Guide (WSTG) — OWASP Foundation.",
        "upstream_url": "https://owasp.org/www-project-web-security-testing-guide/",
    },
    "cwe": {
        "file": "cwe.json",
        "name": "MITRE Common Weakness Enumeration (CWE)",
        "version": "4.14",
        "license": "CWE-Terms-of-Use",
        "attribution": "CWE is a trademark of The MITRE Corporation.",
        "upstream_url": "https://cwe.mitre.org/",
    },
}

_REQUIRED_STRING_FIELDS = ("id", "name", "description", "url")


def sha256_file(path: Path) -> str:
    """Compute the lowercase hex SHA-256 digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_pack_entries(source: str, entries: Any) -> list[dict[str, Any]]:
    """Validate that ``entries`` conforms to the knowledge pack schema."""
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{source}: expected a non-empty JSON list")

    seen_ids: set[str] = set()
    validated: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"{source}[{idx}]: entry must be a JSON object")
        for field in _REQUIRED_STRING_FIELDS:
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{source}[{idx}]: missing or invalid '{field}'")
        entry_id = entry["id"].strip()
        if entry_id in seen_ids:
            raise ValueError(f"{source}: duplicate entry id '{entry_id}'")
        seen_ids.add(entry_id)

        if not entry["url"].startswith("https://"):
            raise ValueError(f"{source}[{entry_id}]: url must start with https://")

        tags = entry.get("tags")
        if not isinstance(tags, list) or not all(isinstance(t, str) and t.strip() for t in tags):
            raise ValueError(f"{source}[{entry_id}]: 'tags' must be a list of non-empty strings")

        validated.append(entry)

    return validated


def build_sources_manifest(data_dir: Path) -> dict[str, Any]:
    """Validate all JSON packs in ``data_dir`` and construct the ``sources.json`` payload."""
    packs: dict[str, dict[str, Any]] = {}
    for source, meta in PACK_METADATA.items():
        pack_path = data_dir / meta["file"]
        if not pack_path.is_file():
            raise FileNotFoundError(f"Missing pack file: {pack_path}")
        raw_data = json.loads(pack_path.read_text(encoding="utf-8"))
        entries = validate_pack_entries(source, raw_data)
        packs[source] = {
            **meta,
            "entry_count": len(entries),
            "sha256": sha256_file(pack_path),
        }

    return {
        "schema_version": 1,
        "packs": packs,
    }


def write_sources_manifest(data_dir: Path) -> Path:
    """Validate packs and write canonical ``sources.json`` into ``data_dir``."""
    manifest = build_sources_manifest(data_dir)
    out_path = data_dir / "sources.json"
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out_path


def verify_sources_manifest(data_dir: Path) -> list[str]:
    """Verify ``sources.json`` against actual files and schemas; return list of errors."""
    errors: list[str] = []
    sources_path = data_dir / "sources.json"
    if not sources_path.is_file():
        return [f"Missing manifest: {sources_path}"]

    try:
        recorded = json.loads(sources_path.read_text(encoding="utf-8"))
        expected = build_sources_manifest(data_dir)
    except Exception as exc:
        return [f"Validation failed: {exc}"]

    if recorded.get("schema_version") != expected["schema_version"]:
        errors.append(
            f"schema_version mismatch: recorded={recorded.get('schema_version')} "
            f"expected={expected['schema_version']}"
        )

    rec_packs = recorded.get("packs", {})
    for source, exp_meta in expected["packs"].items():
        rec_meta = rec_packs.get(source)
        if not isinstance(rec_meta, dict):
            errors.append(f"Missing pack entry in sources.json: {source}")
            continue
        if rec_meta.get("sha256") != exp_meta["sha256"]:
            errors.append(
                f"{source}: sha256 mismatch "
                f"(recorded={rec_meta.get('sha256')}, actual={exp_meta['sha256']})"
            )
        if rec_meta.get("entry_count") != exp_meta["entry_count"]:
            errors.append(
                f"{source}: entry_count mismatch "
                f"(recorded={rec_meta.get('entry_count')}, actual={exp_meta['entry_count']})"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for building or verifying the embedded knowledge pack."""
    parser = argparse.ArgumentParser(description="Build or verify Clearwing offline knowledge pack.")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Path to knowledge pack data directory.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--write",
        action="store_true",
        help="Validate packs and regenerate sources.json with current SHA-256 checksums.",
    )
    mode_group.add_argument(
        "--check",
        action="store_true",
        help="Validate packs and verify sources.json SHA-256 checksums (default).",
    )
    args = parser.parse_args(argv)

    if args.write:
        out_path = write_sources_manifest(args.data_dir)
        print(f"Wrote verified manifest: {out_path}")
        return 0

    errors = verify_sources_manifest(args.data_dir)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Knowledge pack verified OK: {args.data_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
