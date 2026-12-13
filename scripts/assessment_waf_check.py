#!/usr/bin/env python3
"""Reconcile tester WAF receipts against defender WAF logs by request_id_sha256."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _extract_request_id_hash(record: dict[str, Any]) -> str:
    direct = record.get("request_id_sha256")
    if isinstance(direct, str) and direct.strip():
        return direct.strip().lower()

    for key in ("request_id", "x_request_id", "X-Request-ID", "x-request-id"):
        raw = record.get(key)
        if isinstance(raw, str) and raw.strip():
            return _sha256_hex(raw.strip())

    headers = record.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if str(hk).lower() == "x-request-id" and isinstance(hv, str) and hv.strip():
                return _sha256_hex(hv.strip())

    return ""


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {path} at line {line_no}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"Expected JSON object in {path} at line {line_no}")
            records.append(parsed)
    return records


def reconcile_waf_logs(receipts_path: Path, waf_logs_path: Path) -> dict[str, int]:
    """Join tester receipt JSONL with defender WAF log JSONL by ``request_id_sha256``."""
    receipts = _read_jsonl(receipts_path)
    waf_entries = _read_jsonl(waf_logs_path)

    waf_hashes: set[str] = set()
    waf_valid_count = 0
    for entry in waf_entries:
        req_hash = _extract_request_id_hash(entry)
        if req_hash:
            waf_hashes.add(req_hash)
            waf_valid_count += 1

    matched_hashes: set[str] = set()
    matched_receipts = 0
    unmatched_receipts = 0
    receipts_missing_request_id = 0

    for receipt in receipts:
        req_hash = _extract_request_id_hash(receipt)
        if not req_hash:
            receipts_missing_request_id += 1
            unmatched_receipts += 1
            continue
        if req_hash in waf_hashes:
            matched_receipts += 1
            matched_hashes.add(req_hash)
        else:
            unmatched_receipts += 1

    unmatched_waf_entries = sum(
        1
        for entry in waf_entries
        if (h := _extract_request_id_hash(entry)) and h not in matched_hashes
    ) + (len(waf_entries) - waf_valid_count)

    return {
        "total_receipts": len(receipts),
        "total_waf_entries": len(waf_entries),
        "matched": matched_receipts,
        "unmatched_receipts": unmatched_receipts,
        "unmatched_waf_entries": unmatched_waf_entries,
        "receipts_missing_request_id": receipts_missing_request_id,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Join tester WAF receipt JSONL with defender WAF log JSONL by request_id_sha256."
        )
    )
    parser.add_argument(
        "--receipts",
        required=True,
        type=Path,
        help="Path to tester WAF receipts JSONL file.",
    )
    parser.add_argument(
        "--waf-logs",
        required=True,
        type=Path,
        help="Path to defender WAF logs JSONL file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit summary as JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    summary = reconcile_waf_logs(args.receipts, args.waf_logs)

    if args.as_json:
        print(json.dumps(summary, sort_keys=True))
    else:
        print(f"Total receipts:               {summary['total_receipts']}")
        print(f"Total WAF entries:            {summary['total_waf_entries']}")
        print(f"Matched:                      {summary['matched']}")
        print(f"Unmatched receipts:           {summary['unmatched_receipts']}")
        print(f"Unmatched WAF entries:        {summary['unmatched_waf_entries']}")
        print(f"Receipts missing request ID:  {summary['receipts_missing_request_id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
