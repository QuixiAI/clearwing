"""Offline-verifiable Markdown + Evidence ZIP bundle exporter."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from clearwing.evidence.store import (
    EvidenceBinding,
    EvidenceSnapshot,
    EvidenceStore,
    _fsync_directory,
    _validate_safe_id,
)

_ZIP_TIMESTAMP = (2025, 1, 1, 0, 0, 0)


def render_request_header_block(snapshot: EvidenceSnapshot) -> bytes:
    """Render the canonical HTTP request start-line + headers + CRLF boundary."""
    lines = [f"{snapshot.method} {snapshot.url} {snapshot.http_version}"]
    for name, value in snapshot.request_headers:
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")


def render_response_header_block(snapshot: EvidenceSnapshot) -> bytes:
    """Render the canonical HTTP response status-line + headers + CRLF boundary."""
    status_line = (
        f"{snapshot.http_version} {snapshot.status_code} {snapshot.reason_phrase}"
        if snapshot.reason_phrase
        else f"{snapshot.http_version} {snapshot.status_code}"
    )
    lines = [status_line]
    for name, value in snapshot.response_headers:
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")


def _extract_finding_info(finding: Any) -> tuple[str, str, str, str]:
    if isinstance(finding, Mapping):
        raw_id = finding.get("id") or finding.get("finding_id") or ""
        title = str(finding.get("title") or raw_id)
        severity = str(finding.get("severity") or "info")
        description = str(finding.get("description") or "")
    else:
        raw_id = getattr(finding, "id", None) or getattr(finding, "finding_id", "")
        title = str(getattr(finding, "title", raw_id))
        severity = str(getattr(finding, "severity", "info"))
        description = str(getattr(finding, "description", ""))
    finding_id = _validate_safe_id(str(raw_id), "finding_id")
    return finding_id, title, severity, description


def _build_manifest_bytes(
    binding: EvidenceBinding,
    snapshot: EvidenceSnapshot,
    request_http_sha256: str,
    response_http_sha256: str,
) -> bytes:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "finding_id": binding.finding_id,
        "binding_id": binding.binding_id,
        "snapshot_id": snapshot.snapshot_id,
        "role": binding.role.value,
        "note": binding.note,
        "order_index": binding.order_index,
        "created_at": binding.created_at,
        "method": snapshot.method,
        "url": snapshot.url,
        "status_code": snapshot.status_code,
        "http_version": snapshot.http_version,
        "reason_phrase": snapshot.reason_phrase,
        "request_headers": [[k, v] for k, v in snapshot.request_headers],
        "response_headers": [[k, v] for k, v in snapshot.response_headers],
        "request_sha256": snapshot.request_sha256,
        "response_sha256": snapshot.response_sha256,
        "request_length": snapshot.request_length,
        "response_length": snapshot.response_length,
        "request_http_sha256": request_http_sha256,
        "response_http_sha256": response_http_sha256,
        "rewritten": snapshot.rewritten,
        "rewrite_rule_ids": list(snapshot.rewrite_rule_ids),
        "captured_at": snapshot.captured_at,
        "source": snapshot.source,
    }
    return (
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    ).encode("utf-8")


def _write_zip_entry(
    zf: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    expected_hashes: dict[str, str],
) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=_ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)
    expected_hashes[arcname] = hashlib.sha256(data).hexdigest()


def _verify_written_archive(zip_path: Path, expected_hashes: Mapping[str, str]) -> str:
    """Verify every ZIP entry CRC and SHA-256, returning the bundle SHA-256."""
    with zipfile.ZipFile(zip_path, mode="r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise RuntimeError(f"ZIP CRC verification failed for entry {bad_member!r}")
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise RuntimeError("Exported ZIP contains duplicate entries")
        if set(names) != set(expected_hashes):
            raise RuntimeError("Exported ZIP entries do not match expected manifest")
        for arcname, expected_sha in expected_hashes.items():
            actual_sha = hashlib.sha256(zf.read(arcname)).hexdigest()
            if actual_sha != expected_sha:
                raise RuntimeError(f"Exported ZIP hash mismatch for entry {arcname!r}")

    bundle_hasher = hashlib.sha256()
    with zip_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            bundle_hasher.update(chunk)
    return bundle_hasher.hexdigest()


def export_md_zip(
    store: EvidenceStore,
    findings: Sequence[Any],
    output_zip: Path,
) -> str:
    """Export findings and bound immutable evidence to a verifiable ``md-zip`` bundle.

    Writes ``report.md`` with relative links to
    ``evidence/<finding_id>/<binding_id>/{manifest.json,request.http,response.http,
    request.bin,response.bin}``, verifies every entry's CRC and SHA-256, and
    returns the bundle file's SHA-256 hex digest.
    """
    output_path = Path(output_zip)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    md_lines: list[str] = ["# Evidence Report", ""]
    expected_hashes: dict[str, str] = {}

    fd, tmp_name = tempfile.mkstemp(prefix=".mdzip.", suffix=".tmp", dir=output_path.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for raw_finding in findings:
                finding_id, title, severity, description = _extract_finding_info(raw_finding)
                md_lines.append(f"## {title} (`{finding_id}`)")
                md_lines.append("")
                md_lines.append(f"- **Severity**: `{severity}`")
                if description:
                    md_lines.append(f"- **Summary**: {description}")
                md_lines.append("")

                bindings = store.list_bindings(finding_id)
                if not bindings:
                    md_lines.append("_No evidence bindings attached._")
                    md_lines.append("")
                    continue

                md_lines.append("### Evidence")
                md_lines.append("")
                for binding in bindings:
                    snap = binding.snapshot
                    if snap is None:
                        raise RuntimeError(f"Binding {binding.binding_id!r} missing snapshot")
                    _validate_safe_id(binding.binding_id, "binding_id")
                    req_body = store.open_body(snap.request_sha256)
                    resp_body = store.open_body(snap.response_sha256)

                    req_http = render_request_header_block(snap) + req_body
                    resp_http = render_response_header_block(snap) + resp_body
                    req_http_sha = hashlib.sha256(req_http).hexdigest()
                    resp_http_sha = hashlib.sha256(resp_http).hexdigest()
                    manifest_bytes = _build_manifest_bytes(
                        binding, snap, req_http_sha, resp_http_sha
                    )

                    prefix = f"evidence/{finding_id}/{binding.binding_id}"
                    _write_zip_entry(zf, f"{prefix}/manifest.json", manifest_bytes, expected_hashes)
                    _write_zip_entry(zf, f"{prefix}/request.bin", req_body, expected_hashes)
                    _write_zip_entry(zf, f"{prefix}/response.bin", resp_body, expected_hashes)
                    _write_zip_entry(zf, f"{prefix}/request.http", req_http, expected_hashes)
                    _write_zip_entry(zf, f"{prefix}/response.http", resp_http, expected_hashes)

                    note_suffix = f" — {binding.note}" if binding.note else ""
                    md_lines.append(
                        f"- **[{binding.role.value}]** `{binding.binding_id}`{note_suffix}: "
                        f"[manifest.json]({prefix}/manifest.json) | "
                        f"[request.http]({prefix}/request.http) | "
                        f"[response.http]({prefix}/response.http) | "
                        f"[request.bin]({prefix}/request.bin) | "
                        f"[response.bin]({prefix}/response.bin)"
                    )
                md_lines.append("")

            report_bytes = ("\n".join(md_lines).rstrip() + "\n").encode("utf-8")
            _write_zip_entry(zf, "report.md", report_bytes, expected_hashes)

        with tmp_path.open("rb") as handle:
            os.fsync(handle.fileno())

        bundle_sha256 = _verify_written_archive(tmp_path, expected_hashes)
        os.replace(tmp_path, output_path)
        _fsync_directory(output_path.parent)
        return bundle_sha256
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


__all__ = [
    "export_md_zip",
    "render_request_header_block",
    "render_response_header_block",
]
