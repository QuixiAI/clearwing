"""Offline, zero-dependency, in-place verifier for Clearwing ``md-zip`` evidence bundles."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

MAX_ARCHIVE_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB
MAX_ENTRIES = 20_000
MAX_MANIFEST_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_EXPANDED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB

_READ_CHUNK_BYTES = 65_536
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_REQUIRED_BINDING_FILES = frozenset(
    {"manifest.json", "request.http", "response.http", "request.bin", "response.bin"}
)


class SenderAuthenticity(str, Enum):
    """Result of comparing the archive's SHA-256 against an out-of-band expected digest."""

    MATCHED = "matched"
    MISMATCHED = "mismatched"
    ABSENT = "absent"


@dataclass(frozen=True)
class VerificationReport:
    """Structured result separating internal bundle integrity from sender authenticity."""

    ok: bool
    internal_consistency: bool
    sender_authenticity: SenderAuthenticity
    bundle_sha256: str
    expected_sha256: str | None
    checked_bindings: int
    errors: tuple[str, ...]


class _ExpandedBudget:
    """Tracks actual decompressed bytes read across the entire archive."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.consumed = 0

    def consume(self, count: int) -> bool:
        self.consumed += count
        return self.consumed <= self.limit


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _evaluate_sender_authenticity(
    bundle_sha256: str,
    expected_sha256: str | None,
) -> SenderAuthenticity:
    if expected_sha256 is None:
        return SenderAuthenticity.ABSENT
    normalized = expected_sha256.strip().lower()
    if not _SHA256_RE.fullmatch(normalized):
        return SenderAuthenticity.MISMATCHED
    if hmac.compare_digest(bundle_sha256, normalized):
        return SenderAuthenticity.MATCHED
    return SenderAuthenticity.MISMATCHED


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def _validate_archive_entry_path(name: str) -> str | None:
    """Return an error reason if ``name`` is unsafe, else None."""
    if not name or "\x00" in name:
        return "archive contains empty or NUL entry path"
    if "\\" in name:
        return "archive entry uses backslash path separator"
    if name.startswith("/"):
        return "archive entry uses absolute path"
    parts = name.split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        return "archive entry uses drive-letter path"
    if any(part == ".." for part in parts):
        return "archive entry contains parent directory traversal"
    return None


def _scan_zip_structure(
    zf: zipfile.ZipFile,
    *,
    max_entries: int,
    max_expanded_bytes: int,
) -> tuple[dict[tuple[str, str], dict[str, zipfile.ZipInfo]], list[str]]:
    """Validate ZIP entries and group ``evidence/`` files by ``(finding_id, binding_id)``."""
    errors: list[str] = []
    infos = zf.infolist()
    if len(infos) > max_entries:
        return {}, [f"archive exceeds maximum entry count ({max_entries})"]

    seen_names: set[str] = set()
    declared_total = 0
    bindings: dict[tuple[str, str], dict[str, zipfile.ZipInfo]] = {}

    for info in infos:
        name = info.filename
        if name in seen_names:
            errors.append("archive contains duplicate entry path")
            continue
        seen_names.add(name)

        path_err = _validate_archive_entry_path(name)
        if path_err is not None:
            errors.append(path_err)
            continue

        if _is_symlink(info):
            errors.append("archive contains symbolic link entry")
            continue

        if info.file_size < 0:
            errors.append("archive entry declares negative uncompressed size")
            continue
        declared_total += info.file_size
        if declared_total > max_expanded_bytes:
            errors.append(f"archive declared expanded size exceeds limit ({max_expanded_bytes})")
            break

        if info.is_dir():
            continue

        if name.startswith("evidence/"):
            _register_evidence_entry(name, info, bindings, errors)

    for (finding_id, binding_id), files in bindings.items():
        missing = sorted(_REQUIRED_BINDING_FILES - set(files))
        if missing:
            errors.append(
                f"evidence/{finding_id}/{binding_id}: missing required files: {', '.join(missing)}"
            )

    return bindings, errors


def _register_evidence_entry(
    name: str,
    info: zipfile.ZipInfo,
    bindings: dict[tuple[str, str], dict[str, zipfile.ZipInfo]],
    errors: list[str],
) -> None:
    parts = name.split("/")
    if len(parts) != 4:
        errors.append("unexpected file depth under evidence/")
        return
    _, finding_id, binding_id, filename = parts
    if not _SAFE_SEGMENT_RE.fullmatch(finding_id) or not _SAFE_SEGMENT_RE.fullmatch(binding_id):
        errors.append("invalid identifier segment under evidence/")
        return
    if filename not in _REQUIRED_BINDING_FILES:
        errors.append(f"evidence/{finding_id}/{binding_id}: unknown file {filename!r}")
        return
    bindings.setdefault((finding_id, binding_id), {})[filename] = info


def _read_bounded_bytes(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_entry_bytes: int,
    budget: _ExpandedBudget,
) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, mode="r") as stream:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_entry_bytes:
                    return None, f"entry exceeds maximum size ({max_entry_bytes} bytes)"
                if not budget.consume(len(chunk)):
                    return None, "archive actual expanded size exceeds limit"
                chunks.append(chunk)
    except (zipfile.BadZipFile, RuntimeError, OSError):
        return None, "entry failed decompression or CRC check"
    return b"".join(chunks), None


def _hash_stream_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    budget: _ExpandedBudget,
) -> tuple[str | None, int, str | None]:
    hasher = hashlib.sha256()
    total = 0
    try:
        with zf.open(info, mode="r") as stream:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if not budget.consume(len(chunk)):
                    return None, total, "archive actual expanded size exceeds limit"
                hasher.update(chunk)
    except (zipfile.BadZipFile, RuntimeError, OSError):
        return None, total, "entry failed decompression or CRC check"
    return hasher.hexdigest(), total, None


def _verify_http_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    expected_header_block: bytes,
    expected_body_sha256: str,
    expected_body_length: int,
    expected_http_sha256: str | None,
    budget: _ExpandedBudget,
) -> str | None:
    """Verify ``*.http`` equals ``expected_header_block + *.bin`` without leaking content."""
    header_len = len(expected_header_block)
    header_buf = bytearray()
    body_hasher = hashlib.sha256()
    full_hasher = hashlib.sha256()
    body_len = 0

    try:
        with zf.open(info, mode="r") as stream:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                if not budget.consume(len(chunk)):
                    return "archive actual expanded size exceeds limit"
                full_hasher.update(chunk)
                if len(header_buf) < header_len:
                    need = header_len - len(header_buf)
                    header_part = chunk[:need]
                    header_buf.extend(header_part)
                    remainder = chunk[need:]
                else:
                    remainder = chunk
                if remainder:
                    body_len += len(remainder)
                    body_hasher.update(remainder)
    except (zipfile.BadZipFile, RuntimeError, OSError):
        return "HTTP artifact failed decompression or CRC check"

    if bytes(header_buf) != expected_header_block:
        return "HTTP header block does not match manifest metadata"
    if body_len != expected_body_length:
        return (
            f"HTTP body length mismatch (expected {expected_body_length}, got {body_len})"
        )
    if body_hasher.hexdigest() != expected_body_sha256:
        return "HTTP body SHA-256 does not match .bin digest"
    if expected_http_sha256 is not None and full_hasher.hexdigest() != expected_http_sha256:
        return "HTTP artifact SHA-256 does not match manifest digest"
    return None


def _recompute_snapshot_id_from_manifest(manifest: dict[str, Any]) -> str | None:
    required_str = (
        "captured_at",
        "http_version",
        "method",
        "reason_phrase",
        "request_sha256",
        "response_sha256",
        "source",
        "url",
    )
    for key in required_str:
        if not isinstance(manifest.get(key), str):
            return None
    for key in ("request_length", "response_length", "status_code"):
        if not isinstance(manifest.get(key), int) or isinstance(manifest.get(key), bool):
            return None
    if not isinstance(manifest.get("rewritten"), bool):
        return None

    req_headers = _extract_header_pairs(manifest.get("request_headers"))
    resp_headers = _extract_header_pairs(manifest.get("response_headers"))
    rule_ids = manifest.get("rewrite_rule_ids")
    if (
        req_headers is None
        or resp_headers is None
        or not isinstance(rule_ids, list)
        or not all(isinstance(r, str) for r in rule_ids)
    ):
        return None

    payload: dict[str, Any] = {
        "captured_at": manifest["captured_at"],
        "http_version": manifest["http_version"],
        "method": manifest["method"],
        "reason_phrase": manifest["reason_phrase"],
        "request_headers": [[k, v] for k, v in req_headers],
        "request_length": manifest["request_length"],
        "request_sha256": manifest["request_sha256"],
        "response_headers": [[k, v] for k, v in resp_headers],
        "response_length": manifest["response_length"],
        "response_sha256": manifest["response_sha256"],
        "rewrite_rule_ids": list(rule_ids),
        "rewritten": manifest["rewritten"],
        "source": manifest["source"],
        "status_code": manifest["status_code"],
        "url": manifest["url"],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _extract_header_pairs(raw: Any) -> list[tuple[str, str]] | None:
    if not isinstance(raw, list):
        return None
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if not isinstance(item, list) or len(item) != 2:
            return None
        if not isinstance(item[0], str) or not isinstance(item[1], str):
            return None
        pairs.append((item[0], item[1]))
    return pairs


def _build_header_blocks(manifest: dict[str, Any]) -> tuple[bytes, bytes] | None:
    req_headers = _extract_header_pairs(manifest.get("request_headers"))
    resp_headers = _extract_header_pairs(manifest.get("response_headers"))
    if req_headers is None or resp_headers is None:
        return None

    req_lines = [f"{manifest['method']} {manifest['url']} {manifest['http_version']}"]
    req_lines.extend(f"{k}: {v}" for k, v in req_headers)
    req_block = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")

    reason = manifest["reason_phrase"]
    status_line = (
        f"{manifest['http_version']} {manifest['status_code']} {reason}"
        if reason
        else f"{manifest['http_version']} {manifest['status_code']}"
    )
    resp_lines = [status_line]
    resp_lines.extend(f"{k}: {v}" for k, v in resp_headers)
    resp_block = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("utf-8")
    return req_block, resp_block


def _verify_single_binding(
    zf: zipfile.ZipFile,
    finding_id: str,
    binding_id: str,
    files: dict[str, zipfile.ZipInfo],
    *,
    max_manifest_bytes: int,
    budget: _ExpandedBudget,
) -> list[str]:
    prefix = f"evidence/{finding_id}/{binding_id}"
    raw_manifest, read_err = _read_bounded_bytes(
        zf, files["manifest.json"], max_entry_bytes=max_manifest_bytes, budget=budget
    )
    if read_err is not None or raw_manifest is None:
        return [f"{prefix}/manifest.json: {read_err or 'unreadable'}"]

    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [f"{prefix}/manifest.json: invalid UTF-8 JSON"]

    if not isinstance(manifest, dict):
        return [f"{prefix}/manifest.json: root must be a JSON object"]

    errors: list[str] = []
    if manifest.get("finding_id") != finding_id:
        errors.append(f"{prefix}: manifest finding_id does not match archive path")
    if manifest.get("binding_id") != binding_id:
        errors.append(f"{prefix}: manifest binding_id does not match archive path")

    recomputed = _recompute_snapshot_id_from_manifest(manifest)
    if recomputed is None:
        errors.append(f"{prefix}: manifest missing or invalid required metadata fields")
        return errors
    if manifest.get("snapshot_id") != recomputed:
        errors.append(f"{prefix}: recomputed snapshot_id does not match manifest")

    req_sha, req_len, req_err = _hash_stream_entry(zf, files["request.bin"], budget=budget)
    if req_err is not None:
        errors.append(f"{prefix}/request.bin: {req_err}")
    elif req_len != manifest["request_length"] or req_sha != manifest["request_sha256"]:
        errors.append(f"{prefix}/request.bin: length or SHA-256 mismatch against manifest")

    resp_sha, resp_len, resp_err = _hash_stream_entry(zf, files["response.bin"], budget=budget)
    if resp_err is not None:
        errors.append(f"{prefix}/response.bin: {resp_err}")
    elif resp_len != manifest["response_length"] or resp_sha != manifest["response_sha256"]:
        errors.append(f"{prefix}/response.bin: length or SHA-256 mismatch against manifest")

    header_blocks = _build_header_blocks(manifest)
    if header_blocks is None:
        errors.append(f"{prefix}: unable to reconstruct HTTP header blocks from manifest")
        return errors
    req_header_block, resp_header_block = header_blocks

    req_http_err = _verify_http_entry(
        zf,
        files["request.http"],
        expected_header_block=req_header_block,
        expected_body_sha256=manifest["request_sha256"],
        expected_body_length=manifest["request_length"],
        expected_http_sha256=manifest.get("request_http_sha256")
        if isinstance(manifest.get("request_http_sha256"), str)
        else None,
        budget=budget,
    )
    if req_http_err is not None:
        errors.append(f"{prefix}/request.http: {req_http_err}")

    resp_http_err = _verify_http_entry(
        zf,
        files["response.http"],
        expected_header_block=resp_header_block,
        expected_body_sha256=manifest["response_sha256"],
        expected_body_length=manifest["response_length"],
        expected_http_sha256=manifest.get("response_http_sha256")
        if isinstance(manifest.get("response_http_sha256"), str)
        else None,
        budget=budget,
    )
    if resp_http_err is not None:
        errors.append(f"{prefix}/response.http: {resp_http_err}")

    return errors


def verify_evidence_zip(
    zip_path: Path,
    *,
    expected_sha256: str | None = None,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_entries: int = MAX_ENTRIES,
    max_manifest_bytes: int = MAX_MANIFEST_BYTES,
    max_expanded_bytes: int = MAX_EXPANDED_BYTES,
) -> VerificationReport:
    """Verify an ``md-zip`` evidence bundle offline and in-place without extraction."""
    archive_path = Path(zip_path)
    if not archive_path.is_file():
        return VerificationReport(
            ok=False,
            internal_consistency=False,
            sender_authenticity=SenderAuthenticity.ABSENT
            if expected_sha256 is None
            else SenderAuthenticity.MISMATCHED,
            bundle_sha256="",
            expected_sha256=expected_sha256,
            checked_bindings=0,
            errors=("archive file does not exist",),
        )

    archive_size = archive_path.stat().st_size
    if archive_size > max_archive_bytes:
        return VerificationReport(
            ok=False,
            internal_consistency=False,
            sender_authenticity=SenderAuthenticity.ABSENT
            if expected_sha256 is None
            else SenderAuthenticity.MISMATCHED,
            bundle_sha256="",
            expected_sha256=expected_sha256,
            checked_bindings=0,
            errors=(f"archive size exceeds maximum limit ({max_archive_bytes} bytes)",),
        )

    bundle_sha256 = _compute_file_sha256(archive_path)
    authenticity = _evaluate_sender_authenticity(bundle_sha256, expected_sha256)

    errors: list[str] = []
    checked_bindings = 0

    try:
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            bindings, struct_errors = _scan_zip_structure(
                zf,
                max_entries=max_entries,
                max_expanded_bytes=max_expanded_bytes,
            )
            errors.extend(struct_errors)
            budget = _ExpandedBudget(max_expanded_bytes)
            for (finding_id, binding_id), files in sorted(bindings.items()):
                if set(files) != _REQUIRED_BINDING_FILES:
                    continue
                binding_errors = _verify_single_binding(
                    zf,
                    finding_id,
                    binding_id,
                    files,
                    max_manifest_bytes=max_manifest_bytes,
                    budget=budget,
                )
                errors.extend(binding_errors)
                checked_bindings += 1
    except (zipfile.BadZipFile, OSError):
        errors.append("archive is not a valid ZIP file")

    internal_ok = len(errors) == 0
    overall_ok = internal_ok and authenticity != SenderAuthenticity.MISMATCHED
    return VerificationReport(
        ok=overall_ok,
        internal_consistency=internal_ok,
        sender_authenticity=authenticity,
        bundle_sha256=bundle_sha256,
        expected_sha256=expected_sha256,
        checked_bindings=checked_bindings,
        errors=tuple(errors),
    )


__all__ = [
    "MAX_ARCHIVE_BYTES",
    "MAX_ENTRIES",
    "MAX_EXPANDED_BYTES",
    "MAX_MANIFEST_BYTES",
    "SenderAuthenticity",
    "VerificationReport",
    "verify_evidence_zip",
]
