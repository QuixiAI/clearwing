"""Immutable content-addressed evidence store decoupled from disposable traffic logs."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    http_version TEXT NOT NULL,
    reason_phrase TEXT NOT NULL,
    request_headers_json TEXT NOT NULL,
    response_headers_json TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    response_sha256 TEXT NOT NULL,
    request_length INTEGER NOT NULL,
    response_length INTEGER NOT NULL,
    rewritten INTEGER NOT NULL DEFAULT 0,
    rewrite_rule_ids_json TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_bindings (
    binding_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    role TEXT NOT NULL,
    note TEXT NOT NULL,
    order_index INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (snapshot_id) REFERENCES evidence_snapshots(snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_evidence_bindings_finding
    ON evidence_bindings(finding_id, order_index, created_at);

CREATE TABLE IF NOT EXISTS finding_evidence_versions (
    finding_id TEXT PRIMARY KEY,
    evidence_version INTEGER NOT NULL DEFAULT 0,
    rendered_evidence_version INTEGER,
    updated_at TEXT NOT NULL,
    rendered_at TEXT
);
"""


class EvidenceRole(str, Enum):
    """Semantic role an evidence snapshot plays for a finding."""

    BASELINE = "baseline"
    PROOF = "proof"
    VERIFICATION = "verification"
    SUPPORTING = "supporting"


class ConflictError(RuntimeError):
    """Raised when a report commit targets a stale ``evidence_version``."""


class BlobIntegrityError(RuntimeError):
    """Raised when an immutable evidence blob is missing or fails SHA-256 verification."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_sha256(digest: str) -> str:
    cleaned = digest.strip().lower()
    if not _SHA256_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid SHA-256 hex digest: {digest!r}")
    return cleaned


def _validate_safe_id(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or cleaned in {".", ".."} or not _SAFE_SEGMENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid {label}: must match {_SAFE_SEGMENT_RE.pattern}")
    return cleaned


def _clean_header_token(text: str) -> str:
    return text.replace("\r", "").replace("\n", "")


def normalize_headers(
    headers: Mapping[str, str] | Sequence[tuple[str, str]] | Iterable[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    """Normalize HTTP headers into an immutable sequence of ``(name, value)`` pairs."""
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    return tuple((_clean_header_token(str(k)), _clean_header_token(str(v))) for k, v in pairs)


def compute_snapshot_id(
    *,
    method: str,
    url: str,
    status_code: int,
    http_version: str,
    reason_phrase: str,
    request_headers: Sequence[tuple[str, str]],
    response_headers: Sequence[tuple[str, str]],
    request_sha256: str,
    response_sha256: str,
    request_length: int,
    response_length: int,
    rewritten: bool,
    rewrite_rule_ids: Sequence[str],
    captured_at: str,
    source: str,
) -> str:
    """Compute a deterministic SHA-256 identifier over canonical snapshot metadata."""
    payload: dict[str, Any] = {
        "captured_at": captured_at,
        "http_version": http_version,
        "method": method,
        "reason_phrase": reason_phrase,
        "request_headers": [[k, v] for k, v in request_headers],
        "request_length": request_length,
        "request_sha256": request_sha256,
        "response_headers": [[k, v] for k, v in response_headers],
        "response_length": response_length,
        "response_sha256": response_sha256,
        "rewrite_rule_ids": list(rewrite_rule_ids),
        "rewritten": bool(rewritten),
        "source": source,
        "status_code": status_code,
        "url": url,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class EvidenceSnapshot:
    """Normalized, immutable HTTP exchange metadata referencing content-addressed bodies."""

    snapshot_id: str
    method: str
    url: str
    status_code: int
    request_headers: tuple[tuple[str, str], ...]
    response_headers: tuple[tuple[str, str], ...]
    request_sha256: str
    response_sha256: str
    request_length: int
    response_length: int
    captured_at: str
    rewritten: bool = False
    rewrite_rule_ids: tuple[str, ...] = ()
    http_version: str = "HTTP/1.1"
    reason_phrase: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        _validate_sha256(self.snapshot_id)
        _validate_sha256(self.request_sha256)
        _validate_sha256(self.response_sha256)
        if self.request_length < 0 or self.response_length < 0:
            raise ValueError("Body lengths must be non-negative")

    @classmethod
    def from_exchange(
        cls,
        *,
        method: str,
        url: str,
        status_code: int,
        request_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        response_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        request_body: bytes = b"",
        response_body: bytes = b"",
        rewritten: bool = False,
        rewrite_rule_ids: Sequence[str] = (),
        http_version: str = "HTTP/1.1",
        reason_phrase: str = "",
        captured_at: str | None = None,
        source: str = "",
    ) -> EvidenceSnapshot:
        """Build a normalized ``EvidenceSnapshot`` from raw HTTP exchange fields."""
        norm_method = _clean_header_token(method.strip().upper())
        norm_url = _clean_header_token(url.strip())
        norm_http_version = _clean_header_token(http_version.strip() or "HTTP/1.1")
        norm_reason = _clean_header_token(reason_phrase.strip())
        norm_req_headers = normalize_headers(request_headers)
        norm_resp_headers = normalize_headers(response_headers)
        req_sha = hashlib.sha256(request_body).hexdigest()
        resp_sha = hashlib.sha256(response_body).hexdigest()
        norm_rules = tuple(str(r) for r in rewrite_rule_ids)
        ts = captured_at or _utc_now_iso()
        snap_id = compute_snapshot_id(
            method=norm_method,
            url=norm_url,
            status_code=int(status_code),
            http_version=norm_http_version,
            reason_phrase=norm_reason,
            request_headers=norm_req_headers,
            response_headers=norm_resp_headers,
            request_sha256=req_sha,
            response_sha256=resp_sha,
            request_length=len(request_body),
            response_length=len(response_body),
            rewritten=bool(rewritten),
            rewrite_rule_ids=norm_rules,
            captured_at=ts,
            source=source,
        )
        return cls(
            snapshot_id=snap_id,
            method=norm_method,
            url=norm_url,
            status_code=int(status_code),
            request_headers=norm_req_headers,
            response_headers=norm_resp_headers,
            request_sha256=req_sha,
            response_sha256=resp_sha,
            request_length=len(request_body),
            response_length=len(response_body),
            captured_at=ts,
            rewritten=bool(rewritten),
            rewrite_rule_ids=norm_rules,
            http_version=norm_http_version,
            reason_phrase=norm_reason,
            source=source,
        )


@dataclass(frozen=True)
class EvidenceBinding:
    """Association binding an immutable ``EvidenceSnapshot`` to a finding."""

    binding_id: str
    finding_id: str
    snapshot_id: str
    role: EvidenceRole
    note: str
    order_index: int
    created_at: str
    snapshot: EvidenceSnapshot | None = None


def _fsync_directory(directory: Path) -> None:
    """Fsync a directory so atomic rename metadata is durable."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(str(directory), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class EvidenceStore:
    """Immutable SQLite + content-addressed blob store for finding evidence."""

    def __init__(self, db_path: Path, blob_dir: Path) -> None:
        self.db_path = Path(db_path)
        self.blob_dir = Path(blob_dir)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> EvidenceStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def blob_path(self, sha256: str) -> Path:
        """Return the content-addressed path ``blob_dir/<prefix>/<sha256>.bin``."""
        digest = _validate_sha256(sha256)
        return self.blob_dir / digest[:2] / f"{digest}.bin"

    def put_blob(self, data: bytes) -> str:
        """Atomically persist ``data`` to ``blob_dir/<prefix>/<sha256>.bin`` with fsync."""
        digest = hashlib.sha256(data).hexdigest()
        target = self.blob_path(digest)
        if target.exists():
            return digest

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{digest}.", suffix=".tmp", dir=target.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
            _fsync_directory(target.parent)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return digest

    def open_body(self, sha256: str) -> bytes:
        """Read a blob by SHA-256 and verify its hash on read."""
        digest = _validate_sha256(sha256)
        path = self.blob_path(digest)
        if not path.is_file():
            raise BlobIntegrityError(f"Evidence blob not found for digest {digest}")
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise BlobIntegrityError(
                f"Evidence blob integrity mismatch for {digest}: actual {actual}"
            )
        return data

    def put_snapshot(
        self,
        snapshot: EvidenceSnapshot,
        *,
        request_body: bytes | None = None,
        response_body: bytes | None = None,
    ) -> EvidenceSnapshot:
        """Persist snapshot bodies (if provided) and insert immutable snapshot metadata."""
        if request_body is not None:
            actual_req = self.put_blob(request_body)
            if actual_req != snapshot.request_sha256:
                raise BlobIntegrityError("Request body SHA-256 does not match snapshot metadata")
        if response_body is not None:
            actual_resp = self.put_blob(response_body)
            if actual_resp != snapshot.response_sha256:
                raise BlobIntegrityError("Response body SHA-256 does not match snapshot metadata")

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._insert_snapshot_row(snapshot)
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return snapshot

    def _insert_snapshot_row(self, snapshot: EvidenceSnapshot) -> None:
        self._conn.execute(
            """
            INSERT OR IGNORE INTO evidence_snapshots (
                snapshot_id, method, url, status_code, http_version, reason_phrase,
                request_headers_json, response_headers_json,
                request_sha256, response_sha256, request_length, response_length,
                rewritten, rewrite_rule_ids_json, captured_at, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snapshot.snapshot_id,
                snapshot.method,
                snapshot.url,
                snapshot.status_code,
                snapshot.http_version,
                snapshot.reason_phrase,
                json.dumps([list(h) for h in snapshot.request_headers]),
                json.dumps([list(h) for h in snapshot.response_headers]),
                snapshot.request_sha256,
                snapshot.response_sha256,
                snapshot.request_length,
                snapshot.response_length,
                1 if snapshot.rewritten else 0,
                json.dumps(list(snapshot.rewrite_rule_ids)),
                snapshot.captured_at,
                snapshot.source,
            ),
        )

    def bind_evidence(
        self,
        finding_id: str,
        snapshot: EvidenceSnapshot,
        role: EvidenceRole,
        note: str = "",
        *,
        order_index: int | None = None,
        request_body: bytes | None = None,
        response_body: bytes | None = None,
        binding_id: str | None = None,
    ) -> EvidenceBinding:
        """Transactionally bind ``snapshot`` to ``finding_id`` and bump ``evidence_version``."""
        safe_finding = _validate_safe_id(finding_id, "finding_id")
        safe_binding = (
            _validate_safe_id(binding_id, "binding_id")
            if binding_id is not None
            else f"bind-{uuid.uuid4().hex[:16]}"
        )
        if not isinstance(role, EvidenceRole):
            role = EvidenceRole(role)

        if request_body is not None:
            actual_req = self.put_blob(request_body)
            if actual_req != snapshot.request_sha256:
                raise BlobIntegrityError("Request body SHA-256 does not match snapshot metadata")
        if response_body is not None:
            actual_resp = self.put_blob(response_body)
            if actual_resp != snapshot.response_sha256:
                raise BlobIntegrityError("Response body SHA-256 does not match snapshot metadata")

        now_iso = _utc_now_iso()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._insert_snapshot_row(snapshot)
            if order_index is None:
                row = self._conn.execute(
                    "SELECT COALESCE(MAX(order_index), -1) AS max_idx "
                    "FROM evidence_bindings WHERE finding_id = ?",
                    (safe_finding,),
                ).fetchone()
                resolved_order = int(row["max_idx"]) + 1 if row is not None else 0
            else:
                resolved_order = int(order_index)

            self._conn.execute(
                """
                INSERT INTO evidence_bindings (
                    binding_id, finding_id, snapshot_id, role, note, order_index, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    safe_binding,
                    safe_finding,
                    snapshot.snapshot_id,
                    role.value,
                    note,
                    resolved_order,
                    now_iso,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO finding_evidence_versions (
                    finding_id, evidence_version, rendered_evidence_version, updated_at, rendered_at
                ) VALUES (?, 1, NULL, ?, NULL)
                ON CONFLICT(finding_id) DO UPDATE SET
                    evidence_version = finding_evidence_versions.evidence_version + 1,
                    updated_at = excluded.updated_at
                """,
                (safe_finding, now_iso),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

        return EvidenceBinding(
            binding_id=safe_binding,
            finding_id=safe_finding,
            snapshot_id=snapshot.snapshot_id,
            role=role,
            note=note,
            order_index=resolved_order,
            created_at=now_iso,
            snapshot=snapshot,
        )

    def get_evidence_version(self, finding_id: str) -> int:
        """Return the current ``evidence_version`` for ``finding_id`` (0 if none)."""
        row = self._conn.execute(
            "SELECT evidence_version FROM finding_evidence_versions WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        return int(row["evidence_version"]) if row is not None else 0

    def mark_report_rendered(self, finding_id: str, evidence_version: int) -> None:
        """Commit that a report rendered ``finding_id`` at ``evidence_version``.

        Raises :class:`ConflictError` if ``evidence_version`` is stale relative to
        the current ``finding_evidence_versions.evidence_version``.
        """
        now_iso = _utc_now_iso()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT evidence_version FROM finding_evidence_versions WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            current_version = int(row["evidence_version"]) if row is not None else 0
            if evidence_version != current_version:
                raise ConflictError(
                    f"Stale evidence_version {evidence_version} for finding {finding_id!r}; "
                    f"current version is {current_version}"
                )
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO finding_evidence_versions (
                        finding_id, evidence_version, rendered_evidence_version,
                        updated_at, rendered_at
                    ) VALUES (?, 0, 0, ?, ?)
                    """,
                    (finding_id, now_iso, now_iso),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE finding_evidence_versions
                    SET rendered_evidence_version = ?, rendered_at = ?
                    WHERE finding_id = ?
                    """,
                    (evidence_version, now_iso, finding_id),
                )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def is_report_stale(self, finding_id: str) -> bool:
        """Return True if ``finding_id`` has newer evidence than last rendered."""
        row = self._conn.execute(
            "SELECT evidence_version, rendered_evidence_version "
            "FROM finding_evidence_versions WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            return False
        current = int(row["evidence_version"])
        rendered = row["rendered_evidence_version"]
        if rendered is None:
            return current > 0
        return int(rendered) != current

    def list_bindings(self, finding_id: str) -> list[EvidenceBinding]:
        """Return all evidence bindings for ``finding_id`` ordered by ``order_index``."""
        rows = self._conn.execute(
            """
            SELECT
                b.binding_id, b.finding_id, b.snapshot_id, b.role, b.note,
                b.order_index, b.created_at,
                s.method, s.url, s.status_code, s.http_version, s.reason_phrase,
                s.request_headers_json, s.response_headers_json,
                s.request_sha256, s.response_sha256, s.request_length, s.response_length,
                s.rewritten, s.rewrite_rule_ids_json, s.captured_at, s.source
            FROM evidence_bindings b
            JOIN evidence_snapshots s ON s.snapshot_id = b.snapshot_id
            WHERE b.finding_id = ?
            ORDER BY b.order_index ASC, b.created_at ASC
            """,
            (finding_id,),
        ).fetchall()
        results: list[EvidenceBinding] = []
        for row in rows:
            req_headers = tuple(
                (str(k), str(v)) for k, v in json.loads(row["request_headers_json"])
            )
            resp_headers = tuple(
                (str(k), str(v)) for k, v in json.loads(row["response_headers_json"])
            )
            rule_ids = tuple(str(r) for r in json.loads(row["rewrite_rule_ids_json"]))
            snap = EvidenceSnapshot(
                snapshot_id=str(row["snapshot_id"]),
                method=str(row["method"]),
                url=str(row["url"]),
                status_code=int(row["status_code"]),
                request_headers=req_headers,
                response_headers=resp_headers,
                request_sha256=str(row["request_sha256"]),
                response_sha256=str(row["response_sha256"]),
                request_length=int(row["request_length"]),
                response_length=int(row["response_length"]),
                captured_at=str(row["captured_at"]),
                rewritten=bool(row["rewritten"]),
                rewrite_rule_ids=rule_ids,
                http_version=str(row["http_version"]),
                reason_phrase=str(row["reason_phrase"]),
                source=str(row["source"]),
            )
            results.append(
                EvidenceBinding(
                    binding_id=str(row["binding_id"]),
                    finding_id=str(row["finding_id"]),
                    snapshot_id=str(row["snapshot_id"]),
                    role=EvidenceRole(str(row["role"])),
                    note=str(row["note"]),
                    order_index=int(row["order_index"]),
                    created_at=str(row["created_at"]),
                    snapshot=snap,
                )
            )
        return results

    def gc_unreferenced_blobs(
        self,
        *,
        grace_seconds: float = 86400.0,
        now: float | None = None,
    ) -> list[str]:
        """Delete unreferenced blobs older than ``grace_seconds`` (default 24h)."""
        cutoff = (time.time() if now is None else now) - max(0.0, grace_seconds)
        referenced: set[str] = set()
        for row in self._conn.execute(
            "SELECT request_sha256, response_sha256 FROM evidence_snapshots"
        ):
            referenced.add(str(row["request_sha256"]))
            referenced.add(str(row["response_sha256"]))

        deleted: list[str] = []
        if not self.blob_dir.exists():
            return deleted

        for subdir in self.blob_dir.iterdir():
            if not subdir.is_dir():
                continue
            for candidate in subdir.iterdir():
                if not candidate.is_file() or candidate.suffix != ".bin":
                    continue
                digest = candidate.stem
                if not _SHA256_RE.fullmatch(digest) or digest in referenced:
                    continue
                try:
                    mtime = candidate.stat().st_mtime
                except FileNotFoundError:
                    continue
                if mtime <= cutoff:
                    candidate.unlink(missing_ok=True)
                    deleted.append(digest)
        return deleted


__all__ = [
    "BlobIntegrityError",
    "ConflictError",
    "EvidenceBinding",
    "EvidenceRole",
    "EvidenceSnapshot",
    "EvidenceStore",
    "compute_snapshot_id",
    "normalize_headers",
]
