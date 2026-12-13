"""Immutable evidence store, offline ``md-zip`` exporter, and zero-dependency verifier."""

from __future__ import annotations

from clearwing.evidence.export import (
    export_md_zip,
    render_request_header_block,
    render_response_header_block,
)
from clearwing.evidence.store import (
    BlobIntegrityError,
    ConflictError,
    EvidenceBinding,
    EvidenceRole,
    EvidenceSnapshot,
    EvidenceStore,
    compute_snapshot_id,
    normalize_headers,
)
from clearwing.evidence.verify import (
    MAX_ARCHIVE_BYTES,
    MAX_ENTRIES,
    MAX_EXPANDED_BYTES,
    MAX_MANIFEST_BYTES,
    SenderAuthenticity,
    VerificationReport,
    verify_evidence_zip,
)

__all__ = [
    "BlobIntegrityError",
    "ConflictError",
    "EvidenceBinding",
    "EvidenceRole",
    "EvidenceSnapshot",
    "EvidenceStore",
    "MAX_ARCHIVE_BYTES",
    "MAX_ENTRIES",
    "MAX_EXPANDED_BYTES",
    "MAX_MANIFEST_BYTES",
    "SenderAuthenticity",
    "VerificationReport",
    "compute_snapshot_id",
    "export_md_zip",
    "normalize_headers",
    "render_request_header_block",
    "render_response_header_block",
    "verify_evidence_zip",
]
