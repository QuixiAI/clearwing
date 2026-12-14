"""Three-way negative-control evidence gate and hash-chained evidence custody manifest."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class EvidenceGateResult:
    """Outcome of the 3-way negative-control evidence check."""

    passed: bool
    success_matches: tuple[str, ...] = ()
    negative_matches: tuple[str, ...] = ()
    noise_matches: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def _compile_patterns(patterns: Sequence[str], label: str) -> tuple[list[re.Pattern[str]], list[str]]:
    compiled: list[re.Pattern[str]] = []
    errors: list[str] = []
    if not patterns:
        errors.append(f"{label} must contain at least one regex pattern")
        return compiled, errors
    for pat in patterns:
        try:
            compiled.append(re.compile(pat, re.MULTILINE))
        except re.error as exc:
            errors.append(f"invalid {label} regex {pat!r}: {exc}")
    return compiled, errors


def validate_evidence_gate(
    *,
    success_output: str,
    negative_output: str,
    success_patterns: Sequence[str],
    negative_patterns: Sequence[str],
) -> EvidenceGateResult:
    """Enforce three-way proof before promoting a finding:

    1. At least one ``success_pattern`` matches ``success_output``.
    2. At least one ``negative_pattern`` matches ``negative_output`` (baseline control).
    3. Zero ``success_patterns`` match ``negative_output`` (eliminates noisy signatures).
    """
    succ_re, succ_errs = _compile_patterns(success_patterns, "success_patterns")
    neg_re, neg_errs = _compile_patterns(negative_patterns, "negative_patterns")
    errors = [*succ_errs, *neg_errs]
    if errors:
        return EvidenceGateResult(passed=False, errors=tuple(errors))

    succ_hits = tuple(p.pattern for p in succ_re if p.search(success_output))
    neg_hits = tuple(p.pattern for p in neg_re if p.search(negative_output))
    noise_hits = tuple(p.pattern for p in succ_re if p.search(negative_output))

    if not succ_hits:
        errors.append("no success_pattern matched success_output")
    if not neg_hits:
        errors.append("no negative_pattern matched negative_output")
    if noise_hits:
        errors.append(f"success_pattern(s) matched negative_output (false positive): {noise_hits}")

    return EvidenceGateResult(
        passed=not errors,
        success_matches=succ_hits,
        negative_matches=neg_hits,
        noise_matches=noise_hits,
        errors=tuple(errors),
    )


def _read_confined_nofollow(root: Path, rel_path: str) -> str:
    """Read a workspace-relative file via dir_fd + O_NOFOLLOW to defeat symlink swaps."""
    resolved_root = root.resolve()
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Evidence path must be workspace-relative without '..': {rel_path!r}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(resolved_root), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for part in rel.parts[:-1]:
            nxt = os.open(part, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
        file_fd = os.open(rel.parts[-1], file_flags, dir_fd=dir_fd)
        try:
            with os.fdopen(file_fd, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except Exception:
            os.close(file_fd)
            raise
    finally:
        os.close(dir_fd)


def validate_evidence_files(
    *,
    workspace_root: Path,
    success_file: str,
    negative_file: str,
    success_patterns: Sequence[str],
    negative_patterns: Sequence[str],
) -> EvidenceGateResult:
    """Validate distinct workspace-relative evidence files via O_NOFOLLOW traversal."""
    if Path(success_file) == Path(negative_file):
        return EvidenceGateResult(
            passed=False,
            errors=("success_file and negative_file must be distinct files",),
        )
    try:
        succ_text = _read_confined_nofollow(workspace_root, success_file)
        neg_text = _read_confined_nofollow(workspace_root, negative_file)
    except Exception as exc:
        return EvidenceGateResult(passed=False, errors=(f"evidence file read error: {exc}",))

    return validate_evidence_gate(
        success_output=succ_text,
        negative_output=neg_text,
        success_patterns=success_patterns,
        negative_patterns=negative_patterns,
    )


@dataclass
class CustodyEntry:
    """One SHA-256 hash-chained evidence custody record."""

    index: int
    finding_id: str
    artifact_sha256: str
    prev_hash: str
    entry_hash: str
    timestamp: float
    hmac_hex: str = ""


@dataclass
class EvidenceCustodyChain:
    """Append-only SHA-256 hash chain with optional HMAC binding."""

    hmac_key: bytes | None = None
    entries: list[CustodyEntry] = field(default_factory=list)

    def _compute_hash(
        self, index: int, finding_id: str, artifact_sha256: str, prev_hash: str, timestamp: float
    ) -> str:
        payload = json.dumps(
            {
                "index": index,
                "finding_id": finding_id,
                "artifact_sha256": artifact_sha256,
                "prev_hash": prev_hash,
                "timestamp": timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(payload).hexdigest()

    def append(self, finding_id: str, artifact_bytes: bytes) -> CustodyEntry:
        idx = len(self.entries)
        prev = self.entries[-1].entry_hash if self.entries else "0" * 64
        art_sha = hashlib.sha256(artifact_bytes).hexdigest()
        ts = time.time()
        entry_hash = self._compute_hash(idx, finding_id, art_sha, prev, ts)
        mac = (
            hmac.new(self.hmac_key, entry_hash.encode(), hashlib.sha256).hexdigest()
            if self.hmac_key
            else ""
        )
        entry = CustodyEntry(
            index=idx,
            finding_id=finding_id,
            artifact_sha256=art_sha,
            prev_hash=prev,
            entry_hash=entry_hash,
            timestamp=ts,
            hmac_hex=mac,
        )
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self.entries):
            if entry.index != idx or entry.prev_hash != expected_prev:
                return False
            recomputed = self._compute_hash(
                entry.index, entry.finding_id, entry.artifact_sha256, entry.prev_hash, entry.timestamp
            )
            if not hmac.compare_digest(recomputed, entry.entry_hash):
                return False
            if self.hmac_key:
                expected_mac = hmac.new(
                    self.hmac_key, entry.entry_hash.encode(), hashlib.sha256
                ).hexdigest()
                if not hmac.compare_digest(expected_mac, entry.hmac_hex):
                    return False
            expected_prev = entry.entry_hash
        return True
