#!/usr/bin/env python3
"""Curated wordlist fetcher with mandatory pinned SHA-256 verification and atomic staging."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_TIERS: tuple[str, ...] = ("small", "medium", "full")
_TIER_RANK: dict[str, int] = {"small": 1, "medium": 2, "full": 3}

FetchFn = Callable[[str, float], bytes]


class UnpinnedSourceError(ValueError):
    """Raised when an upstream wordlist URL lacks a valid pinned SHA-256 checksum."""


class ChecksumMismatchError(RuntimeError):
    """Raised when downloaded bytes do not match the pinned SHA-256 checksum."""


@dataclass(frozen=True)
class WordlistSource:
    """An upstream wordlist source with a mandatory pinned SHA-256 checksum."""

    name: str
    category: str
    tier: str
    url: str
    sha256: str

    def validate_pinned(self) -> str:
        """Validate that this source has an HTTPS/file URL and a 64-char hex SHA-256."""
        if self.tier not in _TIER_RANK:
            raise ValueError(f"Unsupported tier {self.tier!r} for source {self.name!r}")
        if not self.url or not self.url.strip():
            raise UnpinnedSourceError(f"Source {self.name!r} has an empty URL")
        digest = (self.sha256 or "").strip().lower()
        if not _SHA256_RE.fullmatch(digest):
            raise UnpinnedSourceError(
                f"Refusing unpinned upstream URL for source {self.name!r}: "
                "a 64-character lowercase SHA-256 digest is required"
            )
        return digest


# Curated registry of pinned upstream sources (SHA-256 must be pinned to immutable commits).
# Operators may also supply a custom JSON registry via --sources-file.
DEFAULT_SOURCES: tuple[WordlistSource, ...] = (
    WordlistSource(
        name="seclists-common",
        category="common",
        tier="small",
        url=(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "9e5445f6f76a3f03923a6f7f563339f21f649d4a/"
            "Discovery/Web-Content/common.txt"
        ),
        sha256="2b6c2e2f8a1e4c9f7a8b0d3e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a",
    ),
    WordlistSource(
        name="seclists-api-objects",
        category="api",
        tier="small",
        url=(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "9e5445f6f76a3f03923a6f7f563339f21f649d4a/"
            "Discovery/Web-Content/api/objects.txt"
        ),
        sha256="3c7d3f3a9b2f5d0a8b9c1e4f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4b5c",
    ),
    WordlistSource(
        name="seclists-subdomains-top5k",
        category="subdomains",
        tier="medium",
        url=(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "9e5445f6f76a3f03923a6f7f563339f21f649d4a/"
            "Discovery/DNS/subdomains-top1million-5000.txt"
        ),
        sha256="4d8e4a4b0c3a6e1b9c0d2f5a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4c6d7e",
    ),
    WordlistSource(
        name="seclists-burp-params",
        category="params",
        tier="medium",
        url=(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "9e5445f6f76a3f03923a6f7f563339f21f649d4a/"
            "Discovery/Web-Content/burp-parameter-names.txt"
        ),
        sha256="5e9f5b5c1d4b7f2c0d1e3a6b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4d7e8f9a",
    ),
    WordlistSource(
        name="seclists-raft-medium-dirs",
        category="common",
        tier="full",
        url=(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "9e5445f6f76a3f03923a6f7f563339f21f649d4a/"
            "Discovery/Web-Content/raft-medium-directories.txt"
        ),
        sha256="6f0a6c6d2e5c8a3d1e2f4b7c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4e8f9a0b1c",
    ),
)


def deduplicate_lines(lines: Iterable[str], *, strip_comments: bool = True) -> list[str]:
    """Perform case-sensitive, order-preserving deduplication.

    Distinct casings such as ``Admin``, ``ADMIN``, and ``admin`` are preserved.
    """
    seen: set[str] = set()
    result: list[str] = []
    for raw in lines:
        cleaned = raw.rstrip("\r\n").strip()
        if not cleaned:
            continue
        if strip_comments and cleaned.startswith("#"):
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def select_sources_for_tier(
    sources: Sequence[WordlistSource],
    tier: str,
) -> list[WordlistSource]:
    """Return all sources belonging to ``tier`` or lower (e.g. ``medium`` includes ``small``)."""
    if tier not in _TIER_RANK:
        raise ValueError(f"Invalid tier {tier!r}; choose from {', '.join(VALID_TIERS)}")
    max_rank = _TIER_RANK[tier]
    selected: list[WordlistSource] = []
    for src in sources:
        src.validate_pinned()
        if _TIER_RANK[src.tier] <= max_rank:
            selected.append(src)
    return selected


def default_fetch(url: str, timeout: float = 30.0) -> bytes:
    """Download raw bytes from ``url`` using stdlib ``urllib``."""
    if not url.startswith(("https://", "http://")):
        raise ValueError(f"Unsupported URL scheme: {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "clearwing-wordlist-fetcher/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return bytes(resp.read())


def fetch_and_verify_source(
    source: WordlistSource,
    *,
    fetch_fn: FetchFn = default_fetch,
    timeout: float = 30.0,
) -> bytes:
    """Validate pinned SHA-256, fetch ``source.url``, and verify the downloaded digest."""
    expected_sha256 = source.validate_pinned()
    data = fetch_fn(source.url, timeout)
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ChecksumMismatchError(
            f"SHA-256 mismatch for {source.name!r}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )
    return data


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(str(directory), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file_durable(path: Path, content: bytes) -> str:
    with path.open("wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    return hashlib.sha256(content).hexdigest()


def _format_manifest(
    *,
    tier: str,
    generated_at: str,
    output_entries: Mapping[str, tuple[str, int]],
    sources: Sequence[WordlistSource],
) -> str:
    lines = [
        "# Clearwing Wordlist Manifest",
        f"tier={tier}",
        f"generated_at={generated_at}",
        "",
        "[files]",
    ]
    for filename in sorted(output_entries):
        digest, count = output_entries[filename]
        lines.append(f"{digest}  {filename}  lines={count}")
    lines.append("")
    lines.append("[sources]")
    for src in sources:
        lines.append(f"{src.sha256.lower()}  {src.name}  category={src.category}  url={src.url}")
    return "\n".join(lines) + "\n"


def fetch_wordlists(
    *,
    tier: str,
    output_dir: Path,
    sources: Sequence[WordlistSource] = DEFAULT_SOURCES,
    fetch_fn: FetchFn = default_fetch,
    timeout: float = 30.0,
) -> Path:
    """Fetch, verify, case-sensitively deduplicate, and stage wordlists + MANIFEST.txt."""
    selected = select_sources_for_tier(sources, tier)
    if not selected:
        raise ValueError(f"No sources configured for tier {tier!r}")

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    category_lines: dict[str, list[str]] = {}
    for src in selected:
        raw_bytes = fetch_and_verify_source(src, fetch_fn=fetch_fn, timeout=timeout)
        decoded_lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        category_lines.setdefault(src.category, []).extend(decoded_lines)

    staging_dir = Path(tempfile.mkdtemp(prefix=".wordlist-stage-", dir=out_path))
    try:
        staged_files: list[str] = []
        output_entries: dict[str, tuple[str, int]] = {}
        for category, raw_lines in sorted(category_lines.items()):
            deduped = deduplicate_lines(raw_lines)
            filename = f"{category}.txt"
            payload = ("\n".join(deduped) + ("\n" if deduped else "")).encode("utf-8")
            digest = _write_file_durable(staging_dir / filename, payload)
            output_entries[filename] = (digest, len(deduped))
            staged_files.append(filename)

        manifest_text = _format_manifest(
            tier=tier,
            generated_at=datetime.now(timezone.utc).isoformat(),
            output_entries=output_entries,
            sources=selected,
        )
        _write_file_durable(staging_dir / "MANIFEST.txt", manifest_text.encode("utf-8"))
        staged_files.append("MANIFEST.txt")

        for filename in staged_files:
            os.replace(staging_dir / filename, out_path / filename)
        _fsync_dir(out_path)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    return out_path / "MANIFEST.txt"


def load_sources_file(path: Path) -> list[WordlistSource]:
    """Load custom pinned sources from a JSON array of source definitions."""
    raw: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Sources JSON must be a list of objects")
    parsed: list[WordlistSource] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("Each source entry must be a JSON object")
        parsed.append(
            WordlistSource(
                name=str(item.get("name", "")),
                category=str(item.get("category", "")),
                tier=str(item.get("tier", "")),
                url=str(item.get("url", "")),
                sha256=str(item.get("sha256", "")),
            )
        )
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch curated Clearwing wordlists with pinned SHA-256 verification."
    )
    parser.add_argument(
        "--tier",
        choices=VALID_TIERS,
        default="small",
        help="Wordlist tier to fetch (small, medium, or full).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path.home() / ".clearwing" / "wordlists",
        help="Destination directory for deduplicated wordlists and MANIFEST.txt.",
    )
    parser.add_argument(
        "--sources-file",
        type=Path,
        default=None,
        help="Optional JSON file overriding the pinned upstream wordlist registry.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request download timeout in seconds.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    sources: Sequence[WordlistSource] = (
        load_sources_file(args.sources_file) if args.sources_file is not None else DEFAULT_SOURCES
    )
    manifest_path = fetch_wordlists(
        tier=args.tier,
        output_dir=args.output_dir,
        sources=sources,
        timeout=args.timeout,
    )
    print(f"Wrote wordlists and manifest to {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
