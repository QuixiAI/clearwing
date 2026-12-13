"""Bundled offline micro-wordlists for Clearwing discovery and fuzzing."""

from __future__ import annotations

import re
from pathlib import Path

AVAILABLE_WORDLISTS: tuple[str, ...] = ("common", "api", "subdomains", "params")
_WORDLIST_DIR = Path(__file__).resolve().parent
_SAFE_NAME_RE = re.compile(r"^[a-z0-9_-]{1,64}$")


def get_wordlist_path(name: str) -> Path:
    """Return the filesystem path to a bundled wordlist (e.g. ``'common'`` or ``'api.txt'``)."""
    cleaned = name.strip()
    if cleaned.endswith(".txt"):
        cleaned = cleaned[:-4]
    if not _SAFE_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid wordlist name: {name!r}")
    path = _WORDLIST_DIR / f"{cleaned}.txt"
    if not path.is_file():
        raise FileNotFoundError(
            f"Unknown bundled wordlist {name!r}; available: {', '.join(AVAILABLE_WORDLISTS)}"
        )
    return path


def load_wordlist(name: str) -> list[str]:
    """Load a bundled wordlist as an ordered, case-preserving list of non-comment entries."""
    path = get_wordlist_path(name)
    entries: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        entries.append(line)
    return entries


__all__ = [
    "AVAILABLE_WORDLISTS",
    "get_wordlist_path",
    "load_wordlist",
]
