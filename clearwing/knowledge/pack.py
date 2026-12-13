"""Offline versioned ATT&CK, OWASP WSTG, and MITRE CWE knowledge pack."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal

KnowledgeSource = Literal["attack", "wstg", "cwe", "all"]
SingleSource = Literal["attack", "wstg", "cwe"]

_VALID_SINGLE_SOURCES: tuple[SingleSource, ...] = ("attack", "wstg", "cwe")
_VALID_SOURCES: frozenset[str] = frozenset({"attack", "wstg", "cwe", "all"})
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
_SUBTOKEN_SPLIT_RE = re.compile(r"[._-]+")

_DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"
_DEFAULT_PACK: KnowledgePack | None = None


class KnowledgePackIntegrityError(ValueError):
    """Raised when an embedded knowledge pack fails SHA-256 integrity verification."""


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _tokenize(text: str) -> list[str]:
    lowered = text.lower()
    raw_tokens = _TOKEN_RE.findall(lowered)
    tokens: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if tok not in seen:
            seen.add(tok)
            tokens.append(tok)
    return tokens


def _expand_searchable_tokens(text: str) -> set[str]:
    lowered = text.lower()
    out: set[str] = set()
    for tok in _TOKEN_RE.findall(lowered):
        out.add(tok)
        for part in _SUBTOKEN_SPLIT_RE.split(tok):
            if part:
                out.add(part)
    return out


class KnowledgePack:
    """Zero-network offline loader and search index for ATT&CK, WSTG, and CWE packs."""

    def __init__(
        self,
        data_dir: Path | str | None = None,
        *,
        max_description_chars: int = 280,
    ) -> None:
        if max_description_chars < 16:
            raise ValueError("max_description_chars must be >= 16")
        self.data_dir = Path(data_dir) if data_dir is not None else _DEFAULT_DATA_DIR
        self.max_description_chars = max_description_chars
        self.sources: dict[str, dict[str, Any]] = {}
        self._entries: dict[SingleSource, list[dict[str, Any]]] = {
            "attack": [],
            "wstg": [],
            "cwe": [],
        }
        self._by_id: dict[SingleSource, dict[str, dict[str, Any]]] = {
            "attack": {},
            "wstg": {},
            "cwe": {},
        }
        self._load_and_verify()

    def _load_and_verify(self) -> None:
        sources_path = self.data_dir / "sources.json"
        if not sources_path.is_file():
            raise KnowledgePackIntegrityError(f"Missing sources manifest: {sources_path}")

        manifest = json.loads(sources_path.read_text(encoding="utf-8"))
        packs = manifest.get("packs")
        if not isinstance(packs, dict):
            raise KnowledgePackIntegrityError("Invalid sources.json: missing 'packs' object")

        for source in _VALID_SINGLE_SOURCES:
            meta = packs.get(source)
            if not isinstance(meta, dict):
                raise KnowledgePackIntegrityError(f"Missing pack metadata for '{source}'")
            filename = meta.get("file")
            expected_sha = meta.get("sha256")
            if not isinstance(filename, str) or not isinstance(expected_sha, str):
                raise KnowledgePackIntegrityError(
                    f"Invalid metadata for '{source}': missing 'file' or 'sha256'"
                )
            pack_path = self.data_dir / filename
            if not pack_path.is_file():
                raise KnowledgePackIntegrityError(f"Missing pack file: {pack_path}")

            actual_sha = _sha256_file(pack_path)
            if actual_sha != expected_sha:
                raise KnowledgePackIntegrityError(
                    f"SHA-256 mismatch for {source} ({filename}): "
                    f"expected {expected_sha}, got {actual_sha}"
                )

            raw_entries = json.loads(pack_path.read_text(encoding="utf-8"))
            if not isinstance(raw_entries, list):
                raise KnowledgePackIntegrityError(f"Pack '{source}' must contain a JSON list")

            self.sources[source] = dict(meta)
            self._entries[source] = raw_entries
            self._by_id[source] = {
                str(entry["id"]).upper(): entry for entry in raw_entries if "id" in entry
            }

    def _cap_description(self, text: str) -> tuple[str, bool]:
        if len(text) <= self.max_description_chars:
            return text, False
        cutoff = self.max_description_chars - 3
        return text[:cutoff].rstrip() + "...", True

    def _format_entry(
        self,
        source: SingleSource,
        entry: dict[str, Any],
        *,
        score: int,
    ) -> tuple[dict[str, Any], bool]:
        description, desc_truncated = self._cap_description(str(entry.get("description", "")))
        item: dict[str, Any] = {
            "source": source,
            "id": str(entry["id"]),
            "name": str(entry["name"]),
            "description": description,
            "description_truncated": desc_truncated,
            "url": str(entry["url"]),
            "tags": list(entry.get("tags", [])),
            "score": score,
        }
        for extra_key in ("tactics", "platforms", "category", "abstraction"):
            if extra_key in entry:
                item[extra_key] = entry[extra_key]
        return item, desc_truncated

    @staticmethod
    def _score_entry(entry: dict[str, Any], query_tokens: list[str]) -> int:
        id_text = str(entry.get("id", "")).lower()
        name_text = str(entry.get("name", "")).lower()
        desc_text = str(entry.get("description", "")).lower()
        tag_parts = [str(t).lower() for t in entry.get("tags", [])]
        for extra in ("tactics", "platforms"):
            val = entry.get(extra)
            if isinstance(val, list):
                tag_parts.extend(str(v).lower() for v in val)
        category = str(entry.get("category", "")).lower()
        if category:
            tag_parts.append(category)
        tags_text = " ".join(tag_parts)

        id_tokens = _expand_searchable_tokens(id_text)
        name_tokens = _expand_searchable_tokens(name_text)
        tags_tokens = _expand_searchable_tokens(tags_text)
        desc_tokens = _expand_searchable_tokens(desc_text)

        score = 0
        for tok in query_tokens:
            matched = False
            if tok == id_text or tok in id_tokens:
                score += 50
                matched = True
            if tok in name_tokens or tok in name_text:
                score += 20
                matched = True
            if tok in tags_tokens or tok in tags_text:
                score += 10
                matched = True
            if tok in desc_tokens or tok in desc_text:
                score += 5
                matched = True
            if not matched:
                return 0
        return score

    def lookup(
        self,
        source: KnowledgeSource,
        query: str,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Lookup taxonomy entries by exact ID or token-AND relevance search."""
        if source not in _VALID_SOURCES:
            raise ValueError(
                f"Invalid source '{source}'. Must be one of: attack, wstg, cwe, all."
            )
        if limit < 1:
            raise ValueError("limit must be >= 1")
        effective_limit = min(limit, 50)

        target_sources: tuple[SingleSource, ...] = (
            _VALID_SINGLE_SOURCES if source == "all" else (source,)  # type: ignore[assignment]
        )

        cleaned_query = query.strip()
        if not cleaned_query:
            return {
                "source": source,
                "query": query,
                "total_matches": 0,
                "truncated": False,
                "results": [],
            }

        # Exact-ID fast path.
        upper_query = cleaned_query.upper()
        exact_hits: list[tuple[SingleSource, dict[str, Any], int]] = []
        for src in target_sources:
            exact = self._by_id[src].get(upper_query)
            if exact is not None:
                exact_hits.append((src, exact, 1000))

        if exact_hits:
            formatted: list[dict[str, Any]] = []
            any_desc_truncated = False
            for src, entry, score in exact_hits[:effective_limit]:
                item, desc_trunc = self._format_entry(src, entry, score=score)
                formatted.append(item)
                any_desc_truncated = any_desc_truncated or desc_trunc
            return {
                "source": source,
                "query": query,
                "total_matches": len(exact_hits),
                "truncated": len(exact_hits) > len(formatted) or any_desc_truncated,
                "results": formatted,
            }

        # Token-AND scoring path.
        query_tokens = _tokenize(cleaned_query)
        if not query_tokens:
            return {
                "source": source,
                "query": query,
                "total_matches": 0,
                "truncated": False,
                "results": [],
            }

        scored: list[tuple[int, str, SingleSource, dict[str, Any]]] = []
        for src in target_sources:
            for entry in self._entries[src]:
                score = self._score_entry(entry, query_tokens)
                if score > 0:
                    scored.append((score, str(entry["id"]), src, entry))

        scored.sort(key=lambda item: (-item[0], item[1]))
        total_matches = len(scored)

        formatted = []
        any_desc_truncated = False
        for score, _entry_id, src, entry in scored[:effective_limit]:
            item, desc_trunc = self._format_entry(src, entry, score=score)
            formatted.append(item)
            any_desc_truncated = any_desc_truncated or desc_trunc

        return {
            "source": source,
            "query": query,
            "total_matches": total_matches,
            "truncated": total_matches > len(formatted) or any_desc_truncated,
            "results": formatted,
        }


def get_default_pack() -> KnowledgePack:
    """Return the lazily initialized process-wide embedded ``KnowledgePack``."""
    global _DEFAULT_PACK
    if _DEFAULT_PACK is None:
        _DEFAULT_PACK = KnowledgePack()
    return _DEFAULT_PACK
