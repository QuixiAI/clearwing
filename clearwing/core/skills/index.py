"""Zero-Neo4j Hybrid SQLite FTS5 + Vector RRF Skill Index with typed relations and role ACLs."""

from __future__ import annotations

import math
import re
import sqlite3
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

RELATION_MAP: dict[str, tuple[str, bool]] = {
    "requires": ("REQUIRES", False),
    "validated_by": ("VALIDATED_BY", False),
    "composes_with": ("COMPOSES_WITH", True),
    "specializes": ("SPECIALIZES", False),
    "alternative_to": ("ALTERNATIVE_TO", True),
    "conflicts_with": ("CONFLICTS_WITH", True),
}

_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


@dataclass(frozen=True)
class IndexedSkill:
    """Canonical skill record indexed strictly on trigger metadata (never full body)."""

    name: str
    canonical_path: str
    file_path: Path
    description: str
    when_to_use: str = ""
    subdomain: str = ""
    tags: tuple[str, ...] = ()
    mitre_attack: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    relations: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class SkillHit:
    skill: IndexedSkill
    score: float
    matched_by: tuple[str, ...]


def parse_skill_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse leading YAML frontmatter ``--- ... ---`` returning ``(meta, body)``."""
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text
    raw_yaml = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    try:
        parsed = yaml.safe_load(raw_yaml) or {}
        return (parsed if isinstance(parsed, dict) else {}), body
    except Exception:
        return {}, body


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _as_tuple(val: Any) -> tuple[str, ...]:
    if not val:
        return ()
    if isinstance(val, str):
        return tuple(x.strip() for x in val.split(",") if x.strip())
    if isinstance(val, (list, tuple)):
        return tuple(str(x).strip() for x in val if str(x).strip())
    return ()


def _path_allowed(canonical_path: str, allowed_prefixes: Sequence[str] | None) -> bool:
    if not allowed_prefixes:
        return True
    return any(canonical_path.startswith(prefix) for prefix in allowed_prefixes)


class SkillIndex:
    """In-memory SQLite FTS5 + optional vector RRF skill search with typed relations and ACLs."""

    def __init__(
        self,
        roots: Sequence[tuple[str, Path]],
        *,
        embed_fn: Callable[[str], Sequence[float]] | None = None,
        rrf_k: int = 60,
    ) -> None:
        self._rrf_k = rrf_k
        self._embed_fn = embed_fn
        self._skills_by_name: dict[str, IndexedSkill] = {}
        self._skills_by_path: dict[str, IndexedSkill] = {}
        self._edges: dict[str, list[tuple[str, str]]] = {}
        self._vectors: dict[str, list[float]] = {}
        self._conn = sqlite3.connect(":memory:")
        self._conn.execute(
            "CREATE VIRTUAL TABLE skills_fts USING fts5(name, description, when_to_use)"
        )
        self._ingest(roots)

    def close(self) -> None:
        self._conn.close()

    def _parse_skill_file(self, prefix: str, root_dir: Path, md_file: Path) -> IndexedSkill | None:
        try:
            raw = md_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        fm, body = parse_skill_frontmatter(raw)
        raw_meta = fm.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        rel = md_file.relative_to(root_dir).as_posix()
        canonical_path = f"/skills/{prefix}/{rel}".replace("//", "/")
        fallback_name = md_file.parent.name if md_file.name == "SKILL.md" else md_file.stem
        name = str(fm.get("name") or fallback_name).strip()
        desc = str(fm.get("description") or "").strip()
        if not desc:
            for line in body.splitlines():
                s = line.strip()
                if s and not s.startswith("#"):
                    desc = s[:200]
                    break
        raw_rel_obj = meta.get("skillogy")
        raw_rel: dict[str, Any] = raw_rel_obj if isinstance(raw_rel_obj, dict) else {}
        relations = {
            edge_type: targets
            for rkey, (edge_type, _) in RELATION_MAP.items()
            if (targets := _as_tuple(raw_rel.get(rkey)))
        }
        return IndexedSkill(
            name=name,
            canonical_path=canonical_path,
            file_path=md_file,
            description=desc,
            when_to_use=str(meta.get("when_to_use") or "").strip(),
            subdomain=str(meta.get("subdomain") or "").strip(),
            tags=_as_tuple(meta.get("tags")),
            mitre_attack=_as_tuple(meta.get("mitre_attack")),
            allowed_tools=_as_tuple(fm.get("allowed-tools") or fm.get("allowed_tools")),
            relations=relations,
        )

    def _ingest(self, roots: Sequence[tuple[str, Path]]) -> None:
        for prefix, root_dir in roots:
            if not root_dir.is_dir():
                continue
            for md_file in sorted(root_dir.rglob("*.md")):
                if md_file.name.upper() in ("NOTICE.MD", "README.MD"):
                    continue
                if md_file.name != "SKILL.md" and md_file.parent != root_dir:
                    continue
                skill = self._parse_skill_file(prefix, root_dir, md_file)
                if skill is None:
                    continue
                self._skills_by_name[skill.name] = skill
                self._skills_by_path[skill.canonical_path] = skill
                self._conn.execute(
                    "INSERT INTO skills_fts (name, description, when_to_use) VALUES (?, ?, ?)",
                    (skill.name, skill.description, skill.when_to_use),
                )
                if self._embed_fn is not None:
                    try:
                        self._vectors[skill.name] = list(
                            self._embed_fn(f"{skill.name}\n{skill.description}\n{skill.when_to_use}")
                        )
                    except Exception:
                        pass

        for skill in self._skills_by_name.values():
            for edge_type, symmetric in RELATION_MAP.values():
                for target in skill.relations.get(edge_type, ()):
                    if target in self._skills_by_name and target != skill.name:
                        self._edges.setdefault(skill.name, []).append((edge_type, target))
                        if symmetric:
                            self._edges.setdefault(target, []).append((edge_type, skill.name))

    def count(self) -> int:
        return len(self._skills_by_name)

    def load(
        self,
        name_or_path: str,
        *,
        allowed_path_prefixes: Sequence[str] | None = None,
    ) -> tuple[IndexedSkill, str] | None:
        """Load by exact canonical path OR exact frontmatter name with post-resolution ACL check."""
        skill = self._skills_by_path.get(name_or_path) or self._skills_by_name.get(name_or_path)
        if skill is None:
            return None
        if not _path_allowed(skill.canonical_path, allowed_path_prefixes):
            raise PermissionError(
                f"Skill {skill.canonical_path!r} is outside allowed role prefixes {list(allowed_path_prefixes or ())}"
            )
        return skill, skill.file_path.read_text(encoding="utf-8", errors="replace")

    def _filter_candidates(
        self,
        *,
        subdomain: str | None,
        tag: str | None,
        mitre_id: str | None,
        allowed_path_prefixes: Sequence[str] | None,
    ) -> set[str]:
        candidates: set[str] = set()
        for name, s in self._skills_by_name.items():
            if not _path_allowed(s.canonical_path, allowed_path_prefixes):
                continue
            if subdomain and s.subdomain.lower() != subdomain.lower():
                continue
            if tag and tag.lower() not in {t.lower() for t in s.tags}:
                continue
            if mitre_id and mitre_id.upper() not in {m.upper() for m in s.mitre_attack}:
                continue
            candidates.add(name)
        return candidates

    def _lexical_ranks(self, query: str, candidates: set[str], limit: int) -> dict[str, int]:
        tokens = _FTS_TOKEN_RE.findall(query)
        ranks: dict[str, int] = {}
        if not tokens:
            return ranks
        fts_query = " OR ".join(f'"{t}"' for t in tokens[:16])
        rows = self._conn.execute(
            "SELECT name, bm25(skills_fts) AS rank FROM skills_fts "
            "WHERE skills_fts MATCH ? ORDER BY rank ASC LIMIT ?",
            (fts_query, max(limit * 5, 50)),
        ).fetchall()
        rank_idx = 0
        for row_name, _bm25 in rows:
            if row_name in candidates:
                rank_idx += 1
                ranks[row_name] = rank_idx
        return ranks

    def _semantic_ranks(self, query: str, candidates: set[str], limit: int) -> dict[str, int]:
        if self._embed_fn is None or not self._vectors:
            return {}
        try:
            qvec = list(self._embed_fn(query))
            scored = [
                (_cosine(qvec, self._vectors[n]), n) for n in candidates if n in self._vectors
            ]
            scored.sort(key=lambda item: item[0], reverse=True)
            return {
                n: idx
                for idx, (sim, n) in enumerate(scored[: max(limit * 5, 50)], start=1)
                if sim > 0.15
            }
        except Exception:
            return {}

    def find(
        self,
        query: str = "",
        *,
        subdomain: str | None = None,
        tag: str | None = None,
        mitre_id: str | None = None,
        allowed_path_prefixes: Sequence[str] | None = None,
        limit: int = 10,
    ) -> list[SkillHit]:
        """Hybrid lexical (FTS5 BM25) + optional semantic vector RRF search with role ACLs."""
        candidates = self._filter_candidates(
            subdomain=subdomain,
            tag=tag,
            mitre_id=mitre_id,
            allowed_path_prefixes=allowed_path_prefixes,
        )
        if not query.strip():
            ordered = sorted(candidates)[:limit]
            return [SkillHit(self._skills_by_name[n], 1.0, ("structured",)) for n in ordered]

        lexical_ranks = self._lexical_ranks(query, candidates, limit)
        semantic_ranks = self._semantic_ranks(query, candidates, limit)

        fused: list[SkillHit] = []
        for name in set(lexical_ranks) | set(semantic_ranks):
            score = 0.0
            legs: list[str] = []
            if name in lexical_ranks:
                score += 1.0 / (self._rrf_k + lexical_ranks[name])
                legs.append("lexical")
            if name in semantic_ranks:
                score += 1.0 / (self._rrf_k + semantic_ranks[name])
                legs.append("semantic")
            fused.append(SkillHit(self._skills_by_name[name], score, tuple(legs)))

        fused.sort(key=lambda h: (-h.score, h.skill.name))
        return fused[:limit]

    def traverse(
        self,
        start_name: str,
        *,
        edge_types: Sequence[str] | None = None,
        max_depth: int = 2,
        allowed_path_prefixes: Sequence[str] | None = None,
    ) -> list[tuple[str, IndexedSkill]]:
        """BFS traversal over typed skill relations respecting role path-prefix ACLs."""
        if start_name not in self._skills_by_name:
            return []
        depth_cap = max(1, min(5, max_depth))
        allowed_edges = set(edge_types) if edge_types else None
        visited = {start_name}
        queue: deque[tuple[str, int]] = deque([(start_name, 0)])
        results: list[tuple[str, IndexedSkill]] = []

        while queue:
            curr, depth = queue.popleft()
            if depth >= depth_cap:
                continue
            for edge_type, nxt in self._edges.get(curr, ()):
                if allowed_edges is not None and edge_type not in allowed_edges:
                    continue
                if nxt in visited:
                    continue
                visited.add(nxt)
                target_skill = self._skills_by_name[nxt]
                if _path_allowed(target_skill.canonical_path, allowed_path_prefixes):
                    results.append((edge_type, target_skill))
                    queue.append((nxt, depth + 1))
        return results
