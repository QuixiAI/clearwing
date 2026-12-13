from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar

T = TypeVar("T")

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class ToolEntry:
    """Minimal searchable descriptor for a tool in the catalog."""

    name: str
    description: str
    param_names: tuple[str, ...] = ()


def _tokenize(text: str) -> list[str]:
    expanded = _CAMEL_SPLIT_RE.sub(r"\1 \2", text)
    return _TOKEN_RE.findall(expanded.lower())


class ToolRAGProjector:
    """Pure-Python Okapi BM25 tool catalog projector."""

    def __init__(
        self,
        core_tools: frozenset[str],
        min_catalog_size: int = 20,
        top_k: int = 12,
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        if min_catalog_size < 0:
            raise ValueError("min_catalog_size must be >= 0")
        if top_k < 0:
            raise ValueError("top_k must be >= 0")
        self.core_tools = frozenset(core_tools)
        self.min_catalog_size = min_catalog_size
        self.top_k = top_k
        self.k1 = k1
        self.b = b

    def _bm25_scores(self, docs: list[list[str]], query_tokens: list[str]) -> list[float]:
        num_docs = len(docs)
        if num_docs == 0 or not query_tokens:
            return [0.0] * num_docs

        doc_freqs: Counter[str] = Counter()
        doc_term_counts: list[Counter[str]] = []
        total_len = 0

        for tokens in docs:
            counts = Counter(tokens)
            doc_term_counts.append(counts)
            total_len += len(tokens)
            for term in counts:
                doc_freqs[term] += 1

        avgdl = total_len / num_docs if total_len > 0 else 1.0
        query_terms = list(dict.fromkeys(query_tokens))
        scores: list[float] = []

        for idx, counts in enumerate(doc_term_counts):
            doc_len = len(docs[idx])
            score = 0.0
            for term in query_terms:
                tf = counts.get(term, 0)
                if tf == 0:
                    continue
                df = doc_freqs.get(term, 0)
                idf = math.log(((num_docs - df + 0.5) / (df + 0.5)) + 1.0)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / avgdl))
                score += idf * ((tf * (self.k1 + 1.0)) / denom)
            scores.append(score)

        return scores

    def project(
        self,
        tools: Sequence[T],
        query: str,
        *,
        key_fn: Callable[[T], ToolEntry],
        extra_keep: frozenset[str] = frozenset(),
    ) -> list[T]:
        """Project a large tool catalog to core tools plus top-k BM25 matches."""
        if len(tools) < self.min_catalog_size or not query.strip():
            return list(tools)

        entries = [key_fn(tool) for tool in tools]
        keep_names = self.core_tools | extra_keep

        docs = [
            _tokenize(f"{entry.name} {entry.description} {' '.join(entry.param_names)}")
            for entry in entries
        ]
        query_tokens = _tokenize(query)
        scores = self._bm25_scores(docs, query_tokens)

        selected_indices: set[int] = set()
        candidates: list[tuple[float, int]] = []

        for idx, entry in enumerate(entries):
            if entry.name in keep_names:
                selected_indices.add(idx)
            else:
                candidates.append((scores[idx], idx))

        candidates.sort(key=lambda item: (-item[0], item[1]))
        for _, idx in candidates[: self.top_k]:
            selected_indices.add(idx)

        return [tool for idx, tool in enumerate(tools) if idx in selected_indices]


def _extract_skill_names(raw_args: Any) -> list[str]:
    parsed: Any = raw_args
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError:
            return []

    if not isinstance(parsed, dict):
        return []

    skills: list[str] = []
    for key in ("skills", "names", "skill_names"):
        val = parsed.get(key)
        if isinstance(val, list):
            skills.extend(item.strip() for item in val if isinstance(item, str) and item.strip())
        elif isinstance(val, str) and val.strip():
            skills.append(val.strip())

    for key in ("skill", "skill_name", "name"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            skills.append(val.strip())

    return skills


def _iter_tool_calls(message: Any) -> list[tuple[str, Any]]:
    calls: list[tuple[str, Any]] = []

    if isinstance(message, dict):
        raw_calls = message.get("tool_calls")
        content = message.get("content")
        direct_name = message.get("name")
        direct_args = message.get("arguments", message.get("args", message.get("input")))
    else:
        raw_calls = getattr(message, "tool_calls", None)
        content = getattr(message, "content", None)
        direct_name = getattr(message, "name", None)
        direct_args = getattr(
            message,
            "arguments",
            getattr(message, "args", getattr(message, "input", None)),
        )

    if isinstance(direct_name, str) and direct_args is not None:
        calls.append((direct_name, direct_args))

    if isinstance(raw_calls, list):
        for tc in raw_calls:
            if isinstance(tc, dict):
                fn = tc.get("function")
                if isinstance(fn, dict):
                    name = fn.get("name")
                    args = fn.get("arguments", fn.get("args"))
                else:
                    name = tc.get("name")
                    args = tc.get("arguments", tc.get("args", tc.get("input")))
            else:
                fn = getattr(tc, "function", None)
                if fn is not None:
                    name = getattr(fn, "name", None)
                    args = getattr(fn, "arguments", getattr(fn, "args", None))
                else:
                    name = getattr(tc, "name", None)
                    args = getattr(
                        tc,
                        "arguments",
                        getattr(tc, "args", getattr(tc, "input", None)),
                    )
            if isinstance(name, str):
                calls.append((name, args))

    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                name = block.get("name")
                if isinstance(name, str):
                    calls.append((name, block.get("input")))

    return calls


class DeferredMCPRegistry:
    """Registry of MCP tools gated behind skill loading."""

    def __init__(self) -> None:
        self._tool_skills: dict[str, str | None] = {}
        self._unlocked_skills: set[str] = set()

    def register(self, tool_name: str, skill_name: str | None) -> None:
        """Register a tool and optional skill gate."""
        normalized = skill_name.strip() if isinstance(skill_name, str) and skill_name.strip() else None
        self._tool_skills[tool_name] = normalized

    def unlock_skill(self, skill_name: str) -> None:
        """Unlock all tools gated on ``skill_name``."""
        cleaned = skill_name.strip()
        if cleaned:
            self._unlocked_skills.add(cleaned)

    def is_unlocked(self, tool_name: str) -> bool:
        """Return True if ``tool_name`` is ungated or its skill is unlocked."""
        skill = self._tool_skills.get(tool_name)
        if skill is None:
            return True
        return skill in self._unlocked_skills

    def render_deferred_block(self) -> str:
        """Render an ``<available-deferred-tools>`` listing of locked tools."""
        locked = [
            (tool_name, skill_name)
            for tool_name, skill_name in sorted(self._tool_skills.items())
            if skill_name is not None and skill_name not in self._unlocked_skills
        ]
        if not locked:
            return ""

        lines = ["<available-deferred-tools>"]
        for tool_name, skill_name in locked:
            lines.append(f"- {tool_name} (skill: {skill_name})")
        lines.append("</available-deferred-tools>")
        return "\n".join(lines)

    def replay_from_messages(self, messages: Sequence[Any]) -> set[str]:
        """Replay prior ``load_skills`` tool calls from conversation history."""
        replayed: set[str] = set()
        for message in messages:
            for tool_name, raw_args in _iter_tool_calls(message):
                if tool_name != "load_skills":
                    continue
                for skill in _extract_skill_names(raw_args):
                    self.unlock_skill(skill)
                    replayed.add(skill)
        return replayed
