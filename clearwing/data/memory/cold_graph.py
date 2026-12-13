"""Cold-graph compaction for idle, settled exploration subgraphs."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from clearwing.data.knowledge.exploration import (
    ExplorationGraph,
    ExplorationNode,
    NodeKind,
    NodeStatus,
)

DigestTier = Literal["minor", "major"]
SummarizerFn = Callable[[list[ExplorationNode]], str]

_LIVE_INTENT_STATUSES: frozenset[NodeStatus] = frozenset(
    {NodeStatus.OPEN, NodeStatus.RUNNING}
)
_FOLDABLE_KINDS: frozenset[NodeKind] = frozenset({NodeKind.FACT, NodeKind.INTENT})


@dataclass(frozen=True)
class ColdDigest:
    """Compact summary covering a set of cold exploration nodes."""

    digest_id: str
    task_id: str
    node_ids: tuple[str, ...]
    summary: str
    content_signature: str
    tier: DigestTier


def _content_signature(nodes: list[ExplorationNode]) -> str:
    canonical = [
        {
            "node_id": n.node_id,
            "kind": n.kind.value,
            "title": n.title,
            "content": n.content,
            "round_index": n.round_index,
        }
        for n in sorted(nodes, key=lambda item: item.node_id)
    ]
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _default_summarize(nodes: list[ExplorationNode]) -> str:
    lines = [f"- [{n.kind.value}] {n.title}" for n in nodes]
    return "\n".join(lines)


class ColdGraphCompactor:
    """Compacts idle, settled non-critical exploration nodes into tiered digests."""

    def __init__(
        self,
        idle_rounds: int = 6,
        minor_threshold: int = 20,
        major_digest_threshold: int = 8,
    ) -> None:
        if idle_rounds < 0:
            raise ValueError("idle_rounds must be >= 0")
        if minor_threshold < 1:
            raise ValueError("minor_threshold must be >= 1")
        if major_digest_threshold < 1:
            raise ValueError("major_digest_threshold must be >= 1")
        self.idle_rounds = idle_rounds
        self.minor_threshold = minor_threshold
        self.major_digest_threshold = major_digest_threshold
        self._active_digests: dict[str, list[ColdDigest]] = {}
        self._summary_cache: dict[str, str] = {}

    def get_active_digests(self, task_id: str) -> list[ColdDigest]:
        """Return currently active digests for ``task_id``."""
        return list(self._active_digests.get(task_id, ()))

    def compute_hot_nodes(self, graph: ExplorationGraph, task_id: str) -> set[str]:
        """Mark live intents (OPEN/RUNNING), their ancestors, and direct children as hot."""
        hot: set[str] = set()
        for node in graph.list_nodes(task_id, kind=NodeKind.INTENT):
            if node.status not in _LIVE_INTENT_STATUSES:
                continue
            hot.add(node.node_id)
            for ancestor in graph.get_ancestors(node.node_id):
                hot.add(ancestor.node_id)
            for child in graph.get_children(node.node_id):
                hot.add(child.node_id)
        return hot

    def _is_cold_node(
        self,
        node: ExplorationNode,
        *,
        hot_ids: set[str],
        current_round: int,
    ) -> bool:
        if node.kind not in _FOLDABLE_KINDS:
            return False
        if node.status != NodeStatus.SETTLED:
            return False
        if node.node_id in hot_ids:
            return False
        return (current_round - node.round_index) >= self.idle_rounds

    def find_cold_eligible(
        self,
        graph: ExplorationGraph,
        task_id: str,
        current_round: int,
    ) -> list[ExplorationNode]:
        """Return settled FACT/INTENT nodes outside the hot set and idle >= idle_rounds."""
        hot_ids = self.compute_hot_nodes(graph, task_id)
        return [
            node
            for node in graph.list_nodes(task_id)
            if self._is_cold_node(node, hot_ids=hot_ids, current_round=current_round)
        ]

    def _recheck_live_nodes(
        self,
        graph: ExplorationGraph,
        task_id: str,
        candidate_ids: list[str],
        current_round: int,
    ) -> list[ExplorationNode]:
        hot_ids = self.compute_hot_nodes(graph, task_id)
        surviving: list[ExplorationNode] = []
        seen: set[str] = set()
        for nid in candidate_ids:
            if nid in seen:
                continue
            seen.add(nid)
            fresh = graph.get_node(nid)
            if fresh is None or fresh.task_id != task_id:
                continue
            if self._is_cold_node(fresh, hot_ids=hot_ids, current_round=current_round):
                surviving.append(fresh)
        return surviving

    def _summarize_with_cache(
        self,
        nodes: list[ExplorationNode],
        summarizer_fn: SummarizerFn | None,
    ) -> tuple[str, str]:
        sig = _content_signature(nodes)
        cached = self._summary_cache.get(sig)
        if cached is not None:
            return sig, cached
        fn = summarizer_fn if summarizer_fn is not None else _default_summarize
        summary = fn(nodes)
        self._summary_cache[sig] = summary
        return sig, summary

    def maybe_compact(
        self,
        graph: ExplorationGraph,
        task_id: str,
        current_round: int,
        *,
        summarizer_fn: SummarizerFn | None = None,
    ) -> ColdDigest | None:
        """Compact cold nodes into a minor digest, or regroup active digests into a major digest."""
        active = self._active_digests.get(task_id, [])

        if len(active) >= self.major_digest_threshold:
            return self._compact_major(
                graph,
                task_id,
                current_round,
                active,
                summarizer_fn=summarizer_fn,
            )

        covered_ids = {nid for digest in active for nid in digest.node_ids}
        uncovered = [
            node
            for node in self.find_cold_eligible(graph, task_id, current_round)
            if node.node_id not in covered_ids
        ]
        if len(uncovered) < self.minor_threshold:
            return None

        return self._compact_minor(
            graph,
            task_id,
            current_round,
            uncovered,
            summarizer_fn=summarizer_fn,
        )

    def _compact_minor(
        self,
        graph: ExplorationGraph,
        task_id: str,
        current_round: int,
        candidates: list[ExplorationNode],
        *,
        summarizer_fn: SummarizerFn | None,
    ) -> ColdDigest | None:
        candidate_ids = [n.node_id for n in candidates]
        _, summary = self._summarize_with_cache(candidates, summarizer_fn)

        # Commit-time liveness recheck: exclude any node revived while summarizing.
        surviving = self._recheck_live_nodes(graph, task_id, candidate_ids, current_round)
        if not surviving:
            return None

        final_sig = _content_signature(surviving)
        self._summary_cache[final_sig] = summary
        digest = ColdDigest(
            digest_id=f"digest-minor-{uuid.uuid4().hex[:12]}",
            task_id=task_id,
            node_ids=tuple(n.node_id for n in surviving),
            summary=summary,
            content_signature=final_sig,
            tier="minor",
        )
        self._active_digests.setdefault(task_id, []).append(digest)
        return digest

    def _compact_major(
        self,
        graph: ExplorationGraph,
        task_id: str,
        current_round: int,
        active: list[ColdDigest],
        *,
        summarizer_fn: SummarizerFn | None,
    ) -> ColdDigest | None:
        pooled_ids = [nid for digest in active for nid in digest.node_ids]
        candidates = self._recheck_live_nodes(graph, task_id, pooled_ids, current_round)
        if not candidates:
            self._active_digests[task_id] = []
            return None

        _, summary = self._summarize_with_cache(candidates, summarizer_fn)

        # Commit-time liveness recheck: exclude any node revived while summarizing.
        surviving = self._recheck_live_nodes(
            graph,
            task_id,
            [n.node_id for n in candidates],
            current_round,
        )
        if not surviving:
            self._active_digests[task_id] = []
            return None

        final_sig = _content_signature(surviving)
        self._summary_cache[final_sig] = summary
        digest = ColdDigest(
            digest_id=f"digest-major-{uuid.uuid4().hex[:12]}",
            task_id=task_id,
            node_ids=tuple(n.node_id for n in surviving),
            summary=summary,
            content_signature=final_sig,
            tier="major",
        )
        self._active_digests[task_id] = [digest]
        return digest
