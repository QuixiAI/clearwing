"""Host- and lineage-scoped worker context projection."""

from __future__ import annotations

from dataclasses import dataclass

from clearwing.data.knowledge.exploration import (
    ExplorationGraph,
    ExplorationNode,
    NodeKind,
)
from clearwing.safety.guardrails.envelope import DataEnvelope


@dataclass(frozen=True)
class WorkerProjection:
    """Projected context split into trusted operator directives and untrusted data."""

    operator_goal_block: str
    untrusted_context_block: str
    fact_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]


def _format_node_block(node: ExplorationNode) -> str:
    header = f"[{node.kind.value.upper()}] {node.title}"
    if node.hosts:
        header = f"{header} (hosts: {', '.join(node.hosts)})"
    if node.content:
        return f"{header}\n{node.content}"
    return header


def _collect_lineage_ids(graph: ExplorationGraph, intent_id: str) -> set[str]:
    ancestors = graph.get_ancestors(intent_id)
    lineage_ids: set[str] = {anc.node_id for anc in ancestors}
    for upstream_id in list(lineage_ids) + [intent_id]:
        for child in graph.get_children(upstream_id):
            lineage_ids.add(child.node_id)
    lineage_ids.discard(intent_id)
    return lineage_ids


def _select_scoped_nodes(
    candidates: list[ExplorationNode],
    *,
    intent_hosts: set[str],
    lineage_ids: set[str],
    limit: int,
) -> list[ExplorationNode]:
    if limit <= 0:
        return []
    matched: list[tuple[int, float, float, ExplorationNode]] = []
    for node in candidates:
        in_lineage = node.node_id in lineage_ids
        host_match = bool(intent_hosts and intent_hosts.intersection(h.lower() for h in node.hosts))
        if not in_lineage and not host_match:
            continue
        priority = 0 if in_lineage else 1
        matched.append((priority, -node.updated_at, -node.created_at, node))
    matched.sort(key=lambda item: (item[0], item[1], item[2], item[3].node_id))
    return [item[3] for item in matched[:limit]]


def build_worker_projection(
    graph: ExplorationGraph,
    task_id: str,
    intent_id: str,
    *,
    max_facts: int = 12,
    max_findings: int = 8,
) -> WorkerProjection:
    """Build a host- and lineage-scoped projection for a worker executing ``intent_id``.

    Human-authored ``GOAL`` and ``HINT`` nodes stay in ``operator_goal_block``
    outside ``DataEnvelope``. Scoped ``FACT`` and ``FINDING`` nodes are wrapped
    inside ``DataEnvelope.wrap(..., field="worker_projection")``.
    """
    intent = graph.get_node(intent_id)
    if intent is None:
        raise KeyError(f"Intent node not found: {intent_id}")
    if intent.task_id != task_id:
        raise ValueError(f"Intent {intent_id!r} belongs to task {intent.task_id!r}, not {task_id!r}")

    goals = [
        node
        for node in graph.list_nodes(task_id, kind=NodeKind.GOAL)
        if node.origin == "human"
    ]
    hints = [
        node
        for node in graph.list_nodes(task_id, kind=NodeKind.HINT)
        if node.origin == "human"
    ]
    operator_sections = [_format_node_block(n) for n in goals] + [
        _format_node_block(n) for n in hints
    ]
    operator_goal_block = "\n\n".join(operator_sections)

    intent_hosts = {h.lower() for h in intent.hosts}
    lineage_ids = _collect_lineage_ids(graph, intent_id)

    facts = _select_scoped_nodes(
        graph.list_nodes(task_id, kind=NodeKind.FACT),
        intent_hosts=intent_hosts,
        lineage_ids=lineage_ids,
        limit=max_facts,
    )
    findings = _select_scoped_nodes(
        graph.list_nodes(task_id, kind=NodeKind.FINDING),
        intent_hosts=intent_hosts,
        lineage_ids=lineage_ids,
        limit=max_findings,
    )

    untrusted_sections = [_format_node_block(n) for n in findings] + [
        _format_node_block(n) for n in facts
    ]
    if untrusted_sections:
        untrusted_context_block = DataEnvelope.wrap(
            "\n\n".join(untrusted_sections),
            field="worker_projection",
        )
    else:
        untrusted_context_block = ""

    return WorkerProjection(
        operator_goal_block=operator_goal_block,
        untrusted_context_block=untrusted_context_block,
        fact_ids=tuple(n.node_id for n in facts),
        finding_ids=tuple(n.node_id for n in findings),
    )
