from __future__ import annotations

import inspect
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

WAITING_PREREQUISITE_STATUSES: frozenset[str] = frozenset({"BLOCKED", "PAUSED", "RUNNING"})

TERMINAL_TASK_STATUSES: frozenset[str] = frozenset(
    {"COMPLETED", "DONE", "CANCELLED", "CANCELED", "FAILED", "CLOSED", "SKIPPED"}
)


@dataclass(frozen=True)
class WaitValidationResult:
    """Result of validating a planner wait claim against live task graph state."""

    accepted: bool
    missing_ids: tuple[str, ...]
    non_waiting_ids: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class PlanningContinuation:
    """An incomplete or blocked task checkpoint eligible for continuation."""

    task_id: str
    title: str
    status: str
    checkpoint: str
    cold_eligible: bool = False
    parent_id: str | None = None


def _normalize_status(raw_status: Any) -> str:
    if isinstance(raw_status, Enum):
        val = raw_status.value
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
        return raw_status.name.strip().upper()
    if raw_status is None:
        return ""
    return str(raw_status).strip().upper()


def _field(obj: Any, *names: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return default
    for name in names:
        if hasattr(obj, name):
            val = getattr(obj, name)
            if val is not None:
                return val
    return default


def _lookup_task(graph: Any, task_id: str) -> Any:
    """Fetch a task by ID directly from the graph/store."""
    for method_name in ("get_task", "get_node", "get"):
        fn = getattr(graph, method_name, None)
        if callable(fn):
            return fn(task_id)
    for attr_name in ("tasks", "nodes"):
        container = getattr(graph, attr_name, None)
        if isinstance(container, Mapping):
            return container.get(task_id)
    if isinstance(graph, Mapping):
        return graph.get(task_id)
    raise TypeError("graph must provide get_task(), get_node(), get(), or a tasks/nodes mapping")


def _iter_all_tasks(graph: Any) -> list[Any]:
    """Fetch all tasks across the entire graph, including cold-eligible checkpoints."""
    for method_name in ("list_tasks", "all_tasks", "iter_tasks", "list_nodes"):
        fn = getattr(graph, method_name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            if "include_cold" in sig.parameters:
                return list(fn(include_cold=True))
            return list(fn())
    for attr_name in ("tasks", "nodes"):
        container = getattr(graph, attr_name, None)
        if isinstance(container, Mapping):
            return list(container.values())
        if isinstance(container, Iterable):
            return list(container)
    if isinstance(graph, Mapping):
        return list(graph.values())
    raise TypeError("graph must provide list_tasks(), all_tasks(), or a tasks/nodes collection")


class PlannerProgressValidator:
    """Validates planner wait claims and discovers graph-wide continuation checkpoints."""

    def report_planning_wait(
        self,
        graph: Any,
        task_id: str,
        prerequisite_ids: Sequence[str],
        reason: str,
    ) -> WaitValidationResult:
        """Verify every prerequisite exists in `graph` and is BLOCKED, PAUSED, or RUNNING."""
        norm_task_id = task_id.strip()
        norm_reason = reason.strip()

        if not norm_reason:
            return WaitValidationResult(
                accepted=False,
                missing_ids=(),
                non_waiting_ids=(),
                reason="Wait reason must be non-empty",
            )

        deduped_ids: list[str] = []
        seen: set[str] = set()
        for raw_pid in prerequisite_ids:
            pid = raw_pid.strip()
            if pid and pid not in seen:
                seen.add(pid)
                deduped_ids.append(pid)

        if not deduped_ids:
            return WaitValidationResult(
                accepted=False,
                missing_ids=(),
                non_waiting_ids=(),
                reason="At least one prerequisite_id is required to report a planning wait",
            )

        missing_ids: list[str] = []
        non_waiting_ids: list[str] = []

        for pid in deduped_ids:
            if pid == norm_task_id:
                non_waiting_ids.append(pid)
                continue
            task = _lookup_task(graph, pid)
            if task is None:
                missing_ids.append(pid)
                continue
            status = _normalize_status(_field(task, "status", "state", default=""))
            if status not in WAITING_PREREQUISITE_STATUSES:
                non_waiting_ids.append(pid)

        if missing_ids or non_waiting_ids:
            parts: list[str] = []
            if missing_ids:
                parts.append(f"missing prerequisites: {', '.join(missing_ids)}")
            if non_waiting_ids:
                parts.append(
                    "prerequisites not in BLOCKED/PAUSED/RUNNING: "
                    + ", ".join(non_waiting_ids)
                )
            return WaitValidationResult(
                accepted=False,
                missing_ids=tuple(missing_ids),
                non_waiting_ids=tuple(non_waiting_ids),
                reason="; ".join(parts),
            )

        return WaitValidationResult(
            accepted=True,
            missing_ids=(),
            non_waiting_ids=(),
            reason=norm_reason,
        )

    def list_planning_continuations(
        self,
        graph: Any,
        task_id: str,
        query: str = "",
    ) -> list[PlanningContinuation]:
        """Search incomplete/blocked checkpoints across the entire graph, including cold ones."""
        norm_task_id = task_id.strip()
        needle = query.strip().lower()
        results: list[PlanningContinuation] = []

        for task in _iter_all_tasks(graph):
            t_id = str(_field(task, "task_id", "id", default="")).strip()
            if not t_id or t_id == norm_task_id:
                continue

            status = _normalize_status(_field(task, "status", "state", default=""))
            if status in TERMINAL_TASK_STATUSES:
                continue

            title = str(_field(task, "title", "name", default="")).strip()
            description = str(_field(task, "description", default="")).strip()
            checkpoint = str(
                _field(task, "checkpoint", "checkpoint_summary", "summary", default="")
            ).strip()
            cold_eligible = bool(
                _field(task, "cold_eligible", "is_cold", "cold", default=False)
            )
            parent_raw = _field(task, "parent_id", "parent_task_id", default=None)
            parent_id = str(parent_raw).strip() if parent_raw is not None else None
            tags_raw = _field(task, "tags", default=())
            tags_text = (
                " ".join(str(t) for t in tags_raw)
                if isinstance(tags_raw, Iterable) and not isinstance(tags_raw, (str, bytes))
                else str(tags_raw)
            )

            if needle:
                haystack = " ".join(
                    (t_id, title, description, checkpoint, status, tags_text)
                ).lower()
                if needle not in haystack:
                    continue

            results.append(
                PlanningContinuation(
                    task_id=t_id,
                    title=title,
                    status=status,
                    checkpoint=checkpoint,
                    cold_eligible=cold_eligible,
                    parent_id=parent_id,
                )
            )

        return results


__all__ = [
    "PlanningContinuation",
    "PlannerProgressValidator",
    "TERMINAL_TASK_STATUSES",
    "WAITING_PREREQUISITE_STATUSES",
    "WaitValidationResult",
]
