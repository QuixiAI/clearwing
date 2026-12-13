"""Wrap-up settlement controller restricting agents to write-back tools."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, TypeVar

T = TypeVar("T")


def _extract_tool_name(tool: Any) -> str:
    if isinstance(tool, str):
        return tool
    if isinstance(tool, dict):
        direct_name = tool.get("name")
        if isinstance(direct_name, str):
            return direct_name
        fn = tool.get("function")
        if isinstance(fn, dict):
            fn_name = fn.get("name")
            if isinstance(fn_name, str):
                return fn_name
    name_attr = getattr(tool, "name", None)
    if isinstance(name_attr, str):
        return name_attr
    raise TypeError(f"Cannot determine tool name for {tool!r}")


class WrapUpController:
    """Filters tools to write-back-only operations and builds settlement prompts."""

    def __init__(
        self,
        writeback_tools: frozenset[str],
        max_wrapup_turns: int = 10,
    ) -> None:
        if max_wrapup_turns < 1:
            raise ValueError("max_wrapup_turns must be >= 1")
        self.writeback_tools: frozenset[str] = frozenset(writeback_tools)
        self.max_wrapup_turns = max_wrapup_turns

    def is_tool_allowed(self, tool_name: str) -> bool:
        """Return ``True`` if ``tool_name`` is permitted during wrap-up settlement."""
        return tool_name in self.writeback_tools

    def filter_tools(
        self,
        tools: Sequence[T],
        *,
        name_getter: Callable[[T], str] | None = None,
    ) -> list[T]:
        """Return only tools permitted during wrap-up settlement."""
        getter: Callable[[T], str] = name_getter if name_getter is not None else _extract_tool_name
        return [tool for tool in tools if getter(tool) in self.writeback_tools]

    def build_wrapup_prompt(
        self,
        *,
        agent_role: str = "worker",
        turns_remaining: int | None = None,
        reason: str = "budget_reserve",
    ) -> str:
        """Build a per-agent settlement prompt for the wrap-up phase."""
        effective_turns = self.max_wrapup_turns if turns_remaining is None else max(0, turns_remaining)
        allowed = ", ".join(sorted(self.writeback_tools)) if self.writeback_tools else "(none)"
        return (
            f"WRAP-UP SETTLEMENT ({agent_role}; trigger={reason}): "
            f"Stop all new reconnaissance, probing, and exploitation. "
            f"You have {effective_turns} turn(s) remaining to persist confirmed findings, "
            f"record key facts, and settle open intents. "
            f"Only write-back tools are available: {allowed}."
        )
