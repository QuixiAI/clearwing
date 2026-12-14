"""Zero-framework-dependency plugin contribution contracts, additive SafetyRegistry, and HostIntegration seam."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from .slots import MiddlewareSlot, assert_slot_override_allowed


def _require_non_empty_roles(roles: tuple[str, ...], kind: str) -> None:
    if not roles or not all(r.strip() for r in roles):
        raise ValueError(f"{kind} must declare at least one explicit non-empty role (no implicit all-roles)")


@dataclass(frozen=True)
class ToolContribution:
    name: str
    roles: tuple[str, ...]
    owner: str = "plugin"

    def __post_init__(self) -> None:
        _require_non_empty_roles(self.roles, "ToolContribution")


@dataclass(frozen=True)
class MiddlewareContribution:
    slot: MiddlewareSlot
    roles: tuple[str, ...]
    owner: str = "plugin"
    replace: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_roles(self.roles, "MiddlewareContribution")


@dataclass(frozen=True)
class PromptContribution:
    roles: tuple[str, ...]
    mode: Literal["prepend", "append", "replace"]
    text: str
    owner: str = "plugin"

    def __post_init__(self) -> None:
        _require_non_empty_roles(self.roles, "PromptContribution")


@dataclass(frozen=True)
class SafetyDeclaration:
    """Additive-only safety declaration: plugins can add guards, never remove OSS baselines."""

    protected_slots: frozenset[MiddlewareSlot] = field(default_factory=frozenset)
    protected_tools: frozenset[str] = field(default_factory=frozenset)
    owner: str = "plugin"


class SafetyRegistry:
    """Process-wide additive-only safety registry."""

    def __init__(self) -> None:
        self._slots: set[MiddlewareSlot] = set()
        self._tools: set[str] = set()

    def register(self, decl: SafetyDeclaration) -> None:
        self._slots.update(decl.protected_slots)
        self._tools.update(decl.protected_tools)

    @property
    def protected_slots(self) -> frozenset[MiddlewareSlot]:
        return frozenset(self._slots)

    @property
    def protected_tools(self) -> frozenset[str]:
        return frozenset(self._tools)

    def check_middleware(self, contrib: MiddlewareContribution) -> None:
        if contrib.replace:
            assert_slot_override_allowed(contrib.slot, extra_safety_slots=self.protected_slots)


@runtime_checkable
class HostIntegration(Protocol):
    """Opaque seam letting desktop/enterprise hosts inject out-of-band policy."""

    def select_model(self, role: str, default_model: str) -> str: ...
    def approved_mcp_tools(self) -> tuple[str, ...]: ...
    def observe_dispatch(self, role: str, payload: dict[str, Any]) -> None: ...


class NullHostIntegration:
    """Default no-op host integration when running standalone."""

    def select_model(self, role: str, default_model: str) -> str:
        del role
        return default_model

    def approved_mcp_tools(self) -> tuple[str, ...]:
        return ()

    def observe_dispatch(self, role: str, payload: dict[str, Any]) -> None:
        del role, payload
