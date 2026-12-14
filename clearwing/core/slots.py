"""Canonical ordered middleware slots and additive-only safety slot protection."""

from __future__ import annotations

import os
from enum import Enum


class MiddlewareSlot(str, Enum):
    """Canonical execution order for Clearwing runtime middleware hooks."""

    ENGAGEMENT_CONTEXT = "engagement_context"
    TIME_WINDOW = "time_window"
    INTERCEPT = "intercept"
    UNTRUSTED_OUTPUT = "untrusted_output"
    PROMPT_INJECTION_SHIELD = "prompt_injection_shield"
    SKILLS = "skills"
    OPPLAN = "opplan"
    KNOWLEDGE_GRAPH = "knowledge_graph"
    SANDBOX_NOTIFICATION = "sandbox_notification"
    BUDGET = "budget"
    MODEL_OVERRIDE = "model_override"
    MODEL_FALLBACK = "model_fallback"
    SUMMARIZATION = "summarization"
    PROMPT_CACHING = "prompt_caching"
    TOOL_HYGIENE = "tool_hygiene"


SAFETY_CRITICAL_SLOTS: frozenset[MiddlewareSlot] = frozenset(
    {
        MiddlewareSlot.TIME_WINDOW,
        MiddlewareSlot.INTERCEPT,
        MiddlewareSlot.UNTRUSTED_OUTPUT,
        MiddlewareSlot.PROMPT_INJECTION_SHIELD,
        MiddlewareSlot.BUDGET,
    }
)


class SafetyOverrideViolation(PermissionError):
    """Raised when a plugin attempts to disable or replace a safety-critical slot."""


def assert_slot_override_allowed(slot: MiddlewareSlot, *, extra_safety_slots: frozenset[MiddlewareSlot] = frozenset()) -> None:
    """Prevent plugins from weakening safety-critical slots unless explicitly env-overridden."""
    protected = SAFETY_CRITICAL_SLOTS | extra_safety_slots
    if slot in protected and os.environ.get("CLEARWING_ALLOW_SAFETY_OVERRIDES", "0").strip() != "1":
        raise SafetyOverrideViolation(
            f"Plugin cannot disable or replace safety-critical slot {slot.value!r} "
            "(set CLEARWING_ALLOW_SAFETY_OVERRIDES=1 to override)."
        )
