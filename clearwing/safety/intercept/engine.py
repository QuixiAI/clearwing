"""Tool-call intercept engine, rule loader, and dispatcher unwrapping."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]

from clearwing.safety.intercept.argv import (
    ArgvMatchState,
    match_allow_prefix,
    match_deny_or_ask,
)
from clearwing.safety.intercept.risk import RiskLevel, RiskScore, score_risk

MatchType = Literal["string", "regex", "argv"]
DecidedBy = Literal["rule", "turbo", "human", "judge", "system"]


class InterceptAction(str, Enum):
    """Policy action for an intercepted tool invocation."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


@dataclass(frozen=True)
class InterceptRule:
    """Single intercept policy rule."""

    rule_id: str
    name: str
    action: InterceptAction
    priority: int
    match_type: MatchType
    pattern: str | tuple[str, ...]
    tool_names: tuple[str, ...] = ()
    human_only: bool = False
    enabled: bool = True


@dataclass(frozen=True)
class InterceptDecision:
    """Final decision produced by the intercept engine."""

    action: InterceptAction
    decided_by: DecidedBy
    reason: str
    rule_id: str | None = None
    human_only: bool = False
    risk: RiskScore | None = None


PERSISTENCE_TOOLS: frozenset[str] = frozenset(
    {
        "create_custom_tool",
        "connect_mcp_server",
        "write_skill",
        "save_skill",
    }
)

_DISPATCHER_TOOLS: frozenset[str] = frozenset(
    {
        "execute_extra_tool",
        "mcp_call",
        "call_mcp_tool",
        "dispatch_tool",
        "invoke_tool",
    }
)

_ACTION_PRECEDENCE: dict[InterceptAction, int] = {
    InterceptAction.DENY: 0,
    InterceptAction.ASK: 1,
    InterceptAction.ALLOW: 2,
}

_COMMAND_ARG_KEYS: tuple[str, ...] = ("command", "cmd", "script", "shell_command")


def _extract_command_string(args: dict[str, Any]) -> str:
    """Extract a shell command string from tool args if present."""
    for key in _COMMAND_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _serialize_args(args: dict[str, Any]) -> str:
    """Deterministically serialize args for string/regex rule matching."""
    if not args:
        return ""
    parts: list[str] = []
    for key in sorted(args):
        value = args[key]
        if isinstance(value, str):
            parts.append(value)
        else:
            parts.append(json.dumps(value, sort_keys=True, default=str))
    return "\n".join(parts)


def unwrap_dispatcher_tool(
    tool_name: str,
    args: dict[str, Any],
) -> tuple[str, dict[str, Any]] | None:
    """Unwrap dispatcher tools (e.g., execute_extra_tool, mcp_call) into (inner_name, inner_args)."""
    if tool_name.lower() not in _DISPATCHER_TOOLS:
        return None

    inner_name: str | None = None
    for key in ("tool_name", "name", "tool", "target_tool"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            inner_name = raw.strip()
            break

    if inner_name is None:
        return None

    inner_args: dict[str, Any] = {}
    for key in ("arguments", "args", "tool_args", "params", "input"):
        raw_args = args.get(key)
        if isinstance(raw_args, dict):
            inner_args = raw_args
            break
        if isinstance(raw_args, str) and raw_args.strip():
            try:
                parsed = json.loads(raw_args)
                if isinstance(parsed, dict):
                    inner_args = parsed
                    break
            except json.JSONDecodeError:
                inner_args = {"raw": raw_args}
                break

    return inner_name, inner_args


@dataclass(frozen=True)
class _RuleMatch:
    rule: InterceptRule
    effective_action: InterceptAction
    reason: str


def _match_rule(
    rule: InterceptRule,
    tool_name: str,
    args_text: str,
    command_text: str,
) -> _RuleMatch | None:
    """Evaluate a single rule against tool name, serialized args, and shell command."""
    if rule.tool_names and tool_name not in rule.tool_names:
        return None

    if rule.match_type == "string":
        if not isinstance(rule.pattern, str) or not rule.pattern:
            return None
        if rule.pattern.lower() in args_text.lower():
            return _RuleMatch(rule=rule, effective_action=rule.action, reason=rule.name)
        return None

    if rule.match_type == "regex":
        if not isinstance(rule.pattern, str) or not rule.pattern:
            return None
        if re.search(rule.pattern, args_text, flags=re.IGNORECASE):
            return _RuleMatch(rule=rule, effective_action=rule.action, reason=rule.name)
        return None

    if rule.match_type == "argv":
        if not command_text:
            return None
        prefix = (rule.pattern,) if isinstance(rule.pattern, str) else rule.pattern
        if rule.action == InterceptAction.ALLOW:
            if match_allow_prefix(command_text, prefix):
                return _RuleMatch(rule=rule, effective_action=InterceptAction.ALLOW, reason=rule.name)
            return None

        state = match_deny_or_ask(command_text, prefix)
        if state == ArgvMatchState.MATCHED:
            return _RuleMatch(rule=rule, effective_action=rule.action, reason=rule.name)
        if state == ArgvMatchState.POSSIBLE:
            return _RuleMatch(
                rule=rule,
                effective_action=InterceptAction.ASK,
                reason=f"{rule.name} (ambiguous/obfuscated command)",
            )
        return None

    return None


def _pick_stricter(a: InterceptDecision, b: InterceptDecision) -> InterceptDecision:
    """Return the stricter of two InterceptDecisions (DENY > ASK > ALLOW; human_only wins ties)."""
    rank_a = _ACTION_PRECEDENCE[a.action]
    rank_b = _ACTION_PRECEDENCE[b.action]
    sticky_human = a.human_only or b.human_only
    max_risk = a.risk
    if b.risk is not None and (max_risk is None or b.risk.score > max_risk.score):
        max_risk = b.risk

    if rank_a < rank_b:
        winner = a
    elif rank_b < rank_a:
        winner = b
    elif b.human_only and not a.human_only:
        winner = b
    else:
        winner = a

    return InterceptDecision(
        action=winner.action,
        decided_by=winner.decided_by,
        reason=winner.reason,
        rule_id=winner.rule_id,
        human_only=sticky_human if winner.action != InterceptAction.ALLOW else False,
        risk=max_risk,
    )


class InterceptEngine:
    """Priority-ordered policy engine for tool-call interception."""

    def __init__(
        self,
        rules: Sequence[InterceptRule],
        *,
        turbo_mode: bool = False,
    ) -> None:
        self._turbo_mode = turbo_mode
        self._rules: tuple[InterceptRule, ...] = tuple(
            sorted(
                (r for r in rules if r.enabled),
                key=lambda r: (-r.priority, _ACTION_PRECEDENCE[r.action]),
            )
        )

    @property
    def turbo_mode(self) -> bool:
        """Return whether turbo auto-approval is enabled."""
        return self._turbo_mode

    def _apply_turbo(self, decision: InterceptDecision) -> InterceptDecision:
        """Auto-approve non-human-only ASK decisions when turbo mode is enabled."""
        if (
            self._turbo_mode
            and decision.action == InterceptAction.ASK
            and not decision.human_only
        ):
            return InterceptDecision(
                action=InterceptAction.ALLOW,
                decided_by="turbo",
                reason=f"turbo auto-approved: {decision.reason}",
                rule_id=decision.rule_id,
                human_only=False,
                risk=decision.risk,
            )
        return decision

    def _evaluate_single(self, tool_name: str, args: dict[str, Any]) -> InterceptDecision:
        """Evaluate a single (unwrapped) tool invocation before turbo adjustment."""
        risk = score_risk(tool_name, args)

        if tool_name in PERSISTENCE_TOOLS:
            return InterceptDecision(
                action=InterceptAction.ASK,
                decided_by="system",
                reason=f"Persistence tool '{tool_name}' requires human approval",
                rule_id=None,
                human_only=True,
                risk=risk,
            )

        args_text = _serialize_args(args)
        command_text = _extract_command_string(args)

        matches: list[_RuleMatch] = []
        for rule in self._rules:
            matched = _match_rule(rule, tool_name, args_text, command_text)
            if matched is not None:
                matches.append(matched)

        if matches:
            matches.sort(
                key=lambda m: (-m.rule.priority, _ACTION_PRECEDENCE[m.effective_action])
            )
            winner = matches[0]
            sticky_human = any(
                m.rule.human_only
                for m in matches
                if m.effective_action in (InterceptAction.ASK, InterceptAction.DENY)
            )
            return InterceptDecision(
                action=winner.effective_action,
                decided_by="rule",
                reason=winner.reason,
                rule_id=winner.rule.rule_id,
                human_only=(
                    sticky_human if winner.effective_action != InterceptAction.ALLOW else False
                ),
                risk=risk,
            )

        if risk.level == RiskLevel.LOW:
            return InterceptDecision(
                action=InterceptAction.ALLOW,
                decided_by="system",
                reason="No matching rule; low risk",
                rule_id=None,
                human_only=False,
                risk=risk,
            )

        return InterceptDecision(
            action=InterceptAction.ASK,
            decided_by="system",
            reason=f"No matching rule; {risk.level.value} risk ({risk.score})",
            rule_id=None,
            human_only=False,
            risk=risk,
        )

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> InterceptDecision:
        """Evaluate a tool call (and any unwrapped inner dispatcher call)."""
        outer_decision = self._evaluate_single(tool_name, args)
        unwrapped = unwrap_dispatcher_tool(tool_name, args)
        if unwrapped is not None:
            inner_name, inner_args = unwrapped
            inner_decision = self._evaluate_single(inner_name, inner_args)
            combined = _pick_stricter(outer_decision, inner_decision)
        else:
            combined = outer_decision
        return self._apply_turbo(combined)


def _parse_rule_entry(entry: dict[str, Any]) -> InterceptRule:
    """Parse a single YAML rule mapping into an InterceptRule."""
    rule_id = str(entry["rule_id"])
    name = str(entry["name"])
    action = InterceptAction(str(entry["action"]).strip().lower())
    priority = int(entry["priority"])
    raw_match_type = str(entry["match_type"]).strip().lower()
    if raw_match_type not in ("string", "regex", "argv"):
        raise ValueError(f"Unsupported match_type '{raw_match_type}' in rule '{rule_id}'")
    match_type: MatchType = raw_match_type  # type: ignore[assignment]

    raw_pattern = entry["pattern"]
    pattern: str | tuple[str, ...]
    if match_type == "argv":
        if isinstance(raw_pattern, list):
            pattern = tuple(str(item) for item in raw_pattern)
        elif isinstance(raw_pattern, str):
            pattern = tuple(raw_pattern.split())
        else:
            raise ValueError(f"Invalid argv pattern in rule '{rule_id}'")
    else:
        pattern = str(raw_pattern)

    raw_tools = entry.get("tool_names", ())
    tool_names = tuple(str(t) for t in raw_tools) if raw_tools else ()

    return InterceptRule(
        rule_id=rule_id,
        name=name,
        action=action,
        priority=priority,
        match_type=match_type,
        pattern=pattern,
        tool_names=tool_names,
        human_only=bool(entry.get("human_only", False)),
        enabled=bool(entry.get("enabled", True)),
    )


def load_rules_from_yaml(path: Path) -> list[InterceptRule]:
    """Load intercept rules from a YAML file (list or mapping with 'rules' key)."""
    raw_data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw_data is None:
        return []
    entries = raw_data.get("rules", []) if isinstance(raw_data, dict) else raw_data
    if not isinstance(entries, list):
        raise ValueError(f"Expected list of rules in {path}")
    return [_parse_rule_entry(item) for item in entries]
