"""Tool-call intercept engine, risk scoring, argv policy, closed-question judge, and dial-time target/scope guards."""

from __future__ import annotations

from clearwing.safety.intercept.argv import (
    ALWAYS_ALLOW_DENYLIST,
    ArgvMatchState,
    is_always_allow_forbidden,
    match_allow_prefix,
    match_deny_or_ask,
    normalize_command_name,
    parse_simple_command,
)
from clearwing.safety.intercept.assessment_ua import (
    AssessmentUAConfig,
    apply_assessment_ua,
    build_waf_receipt,
    strip_ua_on_cross_origin_redirect,
)
from clearwing.safety.intercept.closed_judge import (
    MAX_JUDGE_ARGS_BYTES,
    ClosedJudgeQuestions,
    ClosedJudgeResult,
    ClosedQuestionJudge,
    JudgeAnswer,
    QuestionResponse,
    compute_closed_judge_decision,
)
from clearwing.safety.intercept.engine import (
    PERSISTENCE_TOOLS,
    InterceptAction,
    InterceptDecision,
    InterceptEngine,
    InterceptRule,
    load_rules_from_yaml,
    unwrap_dispatcher_tool,
)
from clearwing.safety.intercept.pinned_dialer import (
    DEFAULT_NEVER_CIDRS,
    PinnedDialer,
    PinnedResolution,
    TargetApprovalPendingError,
    TargetBlockedError,
    expand_with_nat64,
    is_ip_denied,
)
from clearwing.safety.intercept.risk import (
    RiskLevel,
    RiskScore,
    score_risk,
)
from clearwing.safety.intercept.stateful_guard import (
    MutationLeaseBusyError,
    StatefulGuardError,
    StatefulTargetGuard,
)
from clearwing.safety.intercept.target_gate import (
    TargetGate,
    TargetGateDecision,
    extract_declared_targets,
)

__all__ = [
    "ALWAYS_ALLOW_DENYLIST",
    "ArgvMatchState",
    "AssessmentUAConfig",
    "ClosedJudgeQuestions",
    "ClosedJudgeResult",
    "ClosedQuestionJudge",
    "DEFAULT_NEVER_CIDRS",
    "InterceptAction",
    "InterceptDecision",
    "InterceptEngine",
    "InterceptRule",
    "JudgeAnswer",
    "MAX_JUDGE_ARGS_BYTES",
    "MutationLeaseBusyError",
    "PERSISTENCE_TOOLS",
    "PinnedDialer",
    "PinnedResolution",
    "QuestionResponse",
    "RiskLevel",
    "RiskScore",
    "StatefulGuardError",
    "StatefulTargetGuard",
    "TargetApprovalPendingError",
    "TargetBlockedError",
    "TargetGate",
    "TargetGateDecision",
    "apply_assessment_ua",
    "build_waf_receipt",
    "compute_closed_judge_decision",
    "expand_with_nat64",
    "extract_declared_targets",
    "is_always_allow_forbidden",
    "is_ip_denied",
    "load_rules_from_yaml",
    "match_allow_prefix",
    "match_deny_or_ask",
    "normalize_command_name",
    "parse_simple_command",
    "score_risk",
    "strip_ua_on_cross_origin_redirect",
    "unwrap_dispatcher_tool",
]
