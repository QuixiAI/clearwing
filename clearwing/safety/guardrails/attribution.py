from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from clearwing.safety.guardrails.framing import PLATFORM_CONTROL_PREFIX


class ToolOutcomeCategory(str, Enum):
    """High-level attribution category for a tool execution outcome."""

    OK = "ok"
    BLOCKED_WAF = "blocked_waf"
    BLOCKED_CAPTCHA = "blocked_captcha"
    BLOCKED_RATE_LIMIT = "blocked_rate_limit"
    BLOCKED_PLATFORM = "blocked_platform"
    ERROR = "error"


@dataclass(frozen=True)
class ToolOutcomeAttribution:
    """Structured attribution explaining why a tool call succeeded or was blocked."""

    category: ToolOutcomeCategory
    reason: str
    status_code: int | None = None


_STATUS_CODE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b", re.IGNORECASE),
    re.compile(r"\bstatus[_\s-]*code\s*[:=]\s*(\d{3})\b", re.IGNORECASE),
    re.compile(r'["\']?status["\']?\s*[:=]\s*(\d{3})\b', re.IGNORECASE),
    re.compile(r"\b(429|403|401|503)\s+(?:too many requests|forbidden|unauthorized|service unavailable)\b", re.IGNORECASE),
)

_CAPTCHA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:re|h)?captcha\b", re.IGNORECASE),
    re.compile(r"\bturnstile\b", re.IGNORECASE),
    re.compile(r"\bcf-chl-bypass\b", re.IGNORECASE),
    re.compile(r"\bchallenge-platform\b", re.IGNORECASE),
    re.compile(r"\bverify you are human\b", re.IGNORECASE),
    re.compile(r"\bare you a robot\b", re.IGNORECASE),
    re.compile(r"\bjust a moment\.\.\.", re.IGNORECASE),
)

_RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\btoo many requests\b", re.IGNORECASE),
    re.compile(r"\brate[\s_-]*limit(?:ed|ing|\s+exceeded)?\b", re.IGNORECASE),
    re.compile(r"\brequest\s+throttl(?:ed|ing)\b", re.IGNORECASE),
    re.compile(r"\bretry-after\s*:", re.IGNORECASE),
)

_WAF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bweb application firewall\b", re.IGNORECASE),
    re.compile(r"\battention required!\s*\|\s*cloudflare\b", re.IGNORECASE),
    re.compile(r"\bsorry,\s*you have been blocked\b", re.IGNORECASE),
    re.compile(r"\bcloudflare\b.{0,80}\b(?:blocked|error\s*1020|ray\s*id)\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\b(?:akamai|imperva|incapsula|sucuri|mod_?security|aws\s*waf|wordfence|fortiweb|barracuda)\b.{0,80}\b(?:blocked|denied|forbidden|firewall)\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\b(?:blocked|denied|forbidden)\b.{0,80}\b(?:akamai|imperva|incapsula|sucuri|mod_?security|aws\s*waf|wordfence|fortiweb|barracuda|waf)\b", re.IGNORECASE | re.DOTALL),
    re.compile(r"\brequest blocked by\b", re.IGNORECASE),
)


def _extract_status_code(output: str) -> int | None:
    for pattern in _STATUS_CODE_PATTERNS:
        match = pattern.search(output)
        if match:
            code = int(match.group(1))
            if 100 <= code <= 599:
                return code
    return None


def _matches_any(text: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def classify_tool_outcome(
    tool_name: str,
    output: str,
    *,
    is_error: bool = False,
) -> ToolOutcomeAttribution:
    """Classify a tool output into a structured outcome attribution."""
    if PLATFORM_CONTROL_PREFIX in output:
        return ToolOutcomeAttribution(
            category=ToolOutcomeCategory.BLOCKED_PLATFORM,
            reason=f"{tool_name} blocked by Clearwing platform control",
            status_code=None,
        )

    status_code = _extract_status_code(output)

    if _matches_any(output, _CAPTCHA_PATTERNS):
        return ToolOutcomeAttribution(
            category=ToolOutcomeCategory.BLOCKED_CAPTCHA,
            reason=f"{tool_name} encountered a CAPTCHA or anti-bot challenge",
            status_code=status_code,
        )

    if status_code == 429 or _matches_any(output, _RATE_LIMIT_PATTERNS):
        return ToolOutcomeAttribution(
            category=ToolOutcomeCategory.BLOCKED_RATE_LIMIT,
            reason=f"{tool_name} hit target rate limiting",
            status_code=status_code,
        )

    if _matches_any(output, _WAF_PATTERNS):
        return ToolOutcomeAttribution(
            category=ToolOutcomeCategory.BLOCKED_WAF,
            reason=f"{tool_name} blocked by target WAF",
            status_code=status_code,
        )

    if is_error:
        return ToolOutcomeAttribution(
            category=ToolOutcomeCategory.ERROR,
            reason=f"{tool_name} returned an execution error",
            status_code=status_code,
        )

    return ToolOutcomeAttribution(
        category=ToolOutcomeCategory.OK,
        reason=f"{tool_name} completed normally",
        status_code=status_code,
    )
