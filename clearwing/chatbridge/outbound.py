"""Outbound text redaction and code-stripping filter for ChatBridge."""

from __future__ import annotations

import re
from collections.abc import Sequence

_REDACTED = "[REDACTED]"
_CODE_OMITTED = "[code block omitted]"

_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(?:```|~~~)[^\n]*\n.*?^[ \t]*(?:```|~~~)[ \t]*$")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{6,}")
_URL_CREDS_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
)
_CURL_USER_RE = re.compile(
    r"(?i)(\bcurl\b[^\r\n]*?(?:-u|--user)(?:\s+|=))(?:'[^']*'|\"[^\"]*\"|\S+)"
)
_COOKIE_HEADER_RE = re.compile(r"(?im)^([ \t]*(?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+")
_COOKIE_INLINE_RE = re.compile(
    r"(?i)(\b(?:Cookie|Set-Cookie)\s*:\s*)(?:[^;\r\n]+(?:;\s*[^;\r\n]+)*)"
)
_PASSWORD_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token)\s*=\s*)"
    r"(?:'[^']*'|\"[^\"]*\"|[^\s&;,\"']+)"
)


def _strip_indented_code_blocks(text: str) -> str:
    """Replace indented code blocks (4+ leading spaces or leading tab) with a placeholder."""
    out_lines: list[str] = []
    in_indented = False
    for line in text.splitlines():
        is_indented = bool(line) and (line.startswith("    ") or line.startswith("\t"))
        if is_indented:
            if not in_indented:
                out_lines.append(_CODE_OMITTED)
                in_indented = True
            continue
        in_indented = False
        out_lines.append(line)
    return "\n".join(out_lines)


def _mask_secrets(text: str, extra_secrets: Sequence[str]) -> str:
    masked = _JWT_RE.sub(_REDACTED, text)
    masked = _BEARER_RE.sub(rf"\1 {_REDACTED}", masked)
    masked = _URL_CREDS_RE.sub(rf"\1{_REDACTED}@", masked)
    masked = _CURL_USER_RE.sub(rf"\1{_REDACTED}", masked)
    masked = _COOKIE_HEADER_RE.sub(rf"\1{_REDACTED}", masked)
    masked = _COOKIE_INLINE_RE.sub(rf"\1{_REDACTED}", masked)
    masked = _PASSWORD_KV_RE.sub(rf"\1{_REDACTED}", masked)

    # Sort longest-first so shorter substrings do not partially corrupt longer secrets.
    ordered_secrets = sorted(
        {secret for secret in extra_secrets if secret},
        key=len,
        reverse=True,
    )
    for secret in ordered_secrets:
        masked = masked.replace(secret, _REDACTED)
    return masked


def _truncate(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return "." * max_chars
    return text[: max_chars - 3].rstrip() + "..."


def filter_outbound_text(
    text: str,
    *,
    share_text: bool = False,
    extra_secrets: Sequence[str] = (),
    max_chars: int = 1500,
) -> str:
    """Filter outbound agent/tool text before sending it to a remote chat platform.

    When ``share_text=False``, returns a summary-only notice without body text.
    When ``share_text=True``, strips fenced and indented code blocks, masks common
    secret formats and ``extra_secrets``, and truncates to ``max_chars``.
    """
    if not share_text:
        line_count = len(text.splitlines()) if text else 0
        summary = (
            f"[Summary only: output suppressed ({len(text)} chars, {line_count} lines). "
            "Enable share_text to include redacted text.]"
        )
        return _truncate(summary, max_chars)

    stripped = _FENCED_CODE_RE.sub(_CODE_OMITTED, text)
    stripped = _strip_indented_code_blocks(stripped)
    redacted = _mask_secrets(stripped, extra_secrets)
    return _truncate(redacted, max_chars)
