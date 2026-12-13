"""Detection of WAF and CDN bot-challenge checkpoints."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

MAX_INSPECT_BYTES = 8192


@dataclass(frozen=True)
class BotCheckpoint:
    """Structured indicator that a response is an anti-bot or WAF challenge."""

    provider: str
    reason: str
    status: int
    marker: str


_BODY_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("cloudflare", "js_challenge", "cf_chl_opt"),
    ("cloudflare", "js_challenge", "__cf_chl_tk"),
    ("cloudflare", "js_challenge", "/cdn-cgi/challenge-platform/"),
    ("cloudflare", "js_challenge", "ddos protection by cloudflare"),
    ("cloudflare", "js_challenge", "checking your browser before accessing"),
    ("vercel", "security_checkpoint", "vercel-security-checkpoint"),
    ("vercel", "security_checkpoint", "vercel security checkpoint"),
    ("aws_waf", "js_challenge", "awswafcookiedomainlist"),
    ("aws_waf", "js_challenge", "gokuprops"),
    ("datadome", "js_challenge", "captcha-delivery.com"),
    ("imperva", "js_challenge", "_incapsula_resource"),
    ("perimeterx", "js_challenge", "_pxcaptcha"),
)


def detect_bot_checkpoint(
    status: int,
    headers: Mapping[str, str],
    body_prefix: bytes,
) -> BotCheckpoint | None:
    """Inspect status, headers, and first 8 KiB of body for bot checkpoints."""
    lowered = {k.lower(): v.strip() for k, v in headers.items()}

    cf_mitigated = lowered.get("cf-mitigated", "").lower()
    if "challenge" in cf_mitigated:
        return BotCheckpoint(
            provider="cloudflare",
            reason="header_challenge",
            status=status,
            marker=f"Cf-Mitigated: {lowered['cf-mitigated']}",
        )

    vercel_mitigated = lowered.get("x-vercel-mitigated", "")
    if vercel_mitigated:
        return BotCheckpoint(
            provider="vercel",
            reason="header_mitigated",
            status=status,
            marker=f"X-Vercel-Mitigated: {vercel_mitigated}",
        )

    amzn_waf = lowered.get("x-amzn-waf-action", "").lower()
    if amzn_waf == "challenge":
        return BotCheckpoint(
            provider="aws_waf",
            reason="header_challenge",
            status=status,
            marker=f"X-Amzn-Waf-Action: {lowered['x-amzn-waf-action']}",
        )

    snippet = body_prefix[:MAX_INSPECT_BYTES].decode("utf-8", errors="ignore").lower()
    if not snippet:
        return None

    for provider, reason, marker in _BODY_MARKERS:
        if marker in snippet:
            return BotCheckpoint(
                provider=provider,
                reason=reason,
                status=status,
                marker=marker,
            )

    if "just a moment..." in snippet and "enable javascript" in snippet:
        return BotCheckpoint(
            provider="cloudflare",
            reason="js_challenge",
            status=status,
            marker="just a moment...",
        )

    return None
