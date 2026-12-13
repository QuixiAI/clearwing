"""Stateless notification channel payload builders and SSRF-hardened URL validation."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network
from typing import Any
from urllib.parse import urlsplit

from clearwing.notify.filter import NotificationEvent
from clearwing.safety.intercept.pinned_dialer import (
    DEFAULT_NEVER_CIDRS,
    IPNetwork,
    PinnedDialer,
    PinnedResolution,
    ResolverFn,
    TargetBlockedError,
)

SUPPORTED_CHANNELS: tuple[str, ...] = (
    "slack",
    "telegram",
    "email",
    "dingtalk",
    "feishu",
    "wecom",
    "webhook",
)

_LOOPBACK_CIDRS: frozenset[IPNetwork] = frozenset(
    (
        IPv4Network("127.0.0.0/8"),
        IPv6Network("::1/128"),
    )
)
_LOCAL_ALLOWED_NEVER_CIDRS: tuple[IPNetwork, ...] = tuple(
    net for net in DEFAULT_NEVER_CIDRS if net not in _LOOPBACK_CIDRS
)


@dataclass(frozen=True)
class HttpDeliverySpec:
    """Stateless delivery specification produced by a channel adapter.

    Always pins ``proxy=None`` and ``allow_redirects=False`` to prevent proxy
    hijacking or cross-host redirect SSRF.
    """

    channel: str
    url: str
    payload: dict[str, Any]
    method: str = "POST"
    headers: dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})
    proxy: None = None
    allow_redirects: bool = False
    pinned: PinnedResolution | None = None


def _allow_local_from_env() -> bool:
    return os.environ.get("CLEARWING_NOTIFY_ALLOW_LOCAL", "").strip() == "1"


def _normalize_url_host(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise TargetBlockedError(f"Unsupported notification URL scheme: {scheme!r}")
    if not parsed.hostname:
        raise TargetBlockedError(f"Notification URL is missing a hostname: {url!r}")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    host = parsed.hostname.strip().lower().rstrip(".")
    return scheme, host, port


def check_notify_ssrf(
    url: str,
    *,
    allow_local: bool | None = None,
    resolver: ResolverFn | None = None,
) -> PinnedResolution:
    """Validate a notification webhook URL against SSRF using ``PinnedDialer``.

    Blocks loopback, private, link-local, cloud metadata, and NAT64-embedded
    targets unless ``CLEARWING_NOTIFY_ALLOW_LOCAL=1`` (or ``allow_local=True``),
    in which case loopback/local endpoints are permitted while link-local and
    cloud metadata remain blocked.
    """
    _, host, port = _normalize_url_host(url)
    local_ok = _allow_local_from_env() if allow_local is None else allow_local

    if local_ok:
        dialer = PinnedDialer(never_cidrs=_LOCAL_ALLOWED_NEVER_CIDRS)
        return dialer.resolve_and_check(host, port, allow_private=True, resolver=resolver)

    dialer = PinnedDialer()
    return dialer.resolve_and_check(host, port, allow_private=False, resolver=resolver)


def check_notify_redirect(
    original_url: str,
    redirect_url: str,
    *,
    allow_local: bool | None = None,
    resolver: ResolverFn | None = None,
) -> PinnedResolution:
    """Refuse cross-host redirects and re-validate the redirect target with SSRF checks."""
    _, orig_host, _ = _normalize_url_host(original_url)
    _, next_host, _ = _normalize_url_host(redirect_url)
    if next_host != orig_host:
        raise TargetBlockedError(
            f"Refused cross-host notification redirect from {orig_host!r} to {next_host!r}"
        )
    return check_notify_ssrf(redirect_url, allow_local=allow_local, resolver=resolver)


def _format_summary_lines(events: Sequence[NotificationEvent]) -> tuple[str, str]:
    if not events:
        raise ValueError("At least one NotificationEvent is required to build a payload")
    if len(events) == 1:
        ev = events[0]
        header = f"[{ev.severity.upper()}] {ev.title} (task={ev.task_id})"
        body = ev.body or ev.title
        return header, body

    header = f"Clearwing Digest: {len(events)} notifications"
    lines = [
        f"- [{ev.severity.upper()}] {ev.title} (task={ev.task_id}): {ev.body}"
        for ev in events
    ]
    return header, "\n".join(lines)


def build_slack_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a Slack incoming webhook payload."""
    header, body = _format_summary_lines(events)
    payload: dict[str, Any] = {
        "text": f"{header}\n{body}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
            {"type": "section", "text": {"type": "mrkdwn", "text": body[:3000]}},
        ],
    }
    if config.get("channel"):
        payload["channel"] = str(config["channel"])
    return payload


def build_telegram_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a Telegram Bot API `sendMessage` payload."""
    header, body = _format_summary_lines(events)
    chat_id = str(config.get("chat_id", "")).strip()
    if not chat_id:
        raise ValueError("Telegram channel config requires 'chat_id'")
    return {
        "chat_id": chat_id,
        "text": f"{header}\n\n{body}"[:4096],
        "disable_web_page_preview": True,
    }


def build_email_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build an email message payload for SMTP or mail-relay delivery."""
    header, body = _format_summary_lines(events)
    recipients = config.get("to")
    if isinstance(recipients, str):
        to_list = [recipients]
    elif isinstance(recipients, Sequence):
        to_list = [str(r) for r in recipients if str(r).strip()]
    else:
        to_list = []
    if not to_list:
        raise ValueError("Email channel config requires non-empty 'to' recipient(s)")
    return {
        "from": str(config.get("from", "clearwing@localhost")),
        "to": to_list,
        "subject": header,
        "text": body,
    }


def build_dingtalk_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a DingTalk robot markdown webhook payload."""
    _ = config
    header, body = _format_summary_lines(events)
    return {
        "msgtype": "markdown",
        "markdown": {
            "title": header[:128],
            "text": f"### {header}\n\n{body}",
        },
    }


def build_feishu_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a Feishu / Lark custom bot interactive/text webhook payload."""
    _ = config
    header, body = _format_summary_lines(events)
    return {
        "msg_type": "text",
        "content": {
            "text": f"{header}\n{body}",
        },
    }


def build_wecom_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a WeCom (Enterprise WeChat) group bot markdown payload."""
    _ = config
    header, body = _format_summary_lines(events)
    return {
        "msgtype": "markdown",
        "markdown": {
            "content": f"**{header}**\n{body}",
        },
    }


def build_webhook_payload(
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a generic structured JSON webhook payload."""
    _ = config
    return {
        "source": "clearwing",
        "count": len(events),
        "events": [
            {
                "event_id": ev.event_id,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "task_id": ev.task_id,
                "asset_id": ev.asset_id,
                "vulnclass": ev.vulnclass,
                "title": ev.title,
                "body": ev.body,
                "status_from": ev.status_from,
                "status_to": ev.status_to,
                "created_at": ev.created_at,
            }
            for ev in events
        ],
    }


ChannelPayloadBuilder = Callable[[Sequence[NotificationEvent], Mapping[str, Any]], dict[str, Any]]

CHANNEL_BUILDERS: dict[str, ChannelPayloadBuilder] = {
    "slack": build_slack_payload,
    "telegram": build_telegram_payload,
    "email": build_email_payload,
    "dingtalk": build_dingtalk_payload,
    "feishu": build_feishu_payload,
    "wecom": build_wecom_payload,
    "webhook": build_webhook_payload,
}


def build_channel_delivery(
    channel: str,
    events: Sequence[NotificationEvent],
    config: Mapping[str, Any],
    *,
    allow_local: bool | None = None,
    resolver: ResolverFn | None = None,
) -> HttpDeliverySpec:
    """Build a stateless, SSRF-validated delivery specification for a named channel."""
    normalized = channel.strip().lower()
    builder = CHANNEL_BUILDERS.get(normalized)
    if builder is None:
        raise ValueError(
            f"Unsupported notification channel {channel!r}; expected one of {SUPPORTED_CHANNELS}"
        )

    payload = builder(events, config)
    headers: dict[str, str] = {"Content-Type": "application/json"}
    extra_headers = config.get("headers")
    if isinstance(extra_headers, Mapping):
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)

    url = str(config.get("url", "")).strip()
    if normalized == "email" and not url:
        return HttpDeliverySpec(
            channel=normalized,
            url="",
            payload=payload,
            method="SMTP",
            headers=headers,
            proxy=None,
            allow_redirects=False,
            pinned=None,
        )

    if not url:
        raise ValueError(f"Channel {normalized!r} requires a non-empty 'url'")

    pinned = check_notify_ssrf(url, allow_local=allow_local, resolver=resolver)
    return HttpDeliverySpec(
        channel=normalized,
        url=url,
        payload=payload,
        method="POST",
        headers=headers,
        proxy=None,
        allow_redirects=False,
        pinned=pinned,
    )
