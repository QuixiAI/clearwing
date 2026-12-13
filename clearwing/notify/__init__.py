"""Reliable multi-channel notification package."""

from __future__ import annotations

from clearwing.notify.channels import (
    CHANNEL_BUILDERS,
    SUPPORTED_CHANNELS,
    HttpDeliverySpec,
    build_channel_delivery,
    build_dingtalk_payload,
    build_email_payload,
    build_feishu_payload,
    build_slack_payload,
    build_telegram_payload,
    build_webhook_payload,
    build_wecom_payload,
    check_notify_redirect,
    check_notify_ssrf,
)
from clearwing.notify.engine import (
    DEFAULT_LEASE_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETRY_DELAYS,
    NotificationEngine,
    QueuedDelivery,
    TokenBucket,
)
from clearwing.notify.filter import (
    SEVERITY_RANK,
    NotificationEvent,
    NotificationFilter,
)

__all__ = [
    "CHANNEL_BUILDERS",
    "DEFAULT_LEASE_SECONDS",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_RETRY_DELAYS",
    "SEVERITY_RANK",
    "SUPPORTED_CHANNELS",
    "HttpDeliverySpec",
    "NotificationEngine",
    "NotificationEvent",
    "NotificationFilter",
    "QueuedDelivery",
    "TokenBucket",
    "build_channel_delivery",
    "build_dingtalk_payload",
    "build_email_payload",
    "build_feishu_payload",
    "build_slack_payload",
    "build_telegram_payload",
    "build_webhook_payload",
    "build_wecom_payload",
    "check_notify_redirect",
    "check_notify_ssrf",
]
