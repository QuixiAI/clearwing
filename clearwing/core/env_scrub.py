"""Process environment secret scrubbing after startup configuration load."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, MutableMapping

SECRET_ENV_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Explicit Clearwing & LLM provider secrets
    re.compile(r"^CLEARWING_SECRET_KEY$", re.IGNORECASE),
    re.compile(r"^CLEARWING_API_KEY$", re.IGNORECASE),
    re.compile(r"^CLEARWING_RUNNER_TOKEN$", re.IGNORECASE),
    re.compile(r"^ANTHROPIC_API_KEY$", re.IGNORECASE),
    re.compile(r"^OPENAI_API_KEY$", re.IGNORECASE),
    re.compile(r"^OPENROUTER_API_KEY$", re.IGNORECASE),
    # Cloud & object storage credentials
    re.compile(r"^AWS_SECRET_ACCESS_KEY$", re.IGNORECASE),
    re.compile(r"^AWS_SESSION_TOKEN$", re.IGNORECASE),
    re.compile(r"^S3_SECRET_KEY$", re.IGNORECASE),
    # Database / broker DSNs and passwords
    re.compile(r"^DATABASE_URL$", re.IGNORECASE),
    re.compile(r"^DB_DSN$", re.IGNORECASE),
    re.compile(r"^PGPASSWORD$", re.IGNORECASE),
    re.compile(r"^REDIS_URL$", re.IGNORECASE),
    re.compile(r".*_DSN$", re.IGNORECASE),
    re.compile(r".*_DATABASE_URL$", re.IGNORECASE),
    # Generic credential suffixes
    re.compile(r".*_API_KEY$", re.IGNORECASE),
    re.compile(r".*_SECRET_KEY$", re.IGNORECASE),
    re.compile(r".*_ACCESS_TOKEN$", re.IGNORECASE),
    re.compile(r".*_PRIVATE_KEY$", re.IGNORECASE),
    re.compile(r".*_PASSWORD$", re.IGNORECASE),
)


def _matches_secret_pattern(name: str) -> bool:
    return any(pattern.match(name) is not None for pattern in SECRET_ENV_PATTERNS)


def scrub_secret_env(
    environ: MutableMapping[str, str] | None = None,
    *,
    extra_keys: Iterable[str] = (),
) -> list[str]:
    """Remove secret environment variables from ``environ`` (defaults to ``os.environ``).

    Returns the sorted list of scrubbed key names; secret values are never returned.
    """
    target: MutableMapping[str, str] = os.environ if environ is None else environ
    extra_set = set(extra_keys)

    to_remove = sorted(
        key for key in list(target.keys()) if key in extra_set or _matches_secret_pattern(key)
    )
    for key in to_remove:
        target.pop(key, None)
    return to_remove


__all__ = [
    "SECRET_ENV_PATTERNS",
    "scrub_secret_env",
]
