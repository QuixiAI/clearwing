"""Origin-pinned assessment User-Agent handling and privacy-preserving WAF receipts."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

Origin = tuple[str, str, int]

_DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
}


@dataclass(frozen=True)
class AssessmentUAConfig:
    """Configuration for origin-pinned assessment User-Agent injection."""

    engagement_ref: str
    allowed_origins: frozenset[Origin]
    product: str = "Clearwing-Assessment/1.0"

    def header_value(self) -> str:
        """Format the assessment User-Agent string."""
        return f"{self.product} (engagement={self.engagement_ref})"


def _origin_of(url: str) -> Origin | None:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parsed.hostname:
        return None
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or "*" in host:
        return None
    try:
        port = parsed.port if parsed.port is not None else _DEFAULT_PORTS[scheme]
    except ValueError:
        return None
    return (scheme, host, port)


def _is_origin_allowed(origin: Origin | None, config: AssessmentUAConfig) -> bool:
    if origin is None:
        return False
    for scheme, host, port in config.allowed_origins:
        norm_host = host.strip().lower().rstrip(".")
        if "*" in norm_host:
            # Wildcards are explicitly disallowed for origin-pinned UA injection.
            continue
        if (scheme.strip().lower(), norm_host, port) == origin:
            return True
    return False


def _find_ua_key(headers: dict[str, str]) -> str | None:
    for key in headers:
        if key.lower() == "user-agent":
            return key
    return None


def apply_assessment_ua(
    url: str,
    headers: dict[str, str],
    config: AssessmentUAConfig,
) -> dict[str, str]:
    """Inject assessment User-Agent only on exact allowed origins when unset by caller."""
    updated = dict(headers)
    existing_key = _find_ua_key(updated)
    if existing_key is not None and updated[existing_key].strip():
        return updated

    origin = _origin_of(url)
    if not _is_origin_allowed(origin, config):
        return updated

    if existing_key is not None:
        del updated[existing_key]
    updated["User-Agent"] = config.header_value()
    return updated


def strip_ua_on_cross_origin_redirect(
    prev_url: str,
    next_url: str,
    headers: dict[str, str],
    config: AssessmentUAConfig,
) -> dict[str, str]:
    """Strip the assessment User-Agent when redirecting across origins or off-allowlist."""
    updated = dict(headers)
    prev_origin = _origin_of(prev_url)
    next_origin = _origin_of(next_url)

    is_cross_origin = prev_origin != next_origin
    next_allowed = _is_origin_allowed(next_origin, config)

    if not is_cross_origin and next_allowed:
        return updated

    ua_key = _find_ua_key(updated)
    if ua_key is None:
        return updated

    ua_value = updated[ua_key]
    if ua_value == config.header_value() or config.engagement_ref in ua_value:
        del updated[ua_key]
    return updated


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_waf_receipt(
    method: str,
    url: str,
    request_id: str | None,
) -> dict[str, str]:
    """Build a hashed WAF reconciliation receipt with no raw target URL or token."""
    return {
        "method": method.strip().upper(),
        "url_sha256": _sha256_hex(url),
        "request_id_sha256": _sha256_hex(request_id) if request_id else "",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
