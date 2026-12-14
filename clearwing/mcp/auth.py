"""Fail-closed authentication & network-bind guards for the Clearwing MCP control plane."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import time
from dataclasses import dataclass
from typing import Any

_ALLOWED_ASYMMETRIC_ALGS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"})
_BANNED_SYMMETRIC_ALGS = frozenset({"HS256", "HS384", "HS512", "none"})


class MCPAuthError(PermissionError):
    """Raised when MCP bind or authentication posture fails closed."""


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_bind_host(host: str, *, auth_mode: str) -> None:
    """Refuse to bind streamable-http on any non-loopback interface without auth."""
    if not is_loopback_host(host) and auth_mode in ("none", "", "disabled"):
        raise MCPAuthError(
            f"Refusing to bind MCP server to non-loopback host {host!r} without authentication."
        )


def verify_shared_secret(presented: str | None, expected: str) -> bool:
    if not presented or not expected:
        return False
    return hmac.compare_digest(presented.strip(), expected.strip())


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


@dataclass(frozen=True)
class JWTHeaderAndClaims:
    alg: str
    claims: dict[str, Any]


def validate_asymmetric_jwt_structure(
    token: str,
    *,
    expected_issuer: str | None = None,
    expected_audience: str | None = None,
    required_scopes: tuple[str, ...] = (),
    now: float | None = None,
) -> JWTHeaderAndClaims:
    """Validate OAuth 2.1 JWT header/claims, strictly banning symmetric HS*/none algorithms."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise MCPAuthError("Malformed JWT")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise MCPAuthError(f"Invalid JWT encoding: {exc}") from exc

    alg = str(header.get("alg", ""))
    if alg in _BANNED_SYMMETRIC_ALGS or alg not in _ALLOWED_ASYMMETRIC_ALGS:
        raise MCPAuthError(f"JWT algorithm {alg!r} is forbidden; asymmetric RS*/ES* required")

    ts = time.time() if now is None else now
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= ts:
        raise MCPAuthError("JWT expired or missing exp claim")
    if expected_issuer and claims.get("iss") != expected_issuer:
        raise MCPAuthError("JWT issuer mismatch")
    if expected_audience:
        aud = claims.get("aud")
        aud_list = [aud] if isinstance(aud, str) else list(aud or [])
        if expected_audience not in aud_list:
            raise MCPAuthError("JWT audience mismatch")
    if required_scopes:
        raw_scope = str(claims.get("scope") or "")
        granted = set(raw_scope.split())
        missing = [s for s in required_scopes if s not in granted]
        if missing:
            raise MCPAuthError(f"JWT missing required scope(s): {', '.join(missing)}")

    return JWTHeaderAndClaims(alg=alg, claims=claims)
