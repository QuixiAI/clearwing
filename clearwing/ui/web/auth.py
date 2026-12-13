"""Fail-closed route permission mux, stdlib HS256 JWT auth, rate limiter, and first-boot setup."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from collections import deque
from collections.abc import Iterable, Sequence
from enum import Enum
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from starlette.routing import BaseRoute

ENV_TRUSTED_PROXIES = "CLEARWING_TRUSTED_PROXIES"
MIN_PASSWORD_BYTES = 12
MAX_PASSWORD_BYTES = 72
DEFAULT_PBKDF2_ITERATIONS = 200_000


class RoutePermission(str, Enum):
    """Explicit authorization tier required for a registered HTTP/WebSocket route."""

    PUBLIC = "public"
    AUTHENTICATED = "authenticated"
    ADMIN = "admin"


class PermissionRegistrationError(RuntimeError):
    """Raised when an API route is mounted without an explicit RoutePermission."""


class PermissionRegistry:
    """Fail-closed registry tracking explicit permissions for every mounted route."""

    def __init__(self) -> None:
        self._routes: dict[tuple[str, str], RoutePermission] = {}
        self._path_defaults: dict[str, RoutePermission] = {}

    def register(
        self,
        path: str,
        permission: RoutePermission,
        *,
        methods: Iterable[str] | None = None,
    ) -> None:
        """Register an explicit permission for ``path`` (and optional HTTP methods)."""
        if methods is None:
            self._path_defaults[path] = permission
            return
        for method in methods:
            self._routes[(method.upper(), path)] = permission

    def get_permission(
        self,
        path: str,
        method: str | None = None,
    ) -> RoutePermission | None:
        """Return the registered permission for ``path`` (and optional ``method``)."""
        if method is not None:
            exact = self._routes.get((method.upper(), path))
            if exact is not None:
                return exact
        return self._path_defaults.get(path)

    def registered_routes(self) -> dict[str, RoutePermission]:
        """Return a snapshot of registered route keys to their permissions."""
        out: dict[str, RoutePermission] = {}
        for path, perm in self._path_defaults.items():
            out[path] = perm
        for (method, path), perm in self._routes.items():
            out[f"{method} {path}"] = perm
        return out

    def assert_all_routes_registered(self, app: FastAPI) -> None:
        """Fail closed at startup if any ``/api/*`` route lacks an explicit permission."""
        missing: list[str] = []
        for route in app.routes:
            missing.extend(self._check_route(route))
        if missing:
            joined = ", ".join(sorted(set(missing)))
            raise PermissionRegistrationError(
                f"Unregistered /api/* routes detected (fail-closed): {joined}"
            )

    def _check_route(self, route: BaseRoute) -> list[str]:
        path = getattr(route, "path", None)
        if not isinstance(path, str):
            return []
        if not (path == "/api" or path.startswith("/api/")):
            return []

        methods_attr = getattr(route, "methods", None)
        if isinstance(methods_attr, (set, frozenset, list, tuple)):
            http_methods = [
                str(m).upper() for m in methods_attr if str(m).upper() not in {"HEAD", "OPTIONS"}
            ]
            if not http_methods:
                return [] if self.get_permission(path) is not None else [path]
            unregistered: list[str] = []
            for method in http_methods:
                if self.get_permission(path, method) is None:
                    unregistered.append(f"{method} {path}")
            return unregistered

        if self.get_permission(path) is None:
            return [path]
        return []


class JWTError(ValueError):
    """Raised when a JWT is malformed, invalid, expired, or revoked."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise JWTError("Invalid base64url encoding in JWT") from exc


def load_or_create_jwt_key(key_dir: Path) -> bytes:
    """Load ``key_dir/jwt.key`` or create it atomically with ``0o600`` permissions.

    Uses ``O_CREAT | O_EXCL | O_NOFOLLOW`` so an existing key is never overwritten
    and symlinks are rejected.
    """
    key_dir.mkdir(parents=True, exist_ok=True)
    key_path = key_dir / "jwt.key"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError:
        read_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            read_flags |= os.O_NOFOLLOW
        rfd = os.open(str(key_path), read_flags)
        try:
            key = os.read(rfd, 4096)
        finally:
            os.close(rfd)
        if len(key) < 32:
            raise ValueError(
                f"JWT signing key at {key_path} is too short ({len(key)} bytes)"
            ) from None
        return key

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        key = secrets.token_bytes(32)
        os.write(fd, key)
        return key
    finally:
        os.close(fd)


def _resolve_key(key: bytes | Path) -> bytes:
    if isinstance(key, Path):
        if key.is_dir():
            return load_or_create_jwt_key(key)
        return load_or_create_jwt_key(key.parent)
    if len(key) < 16:
        raise ValueError("JWT signing key must be at least 16 bytes")
    return key


def issue_jwt(
    subject: str,
    *,
    key: bytes | Path,
    password_version: int = 1,
    role: str = "authenticated",
    ttl_seconds: float = 3600.0,
    extra_claims: dict[str, Any] | None = None,
    now: float | None = None,
) -> str:
    """Issue an HS256 JWT containing ``sub``, ``iat``, ``exp``, ``jti``, ``pv``, and ``role``."""
    secret = _resolve_key(key)
    issued_at = int(time.time() if now is None else now)
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": issued_at,
        "exp": issued_at + max(1, int(ttl_seconds)),
        "jti": secrets.token_hex(16),
        "pv": int(password_version),
        "role": role,
    }
    if extra_claims:
        for claim_key, claim_val in extra_claims.items():
            if claim_key not in {"alg", "typ", "jti", "pv", "iat", "exp", "sub"}:
                payload[claim_key] = claim_val

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_jwt(
    token: str,
    *,
    key: bytes | Path,
    expected_password_version: int | None = None,
    revoked_jtis: set[str] | frozenset[str] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify an HS256 JWT signature, expiry, ``jti`` revocation, and ``pv`` claim."""
    secret = _resolve_key(key)
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Malformed JWT: expected 3 segments")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTError("Malformed JWT JSON") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JWTError("JWT header and payload must be JSON objects")
    if header.get("alg") != "HS256":
        raise JWTError(f"Unsupported JWT algorithm: {header.get('alg')!r}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    provided_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise JWTError("Invalid JWT signature")

    current_time = time.time() if now is None else now
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or current_time >= float(exp):
        raise JWTError("JWT has expired")

    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        raise JWTError("JWT missing jti claim")
    if revoked_jtis and jti in revoked_jtis:
        raise JWTError("JWT has been revoked")

    pv = payload.get("pv")
    if not isinstance(pv, int):
        raise JWTError("JWT missing integer pv claim")
    if expected_password_version is not None and pv != expected_password_version:
        raise JWTError("JWT revoked due to password version mismatch")

    return payload


def trusted_proxies_from_env() -> tuple[str, ...]:
    """Parse ``CLEARWING_TRUSTED_PROXIES`` as a tuple of IP addresses or CIDRs."""
    raw = os.environ.get(ENV_TRUSTED_PROXIES, "")
    return tuple(entry.strip() for entry in raw.split(",") if entry.strip())


def _parse_proxy_networks(
    trusted_proxies: Sequence[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in trusted_proxies:
        cleaned = entry.strip()
        if not cleaned:
            continue
        networks.append(ipaddress.ip_network(cleaned, strict=False))
    return tuple(networks)


def is_trusted_proxy(
    peer_ip: str,
    trusted_proxies: Sequence[str],
) -> bool:
    """Return ``True`` when ``peer_ip`` belongs to ``trusted_proxies``."""
    if not peer_ip or not trusted_proxies:
        return False
    try:
        addr = ipaddress.ip_address(peer_ip.strip())
    except ValueError:
        return False
    for net in _parse_proxy_networks(trusted_proxies):
        if addr in net:
            return True
    return False


class LoginRateLimiter:
    """Per-IP sliding-window login rate limiter with trusted-proxy XFF handling."""

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: float = 300.0,
        trusted_proxies: Sequence[str] = (),
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._trusted_networks = _parse_proxy_networks(trusted_proxies)
        self._attempts: dict[str, deque[float]] = {}

    def _is_trusted(self, ip_str: str) -> bool:
        if not ip_str or not self._trusted_networks:
            return False
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False
        return any(addr in net for net in self._trusted_networks)

    def resolve_client_ip(
        self,
        peer_ip: str,
        x_forwarded_for: str | None = None,
    ) -> str:
        """Resolve effective client IP, honoring X-Forwarded-For only from trusted proxies."""
        peer = (peer_ip or "unknown").strip() or "unknown"
        if not x_forwarded_for or not self._is_trusted(peer):
            return peer

        hops = [part.strip() for part in x_forwarded_for.split(",") if part.strip()]
        if not hops:
            return peer
        # Walk right-to-left to find the rightmost hop not in trusted_proxies.
        for hop in reversed(hops):
            if not self._is_trusted(hop):
                return hop
        return hops[0]

    def _prune(self, bucket: deque[float], current_time: float) -> None:
        cutoff = current_time - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def is_allowed(
        self,
        peer_ip: str,
        x_forwarded_for: str | None = None,
        *,
        now: float | None = None,
    ) -> bool:
        """Return ``True`` if the resolved client IP is below the rate limit."""
        current_time = time.monotonic() if now is None else now
        client_ip = self.resolve_client_ip(peer_ip, x_forwarded_for)
        bucket = self._attempts.get(client_ip)
        if bucket is None:
            return True
        self._prune(bucket, current_time)
        return len(bucket) < self.max_attempts

    def record_attempt(
        self,
        peer_ip: str,
        x_forwarded_for: str | None = None,
        *,
        now: float | None = None,
    ) -> bool:
        """Record a login attempt and return ``True`` if allowed or ``False`` if rate-limited."""
        current_time = time.monotonic() if now is None else now
        client_ip = self.resolve_client_ip(peer_ip, x_forwarded_for)
        bucket = self._attempts.setdefault(client_ip, deque())
        self._prune(bucket, current_time)
        if len(bucket) >= self.max_attempts:
            return False
        bucket.append(current_time)
        return True

    def retry_after(
        self,
        peer_ip: str,
        x_forwarded_for: str | None = None,
        *,
        now: float | None = None,
    ) -> float:
        """Return seconds until the next login attempt will be allowed."""
        current_time = time.monotonic() if now is None else now
        client_ip = self.resolve_client_ip(peer_ip, x_forwarded_for)
        bucket = self._attempts.get(client_ip)
        if not bucket:
            return 0.0
        self._prune(bucket, current_time)
        if len(bucket) < self.max_attempts:
            return 0.0
        remaining = (bucket[0] + self.window_seconds) - current_time
        return max(0.0, remaining)

    def reset(
        self,
        peer_ip: str,
        x_forwarded_for: str | None = None,
    ) -> None:
        """Clear recorded attempts for the resolved client IP (e.g. after successful login)."""
        client_ip = self.resolve_client_ip(peer_ip, x_forwarded_for)
        self._attempts.pop(client_ip, None)


def validate_password(password: str) -> None:
    """Validate that ``password`` is between 12 and 72 UTF-8 bytes."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string")
    encoded = password.encode("utf-8")
    if len(encoded) < MIN_PASSWORD_BYTES:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_BYTES} bytes")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Password must be at most {MAX_PASSWORD_BYTES} bytes")


def hash_password(
    password: str,
    *,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> str:
    """Hash ``password`` with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    validate_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64url_encode(salt)}${_b64url_encode(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify ``password`` against a stored PBKDF2-HMAC-SHA256 hash string."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = _b64url_decode(parts[2])
        expected = _b64url_decode(parts[3])
    except (ValueError, JWTError):
        return False
    if iterations < 1:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


class SetupTokenManager:
    """Manages first-boot one-time setup token, PBKDF2 credentials, and ``password_version``."""

    def __init__(
        self,
        state_dir: Path | None = None,
        *,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> None:
        self._state_path = (state_dir / "auth_state.json") if state_dir is not None else None
        self._iterations = iterations
        self._username: str = "admin"
        self._password_hash: str | None = None
        self._password_version: int = 1
        self._setup_token: str | None = None

        if self._state_path is not None and self._state_path.exists():
            self._load_state()
        if self._password_hash is None:
            self._setup_token = secrets.token_urlsafe(32)

    @property
    def is_configured(self) -> bool:
        """True once initial password setup has completed."""
        return self._password_hash is not None

    @property
    def setup_token(self) -> str | None:
        """One-time setup token available only before initial setup completes."""
        return self._setup_token

    @property
    def password_version(self) -> int:
        """Monotonic password version embedded as ``pv`` in issued JWTs."""
        return self._password_version

    @property
    def username(self) -> str:
        """Configured operator username."""
        return self._username

    def _load_state(self) -> None:
        if self._state_path is None:
            return
        raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        self._username = str(raw.get("username") or "admin")
        pw_hash = raw.get("password_hash")
        self._password_hash = str(pw_hash) if pw_hash else None
        self._password_version = int(raw.get("password_version") or 1)

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "username": self._username,
                "password_hash": self._password_hash,
                "password_version": self._password_version,
            },
            indent=2,
        ).encode("utf-8")
        tmp_path = self._state_path.with_suffix(".json.tmp")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, payload)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._state_path)

    def complete_setup(
        self,
        setup_token: str,
        password: str,
        *,
        username: str = "admin",
    ) -> int:
        """Consume the one-time setup token and persist the initial PBKDF2 password hash.

        Returns the active ``password_version``.
        """
        if self.is_configured or self._setup_token is None:
            raise RuntimeError("Initial setup has already been completed")
        if not setup_token or not hmac.compare_digest(setup_token, self._setup_token):
            raise PermissionError("Invalid setup token")

        cleaned_user = username.strip()
        if not cleaned_user:
            raise ValueError("Username must not be empty")

        pw_hash = hash_password(password, iterations=self._iterations)
        self._username = cleaned_user
        self._password_hash = pw_hash
        self._setup_token = None
        self._save_state()
        return self._password_version

    def authenticate(self, username: str, password: str) -> bool:
        """Verify ``username`` and ``password`` against stored credentials."""
        if not self.is_configured or self._password_hash is None:
            return False
        user_ok = hmac.compare_digest(username.strip(), self._username)
        pass_ok = verify_password(password, self._password_hash)
        return user_ok and pass_ok

    def change_password(self, old_password: str, new_password: str) -> int:
        """Rotate password and increment ``password_version`` to revoke active JWTs."""
        if not self.is_configured or self._password_hash is None:
            raise RuntimeError("Account is not configured")
        if not verify_password(old_password, self._password_hash):
            raise PermissionError("Current password is incorrect")
        self._password_hash = hash_password(new_password, iterations=self._iterations)
        self._password_version += 1
        self._save_state()
        return self._password_version


__all__ = [
    "DEFAULT_PBKDF2_ITERATIONS",
    "ENV_TRUSTED_PROXIES",
    "JWTError",
    "LoginRateLimiter",
    "MAX_PASSWORD_BYTES",
    "MIN_PASSWORD_BYTES",
    "PermissionRegistrationError",
    "PermissionRegistry",
    "RoutePermission",
    "SetupTokenManager",
    "hash_password",
    "is_trusted_proxy",
    "issue_jwt",
    "load_or_create_jwt_key",
    "trusted_proxies_from_env",
    "validate_password",
    "verify_jwt",
    "verify_password",
]
