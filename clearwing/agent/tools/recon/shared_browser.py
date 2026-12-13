"""Shared browser session manager with operator takeover and pinned-CA launch args."""

from __future__ import annotations

import hmac
import os
import re
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

LeaseOwner = Literal["agent", "operator"]

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SPKI_PIN_RE = re.compile(r"^[A-Za-z0-9+/=]{16,128}$")

# Flags that weaken TLS verification, expose raw TCP debugging ports, or perform anti-bot stealth.
_FORBIDDEN_FLAG_PREFIXES: tuple[str, ...] = (
    "--ignore-certificate-errors",
    "--allow-insecure-localhost",
    "--disable-web-security",
    "--unsafely-treat-insecure-origin-as-secure",
    "--remote-debugging-port",
    "--remote-debugging-address",
    "--disable-blink-features=automationcontrolled",
    "--enable-automation=false",
    "--disable-features=automationcontrolled",
)


class SharedBrowserDisabledError(RuntimeError):
    """Raised when shared browser operations are attempted while disabled."""


class BrowserTakeoverError(RuntimeError):
    """Raised when an acting agent tool attempts to use a browser held by an operator."""


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_profile_root() -> Path:
    return Path.home() / ".clearwing" / "browser_profiles"


def _is_forbidden_flag(flag: str) -> bool:
    normalized = flag.strip().lower()
    if normalized.startswith("--ignore-certificate-errors-spki-list="):
        return False
    for prefix in _FORBIDDEN_FLAG_PREFIXES:
        if normalized == prefix or normalized.startswith(f"{prefix}="):
            return True
    if "automationcontrolled" in normalized:
        return True
    return False


@dataclass(frozen=True)
class SharedBrowserConfig:
    """Configuration for per-task shared browser profiles and takeover leases."""

    enabled: bool = field(default_factory=lambda: _parse_bool_env("CLEARWING_SHARED_BROWSER"))
    lock_timeout_seconds: float = 900.0
    profile_root: Path = field(default_factory=_default_profile_root)

    def __post_init__(self) -> None:
        if self.lock_timeout_seconds <= 0:
            raise ValueError("lock_timeout_seconds must be positive")

    @classmethod
    def from_env(
        cls,
        *,
        profile_root: Path | None = None,
        lock_timeout_seconds: float = 900.0,
    ) -> SharedBrowserConfig:
        """Build configuration from `CLEARWING_SHARED_BROWSER` and optional overrides."""
        return cls(
            enabled=_parse_bool_env("CLEARWING_SHARED_BROWSER", default=False),
            lock_timeout_seconds=lock_timeout_seconds,
            profile_root=profile_root if profile_root is not None else _default_profile_root(),
        )


@dataclass(frozen=True)
class BrowserLease:
    """Active ownership lease and per-run CDP proxy token for a shared browser."""

    owner: LeaseOwner
    run_token: str
    expires_at: float


class SharedBrowserManager:
    """Manages isolated per-task Chromium profiles, CDP proxy tokens, and takeover locks."""

    def __init__(
        self,
        config: SharedBrowserConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config if config is not None else SharedBrowserConfig.from_env()
        self._clock: Callable[[], float] = clock or time.time
        self._leases: dict[str, BrowserLease] = {}

    def _validate_task_id(self, task_id: str) -> str:
        if not _TASK_ID_RE.match(task_id) or ".." in task_id:
            raise ValueError(f"Invalid task_id for browser profile isolation: {task_id!r}")
        return task_id

    def profile_dir(self, task_id: str) -> Path:
        """Return the isolated per-task Chromium profile path (`profile_root / task_id`)."""
        safe_id = self._validate_task_id(task_id)
        root = self.config.profile_root.resolve()
        candidate = (root / safe_id).resolve()
        if candidate.parent != root:
            raise ValueError(f"Profile path escapes profile_root for task_id={task_id!r}")
        return candidate

    def start_session(self, task_id: str) -> BrowserLease:
        """Start a shared browser session with a fresh random CDP proxy auth token."""
        if not self.config.enabled:
            raise SharedBrowserDisabledError(
                "Shared browser is disabled; set CLEARWING_SHARED_BROWSER=1 to enable"
            )
        profile = self.profile_dir(task_id)
        profile.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(profile, 0o700)
        except OSError:
            pass

        run_token = secrets.token_urlsafe(32)
        lease = BrowserLease(
            owner="agent",
            run_token=run_token,
            expires_at=self._clock() + self.config.lock_timeout_seconds,
        )
        self._leases[task_id] = lease
        return lease

    def stop_session(self, task_id: str) -> bool:
        """Stop a shared browser session and immediately revoke its CDP proxy token."""
        return self._leases.pop(task_id, None) is not None

    def validate_token(self, task_id: str, token: str) -> bool:
        """Return True iff `token` matches the active session's per-run auth token."""
        lease = self._leases.get(task_id)
        if lease is None or not token:
            return False
        return hmac.compare_digest(lease.run_token, token)

    def current_lease(self, task_id: str) -> BrowserLease | None:
        """Return the current lease, auto-expiring operator control past `expires_at`."""
        lease = self._leases.get(task_id)
        if lease is None:
            return None
        now = self._clock()
        if lease.owner == "operator" and now >= lease.expires_at:
            reverted = BrowserLease(
                owner="agent",
                run_token=lease.run_token,
                expires_at=now + self.config.lock_timeout_seconds,
            )
            self._leases[task_id] = reverted
            return reverted
        return lease

    def take_over(
        self,
        task_id: str,
        *,
        timeout_seconds: float | None = None,
    ) -> BrowserLease:
        """Grant exclusive browser control to the human operator until timeout or hand-back."""
        lease = self.current_lease(task_id)
        if lease is None:
            raise KeyError(f"No active shared browser session for task {task_id!r}")
        duration = (
            self.config.lock_timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        if duration <= 0:
            raise ValueError("timeout_seconds must be positive")
        updated = BrowserLease(
            owner="operator",
            run_token=lease.run_token,
            expires_at=self._clock() + duration,
        )
        self._leases[task_id] = updated
        return updated

    def hand_back(self, task_id: str) -> BrowserLease:
        """Return browser control from the operator back to the agent."""
        lease = self.current_lease(task_id)
        if lease is None:
            raise KeyError(f"No active shared browser session for task {task_id!r}")
        updated = BrowserLease(
            owner="agent",
            run_token=lease.run_token,
            expires_at=self._clock() + self.config.lock_timeout_seconds,
        )
        self._leases[task_id] = updated
        return updated

    def is_operator_controlling(self, task_id: str) -> bool:
        """Return True if the operator currently holds a non-expired takeover lease."""
        lease = self.current_lease(task_id)
        return lease is not None and lease.owner == "operator"

    def require_agent_control(self, task_id: str) -> BrowserLease:
        """Verify that acting agent tools may drive the browser, raising on operator lock."""
        lease = self.current_lease(task_id)
        if lease is None:
            raise KeyError(f"No active shared browser session for task {task_id!r}")
        if lease.owner == "operator":
            raise BrowserTakeoverError(
                f"Agent browser action refused: operator holds takeover lease for task {task_id!r}"
            )
        return lease

    def build_launch_args(
        self,
        task_id: str,
        *,
        proxy_url: str | None = None,
        spki_pins: Sequence[str] = (),
        headless: bool = False,
        extra_args: Sequence[str] = (),
    ) -> list[str]:
        """Build hardened Chromium launch flags using pipe-only CDP and SPKI proxy CA pinning.

        Never disables certificate verification and never adds anti-bot stealth flags.
        """
        profile = self.profile_dir(task_id)
        args: list[str] = [
            "--remote-debugging-pipe",
            f"--user-data-dir={profile}",
            "--no-first-run",
            "--no-default-browser-check",
        ]
        if headless:
            args.append("--headless=new")

        if proxy_url is not None:
            cleaned_proxy = proxy_url.strip()
            if not cleaned_proxy:
                raise ValueError("proxy_url cannot be empty when provided")
            args.append(f"--proxy-server={cleaned_proxy}")

        if spki_pins:
            cleaned_pins: list[str] = []
            for pin in spki_pins:
                trimmed = pin.strip()
                if not _SPKI_PIN_RE.match(trimmed):
                    raise ValueError(f"Invalid SPKI pin format: {pin!r}")
                cleaned_pins.append(trimmed)
            args.append(f"--ignore-certificate-errors-spki-list={','.join(cleaned_pins)}")

        for flag in extra_args:
            if _is_forbidden_flag(flag):
                raise ValueError(f"Forbidden Chromium flag rejected: {flag!r}")
            args.append(flag)

        return args
