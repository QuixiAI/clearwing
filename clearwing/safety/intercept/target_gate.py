"""Pre-execution target gate that extracts declared targets without DNS lookups."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from clearwing.safety.intercept.pinned_dialer import TargetBlockedError

_URL_RE = re.compile(
    r"(?P<url>(?:https?|wss?|ftp|ssh)://[^\s'\"<>)\]]+)",
    re.IGNORECASE,
)
_HOST_TOKEN_RE = re.compile(
    r"^(?:\[(?P<v6>[0-9a-fA-F:]+)\]|(?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|localhost))(?::(?P<port>\d{1,5}))?$"
)
_TARGET_ARG_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "urls",
        "target",
        "targets",
        "host",
        "hosts",
        "hostname",
        "hostnames",
        "domain",
        "domains",
        "ip",
        "ips",
        "endpoint",
        "endpoints",
        "base_url",
        "next_url",
        "redirect_url",
        "address",
        "server",
        "rhost",
        "rhosts",
    }
)


@dataclass(frozen=True)
class TargetGateDecision:
    """Decision returned by :class:`TargetGate.evaluate`."""

    allowed: bool
    pending_targets: tuple[str, ...]
    blocked_targets: tuple[str, ...]
    reason: str


def _normalize_target_host(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None

    if "://" in text:
        parsed = urlsplit(text)
        if parsed.hostname:
            return parsed.hostname.strip().lower().rstrip(".")
        return None

    # Strip path/query/fragment if a host/path was supplied without scheme
    host_part = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if not host_part:
        return None

    # Handle bracketed IPv6 literal with optional port
    if host_part.startswith("["):
        match = _HOST_TOKEN_RE.match(host_part)
        if match and match.group("v6"):
            try:
                return str(ipaddress.ip_address(match.group("v6")))
            except ValueError:
                return None
        return None

    # Handle bare IPv4 or IPv6 literal (without port)
    try:
        return str(ipaddress.ip_address(host_part))
    except ValueError:
        pass

    # Handle IPv4:port
    if host_part.count(":") == 1:
        maybe_ip, maybe_port = host_part.rsplit(":", 1)
        if maybe_port.isdigit():
            try:
                return str(ipaddress.ip_address(maybe_ip))
            except ValueError:
                pass

    match = _HOST_TOKEN_RE.match(host_part)
    if match and match.group("host"):
        return match.group("host").lower().rstrip(".")
    return None


def _extract_from_string(value: str, *, key_is_target: bool) -> list[str]:
    found: list[str] = []

    for url_match in _URL_RE.finditer(value):
        url_str = url_match.group("url").rstrip(".,;:")
        host = _normalize_target_host(url_str)
        if host:
            found.append(host)

    if key_is_target:
        # Support comma/whitespace-separated host/IP lists in explicit target fields
        for token in re.split(r"[\s,]+", value.strip()):
            if not token or "://" in token:
                continue
            # Handle CIDR notation (keep network string as target if valid)
            if "/" in token:
                try:
                    net = ipaddress.ip_network(token, strict=False)
                    found.append(str(net))
                    continue
                except ValueError:
                    pass
            host = _normalize_target_host(token)
            if host:
                found.append(host)

    return found


def _walk_args(value: Any, *, key_name: str = "") -> list[str]:
    key_is_target = key_name.lower() in _TARGET_ARG_KEYS
    if isinstance(value, str):
        return _extract_from_string(value, key_is_target=key_is_target)
    if isinstance(value, dict):
        results: list[str] = []
        for k, v in value.items():
            results.extend(_walk_args(v, key_name=str(k)))
        return results
    if isinstance(value, (list, tuple, set, frozenset)):
        results = []
        for item in value:
            results.extend(_walk_args(item, key_name=key_name))
        return results
    return []


def extract_declared_targets(tool_name: str, args: dict[str, Any]) -> list[str]:
    """Extract declared URLs/hosts/IPs from tool arguments without DNS resolution.

    Never invokes any socket or DNS resolver APIs, preventing DNS exfiltration
    for unapproved hostnames.
    """
    _ = tool_name  # Reserved for tool-specific extractors in future extensions
    raw_targets = _walk_args(args)
    deduped: list[str] = []
    seen: set[str] = set()
    for target in raw_targets:
        if target not in seen:
            seen.add(target)
            deduped.append(target)
    return deduped


def _matches_host_set(target: str, hosts: set[str]) -> bool:
    normalized = target.strip().lower().rstrip(".")
    for pattern in hosts:
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if normalized.endswith(suffix) and len(normalized) > len(suffix):
                return True
        elif normalized == pattern:
            return True
    return False


class TargetGate:
    """Enforces operator-approved and blocked host lists prior to tool execution."""

    def __init__(
        self,
        approved_hosts: Iterable[str] = (),
        blocked_hosts: Iterable[str] = (),
    ) -> None:
        self.approved_hosts: set[str] = {
            h.strip().lower().rstrip(".") for h in approved_hosts if h.strip()
        }
        self.blocked_hosts: set[str] = {
            h.strip().lower().rstrip(".") for h in blocked_hosts if h.strip()
        }
        self._approval_notes: dict[str, str] = {}

    def approve_host(self, host: str, *, note: str = "") -> None:
        """Add ``host`` to the approved set unless it is explicitly blocked."""
        normalized = _normalize_target_host(host) or host.strip().lower().rstrip(".")
        if not normalized:
            raise ValueError("Cannot approve an empty host")
        if _matches_host_set(normalized, self.blocked_hosts):
            raise TargetBlockedError(
                f"Cannot approve {normalized!r}: host is in the blocked list"
            )
        self.approved_hosts.add(normalized)
        if note:
            self._approval_notes[normalized] = note

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> TargetGateDecision:
        """Evaluate whether a tool call's declared targets are permitted."""
        targets = extract_declared_targets(tool_name, args)
        blocked: list[str] = []
        pending: list[str] = []

        for target in targets:
            if _matches_host_set(target, self.blocked_hosts):
                blocked.append(target)
            elif not _matches_host_set(target, self.approved_hosts):
                pending.append(target)

        if blocked:
            return TargetGateDecision(
                allowed=False,
                pending_targets=tuple(pending),
                blocked_targets=tuple(blocked),
                reason=f"Blocked target(s) for {tool_name}: {', '.join(blocked)}",
            )

        if pending:
            return TargetGateDecision(
                allowed=False,
                pending_targets=tuple(pending),
                blocked_targets=(),
                reason=f"Target(s) require operator approval for {tool_name}: {', '.join(pending)}",
            )

        return TargetGateDecision(
            allowed=True,
            pending_targets=(),
            blocked_targets=(),
            reason=f"All targets approved for {tool_name}",
        )
