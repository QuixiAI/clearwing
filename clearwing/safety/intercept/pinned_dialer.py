"""Dial-time DNS pinning, IP deny-list enforcement, and redirect checks."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from urllib.parse import urlsplit

IPNetwork = IPv4Network | IPv6Network
IPAddress = IPv4Address | IPv6Address
ResolverFn = Callable[[str, int], Sequence[str]]

_NAT64_WELL_KNOWN_PREFIX: IPv6Network = IPv6Network("64:ff9b::/96")
_NAT64_BASE_INT: int = int(IPv6Address("64:ff9b::"))

DEFAULT_NEVER_CIDRS: tuple[IPNetwork, ...] = (
    # Loopback
    IPv4Network("127.0.0.0/8"),
    IPv6Network("::1/128"),
    # Unspecified
    IPv4Network("0.0.0.0/8"),
    IPv6Network("::/128"),
    # Link-local
    IPv4Network("169.254.0.0/16"),
    IPv6Network("fe80::/10"),
    # Cloud metadata endpoints (AWS/GCP/Azure/Alibaba/Oracle/AWS-IPv6/Oracle-IPv6)
    IPv4Network("169.254.169.254/32"),
    IPv4Network("168.63.129.16/32"),
    IPv4Network("100.100.100.200/32"),
    IPv6Network("fd00:ec2::254/128"),
    IPv6Network("fd20:ce::254/128"),
    # Multicast
    IPv4Network("224.0.0.0/4"),
    IPv6Network("ff00::/8"),
)


class TargetBlockedError(RuntimeError):
    """Raised when a target host, IP, or redirect destination is explicitly blocked."""


class TargetApprovalPendingError(RuntimeError):
    """Raised when a target host or redirect destination requires operator approval."""


def expand_with_nat64(cidrs: Sequence[IPNetwork]) -> tuple[IPNetwork, ...]:
    """Return ``cidrs`` plus ``64:ff9b::/96`` NAT64 IPv6 networks for each IPv4 CIDR."""
    expanded: list[IPNetwork] = []
    seen: set[IPNetwork] = set()

    for net in cidrs:
        if net not in seen:
            seen.add(net)
            expanded.append(net)
        if isinstance(net, IPv4Network):
            embedded_addr = IPv6Address(_NAT64_BASE_INT | int(net.network_address))
            nat64_net = IPv6Network((embedded_addr, 96 + net.prefixlen), strict=False)
            if nat64_net not in seen:
                seen.add(nat64_net)
                expanded.append(nat64_net)

    return tuple(expanded)


def _parse_ip(ip_str: str) -> IPAddress | None:
    cleaned = ip_str.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _unwrap_embedded_ipv4(addr: IPAddress) -> IPv4Address | None:
    """Unwrap IPv4-mapped IPv6 (``::ffff:0:0/96``) and NAT64 (``64:ff9b::/96``) addresses."""
    if not isinstance(addr, IPv6Address):
        return None
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr in _NAT64_WELL_KNOWN_PREFIX:
        return IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def _is_non_global(addr: IPAddress) -> bool:
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def is_ip_denied(
    ip_str: str,
    *,
    never_cidrs: Sequence[IPNetwork] = DEFAULT_NEVER_CIDRS,
    allow_private: bool = False,
) -> tuple[bool, str]:
    """Check whether ``ip_str`` is denied by ``never_cidrs`` or private-IP policy.

    Unwraps IPv4-mapped IPv6 (``::ffff:0:0/96``) and NAT64 (``64:ff9b::/96``)
    addresses so embedded IPv4 targets cannot bypass IPv4 deny rules.
    """
    addr = _parse_ip(ip_str)
    if addr is None:
        return True, f"invalid IP address: {ip_str!r}"

    embedded_v4 = _unwrap_embedded_ipv4(addr)
    candidates: tuple[IPAddress, ...] = (addr, embedded_v4) if embedded_v4 is not None else (addr,)

    for candidate in candidates:
        for net in never_cidrs:
            if candidate.version == net.version and candidate in net:
                return True, f"IP {ip_str} matches denied CIDR {net}"

    if not allow_private:
        # For embedded IPv4 (IPv4-mapped or NAT64), evaluate the inner IPv4 address
        # so global IPv4 addresses wrapped in ::ffff:0:0/96 are not misclassified as
        # private solely because of the IPv4-mapped prefix.
        effective = embedded_v4 if embedded_v4 is not None else addr
        if _is_non_global(effective):
            return True, f"IP {ip_str} is non-global/private and allow_private is False"

    return False, ""


def _normalize_host(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _host_matches(host: str, patterns: frozenset[str]) -> bool:
    normalized_host = _normalize_host(host)
    for raw_pattern in patterns:
        pattern = _normalize_host(raw_pattern)
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if normalized_host.endswith(suffix) and len(normalized_host) > len(suffix):
                return True
        elif normalized_host == pattern:
            return True
    return False


def _default_resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


@dataclass(frozen=True)
class PinnedResolution:
    """Validated DNS resolution result pinned for direct connection."""

    host: str
    port: int
    pinned_ip: str
    all_ips: tuple[str, ...]


class PinnedDialer:
    """Resolves a target once, validates all returned IPs, and pins a safe IP."""

    def __init__(self, *, never_cidrs: Sequence[IPNetwork] | None = None) -> None:
        base = DEFAULT_NEVER_CIDRS if never_cidrs is None else never_cidrs
        self.never_cidrs: tuple[IPNetwork, ...] = expand_with_nat64(base)

    def resolve_and_check(
        self,
        host: str,
        port: int,
        *,
        allowed_cidrs: Sequence[IPNetwork] = (),
        allow_private: bool = False,
        resolver: ResolverFn | None = None,
    ) -> PinnedResolution:
        """Resolve ``host`` once, validate every IP, and return a pinned IP.

        Rejects any resolution containing a denied IP (including mixed
        public+private answers when ``allow_private=False``) and prefers IPv4
        on dual-stack results.
        """
        normalized = _normalize_host(host)
        if not normalized:
            raise TargetBlockedError("Empty host cannot be dialed")

        literal = _parse_ip(normalized)
        if literal is not None:
            raw_ips: list[str] = [str(literal)]
        else:
            resolve_fn = resolver if resolver is not None else _default_resolve
            try:
                resolved = resolve_fn(normalized, port)
            except OSError as exc:
                raise TargetBlockedError(f"DNS resolution failed for {normalized!r}: {exc}") from exc
            raw_ips = []
            seen: set[str] = set()
            for item in resolved:
                ip_text = item.strip()
                if ip_text and ip_text not in seen:
                    seen.add(ip_text)
                    raw_ips.append(ip_text)

        if not raw_ips:
            raise TargetBlockedError(f"DNS resolution returned no addresses for {normalized!r}")

        parsed_ips: list[tuple[str, IPAddress]] = []
        for ip_str in raw_ips:
            denied, reason = is_ip_denied(
                ip_str,
                never_cidrs=self.never_cidrs,
                allow_private=allow_private,
            )
            if denied:
                raise TargetBlockedError(f"Blocked dial to {normalized!r}: {reason}")

            parsed = _parse_ip(ip_str)
            if parsed is None:
                raise TargetBlockedError(f"Blocked dial to {normalized!r}: invalid IP {ip_str!r}")

            if allowed_cidrs:
                embedded_v4 = _unwrap_embedded_ipv4(parsed)
                check_addrs: tuple[IPAddress, ...] = (
                    (parsed, embedded_v4) if embedded_v4 is not None else (parsed,)
                )
                if not any(
                    addr.version == net.version and addr in net
                    for addr in check_addrs
                    for net in allowed_cidrs
                ):
                    raise TargetBlockedError(
                        f"Blocked dial to {normalized!r}: IP {ip_str} is outside allowed CIDRs"
                    )

            parsed_ips.append((ip_str, parsed))

        ipv4_choice = next((ip_str for ip_str, addr in parsed_ips if addr.version == 4), None)
        pinned_ip = ipv4_choice if ipv4_choice is not None else parsed_ips[0][0]
        return PinnedResolution(
            host=normalized,
            port=port,
            pinned_ip=pinned_ip,
            all_ips=tuple(ip_str for ip_str, _ in parsed_ips),
        )

    def check_redirect(
        self,
        next_url: str,
        *,
        approved_hosts: frozenset[str],
        blocked_hosts: frozenset[str] = frozenset(),
    ) -> None:
        """Validate a redirect hop against blocked and operator-approved hosts."""
        parsed = urlsplit(next_url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise TargetBlockedError(
                f"Blocked redirect to unsupported scheme {scheme!r} in {next_url!r}"
            )
        if not parsed.hostname:
            raise TargetBlockedError(f"Blocked redirect with missing host in {next_url!r}")

        host = _normalize_host(parsed.hostname)
        if _host_matches(host, blocked_hosts):
            raise TargetBlockedError(f"Redirect target {host!r} is explicitly blocked")
        if not _host_matches(host, approved_hosts):
            raise TargetApprovalPendingError(
                f"Redirect target {host!r} is not in operator-approved hosts"
            )
