"""Dedicated zero-workspace public-web OSINT policy, WAF detection, and route learning."""

from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass
from pathlib import Path

# 15 non-public IPv4 ranges excluded from the public-web OSINT sandbox.
_BLOCKED_IPV4_RANGES: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

_WAF_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cloudflare", ("cf-ray", "__cf_bm", "attention required! | cloudflare")),
    ("akamai", ("akamai-grn", "reference #", "ak_bmsc")),
    ("aws_waf", ("x-amzn-waf-action", "awswaf", "request blocked")),
    ("imperva", ("incap_ses_", "visid_incap_", "incident id")),
    ("datadome", ("x-datadome", "datadome.co")),
)


def compute_public_ipv4_cidrs() -> tuple[ipaddress.IPv4Network, ...]:
    """Mathematically complement 0.0.0.0/0 minus all non-public IPv4 ranges."""
    remaining: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network("0.0.0.0/0")]
    for cidr in _BLOCKED_IPV4_RANGES:
        blocked = ipaddress.IPv4Network(cidr)
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if net.overlaps(blocked):
                if blocked.supernet_of(net) or net == blocked:
                    continue
                next_remaining.extend(net.address_exclude(blocked))
            else:
                next_remaining.append(net)
        remaining = next_remaining
    return tuple(sorted(remaining, key=lambda n: (int(n.network_address), n.prefixlen)))


def is_public_ipv4(ip_str: str) -> bool:
    """Return True strictly for globally routable public IPv4 addresses."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not any(addr in ipaddress.IPv4Network(r) for r in _BLOCKED_IPV4_RANGES)


def detect_waf_vendor(headers: dict[str, str], body_snippet: str = "") -> str | None:
    """Identify WAF vendor from response headers and body snippet."""
    blob = " ".join(f"{k.lower()}: {v.lower()}" for k, v in headers.items())
    blob += " " + body_snippet[:4000].lower()
    for vendor, markers in _WAF_SIGNATURES:
        if any(m in blob for m in markers):
            return vendor
    return None


@dataclass
class LearnedRoute:
    """Per-host learned fetch profile with TTL and 2-strike block eviction."""

    host: str
    profile: str
    updated_at: float
    strikes: int = 0


class RouteLearner:
    """Persistent per-host route learning (30-day TTL, 500-entry cap, 2-strike eviction)."""

    TTL_SECONDS: float = 30.0 * 86400.0
    MAX_ENTRIES: int = 500
    EVICT_STRIKES: int = 2

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._routes: dict[str, LearnedRoute] = {}
        if path is not None and path.exists():
            self._load()

    def _load(self) -> None:
        if self._path is None:
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            now = time.time()
            for host, item in raw.items():
                if now - float(item.get("updated_at", 0)) <= self.TTL_SECONDS:
                    self._routes[host] = LearnedRoute(
                        host=host,
                        profile=str(item["profile"]),
                        updated_at=float(item["updated_at"]),
                        strikes=int(item.get("strikes", 0)),
                    )
        except Exception:
            self._routes = {}

    def _save(self) -> None:
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            h: {"profile": r.profile, "updated_at": r.updated_at, "strikes": r.strikes}
            for h, r in self._routes.items()
        }
        self._path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    def get(self, host: str) -> str | None:
        route = self._routes.get(host.lower())
        if route is None:
            return None
        if time.time() - route.updated_at > self.TTL_SECONDS:
            self._routes.pop(host.lower(), None)
            self._save()
            return None
        return route.profile

    def record_success(self, host: str, profile: str) -> None:
        key = host.lower()
        self._routes[key] = LearnedRoute(host=key, profile=profile, updated_at=time.time(), strikes=0)
        if len(self._routes) > self.MAX_ENTRIES:
            oldest = min(self._routes.values(), key=lambda r: r.updated_at).host
            self._routes.pop(oldest, None)
        self._save()

    def record_block(self, host: str) -> bool:
        """Record a WAF block strike; returns True if the learned route was evicted."""
        key = host.lower()
        route = self._routes.get(key)
        if route is None:
            return False
        route.strikes += 1
        if route.strikes >= self.EVICT_STRIKES:
            self._routes.pop(key, None)
            self._save()
            return True
        self._save()
        return False


@dataclass(frozen=True)
class PublicWebPolicy:
    """Zero-workspace public-web sandbox policy for OSINT search/fetch."""

    allowed_cidrs: tuple[ipaddress.IPv4Network, ...]
    allowed_ports: tuple[int, ...] = (80, 443)
    workspace_mounted: bool = False
    max_output_bytes: int = 8 * 1024 * 1024

    @classmethod
    def default(cls) -> PublicWebPolicy:
        return cls(allowed_cidrs=compute_public_ipv4_cidrs())
