"""Scope-gated asynchronous asset enricher with fail-closed DNS and pinned no-redirect probing."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import ssl
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from clearwing.asm.scope import Scope
from clearwing.safety.intercept.pinned_dialer import (
    PinnedDialer,
    PinnedResolution,
    TargetBlockedError,
)

ENV_DNS_RESOLVERS = "CLEARWING_DNS_RESOLVERS"
_DISABLED_SENTINELS = frozenset({"off", "none", "disabled", "false", "0"})

DnsFn = Callable[[str, tuple[str, ...]], Awaitable[Sequence[str]]]
HttpFn = Callable[
    [PinnedResolution, "EnrichmentTarget"],
    Awaitable["HttpProbeResult | Mapping[str, Any]"],
]


class DnsDisabledError(RuntimeError):
    """Raised when DNS resolution is attempted while ``ResolverConfig`` is disabled."""


class ResolverConfigError(ValueError):
    """Raised when ``CLEARWING_DNS_RESOLVERS`` contains an invalid resolver address."""


@dataclass(frozen=True)
class ResolverConfig:
    """DNS resolver configuration read from ``CLEARWING_DNS_RESOLVERS`` or ``/etc/resolv.conf``.

    Fails closed when disabled (e.g. ``CLEARWING_DNS_RESOLVERS=off``) or when no
    nameservers are configured; never falls back to hardcoded public resolvers.
    """

    nameservers: tuple[str, ...]
    disabled: bool = False
    source: str = "unknown"

    @classmethod
    def from_env(
        cls,
        *,
        resolv_conf: Path = Path("/etc/resolv.conf"),
        env: Mapping[str, str] | None = None,
    ) -> ResolverConfig:
        """Load resolver settings from environment or ``resolv_conf``, failing closed if absent."""
        environ = os.environ if env is None else env
        raw_env = environ.get(ENV_DNS_RESOLVERS)
        if raw_env is not None:
            cleaned = raw_env.strip()
            if not cleaned or cleaned.lower() in _DISABLED_SENTINELS:
                return cls(nameservers=(), disabled=True, source="env:off")
            parsed = _parse_resolver_list(cleaned)
            if not parsed:
                return cls(nameservers=(), disabled=True, source="env:empty")
            return cls(nameservers=parsed, disabled=False, source="env")

        servers = _parse_resolv_conf(resolv_conf)
        if not servers:
            return cls(nameservers=(), disabled=True, source="resolv.conf:empty")
        return cls(nameservers=servers, disabled=False, source=str(resolv_conf))

    @property
    def is_enabled(self) -> bool:
        """True when at least one nameserver is configured and resolution is not disabled."""
        return not self.disabled and len(self.nameservers) > 0


def _parse_resolver_list(raw: str) -> tuple[str, ...]:
    tokens = [
        tok.strip()
        for tok in raw.replace(";", ",").replace(" ", ",").split(",")
        if tok.strip()
    ]
    result: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        cleaned = token[1:-1] if token.startswith("[") and token.endswith("]") else token
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ResolverConfigError(
                f"Invalid DNS resolver IP in {ENV_DNS_RESOLVERS}: {token!r}"
            ) from exc
        canonical = str(addr)
        if canonical not in seen:
            seen.add(canonical)
            result.append(canonical)
    return tuple(result)


def _parse_resolv_conf(path: Path) -> tuple[str, ...]:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()

    servers: list[str] = []
    seen: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "nameserver":
            candidate = parts[1].split("%", 1)[0]
            try:
                canonical = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if canonical not in seen:
                seen.add(canonical)
                servers.append(canonical)
    return tuple(servers)


@dataclass(frozen=True)
class EnrichmentTarget:
    """A discovered asset queued for background enrichment."""

    kind: str
    id: str
    value: str
    scope: Scope | None = None
    port: int | None = None
    scheme: str = "https"
    path: str = "/"

    @property
    def cooldown_key(self) -> tuple[str, str]:
        return (self.kind, self.id)


@dataclass(frozen=True)
class HttpProbeResult:
    """Result of a single no-redirect HTTP probe against a pinned IP."""

    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    server: str = ""
    redirect_location: str | None = None


@dataclass(frozen=True)
class EnrichmentResult:
    """Outcome of attempting to enrich a single :class:`EnrichmentTarget`."""

    kind: str
    id: str
    value: str
    status: str
    resolved_ips: tuple[str, ...] = ()
    pinned_ip: str | None = None
    http_status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    redirect_location: str | None = None
    error: str | None = None
    enriched_at: float = field(default_factory=time.time)


def _extract_host_port_scheme(target: EnrichmentTarget) -> tuple[str, int, str, str]:
    raw = target.value.strip()
    scheme = target.scheme or "https"
    path = target.path or "/"
    port = target.port

    if "://" in raw:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = parsed.scheme.lower() or scheme
        if parsed.port is not None:
            port = parsed.port
        if parsed.path:
            path = parsed.path
    elif raw.startswith("[") and "]:" in raw:
        host_part, port_part = raw.rsplit(":", 1)
        host = host_part[1:-1].strip().lower()
        if port is None and port_part.isdigit():
            port = int(port_part)
    elif raw.count(":") == 1 and raw.rsplit(":", 1)[1].isdigit():
        host_part, port_part = raw.rsplit(":", 1)
        host = host_part.strip().lower().rstrip(".")
        if port is None:
            port = int(port_part)
    else:
        host = raw.strip("[]").lower().rstrip(".")

    if port is None:
        port = 443 if scheme == "https" else 80
    return host, port, scheme, path


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_host_in_scope(host: str, scope: Scope, *, require_operator_approval: bool) -> bool:
    if require_operator_approval:
        return scope.is_egress_approved(host)
    if any(host == ex or host.endswith("." + ex) for ex in scope.exclusions):
        return False
    if scope.in_scope(host):
        return True
    if _is_ip_literal(host):
        addr = ipaddress.ip_address(host)
        for cidr in scope.cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if addr.version == net.version and addr in net:
                return True
    return False


async def _default_dns_resolve(host: str, nameservers: tuple[str, ...]) -> list[str]:
    if not nameservers:
        raise DnsDisabledError("DNS resolution is disabled (no nameservers configured)")
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


async def _default_http_probe(
    pinned: PinnedResolution,
    target: EnrichmentTarget,
    *,
    timeout_seconds: float = 5.0,
) -> HttpProbeResult:
    """Perform a single HTTP/HTTPS HEAD probe to ``pinned.pinned_ip`` with redirects off."""
    host, port, scheme, path = _extract_host_port_scheme(target)
    ip_host = f"[{pinned.pinned_ip}]" if ":" in pinned.pinned_ip else pinned.pinned_ip
    probe_url = f"{scheme}://{ip_host}:{port}{path}"

    ssl_context: ssl.SSLContext | bool = False
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ssl_context = ctx

    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    connector = aiohttp.TCPConnector(ssl=ssl_context)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        async with session.head(
            probe_url,
            headers={"Host": host},
            allow_redirects=False,
        ) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpProbeResult(
                status_code=resp.status,
                headers=headers,
                server=headers.get("server", ""),
                redirect_location=headers.get("location"),
            )


class AssetEnricher:
    """Scope-gated async worker pool enriching discovered domains, IPs, and services."""

    def __init__(
        self,
        resolver_config: ResolverConfig,
        *,
        cooldown_seconds: float = 300.0,
        max_concurrency: int = 8,
        dns_fn: DnsFn | None = None,
        http_fn: HttpFn | None = None,
        dialer: PinnedDialer | None = None,
        scope: Scope | None = None,
        allow_private: bool = False,
        require_operator_approval: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self.resolver_config = resolver_config
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.max_concurrency = max_concurrency
        self._dns_fn: DnsFn = dns_fn if dns_fn is not None else _default_dns_resolve
        self._http_fn: HttpFn = http_fn if http_fn is not None else _default_http_probe
        self._dialer = dialer if dialer is not None else PinnedDialer()
        self._default_scope = scope
        self._allow_private = allow_private
        self._require_operator_approval = require_operator_approval
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic

        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._last_enriched: dict[tuple[str, str], float] = {}
        self._in_flight: set[tuple[str, str]] = set()
        self._queue: asyncio.Queue[
            tuple[EnrichmentTarget, asyncio.Future[EnrichmentResult]] | None
        ] = asyncio.Queue()
        self._workers: list[asyncio.Task[None]] = []
        self._running = False

    async def start(self) -> None:
        """Start the background worker pool."""
        if self._running:
            return
        self._running = True
        self._workers = [
            asyncio.create_task(self._worker_loop(), name=f"asset-enricher-{idx}")
            for idx in range(self.max_concurrency)
        ]

    async def stop(self) -> None:
        """Gracefully drain and shut down background workers."""
        if not self._running:
            return
        self._running = False
        for _ in self._workers:
            await self._queue.put(None)
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    async def __aenter__(self) -> AssetEnricher:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    async def enqueue(self, target: EnrichmentTarget) -> EnrichmentResult:
        """Submit ``target`` to the background worker pool and await its result."""
        if not self._running:
            return await self.enrich_one(target)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[EnrichmentResult] = loop.create_future()
        await self._queue.put((target, future))
        return await future

    async def enrich_many(self, targets: Sequence[EnrichmentTarget]) -> list[EnrichmentResult]:
        """Enrich multiple targets concurrently, respecting ``max_concurrency`` and cooldowns."""
        if self._running:
            return list(await asyncio.gather(*(self.enqueue(t) for t in targets)))
        return list(await asyncio.gather(*(self.enrich_one(t) for t in targets)))

    async def _worker_loop(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                if item is None:
                    return
                target, future = item
                try:
                    result = await self.enrich_one(target)
                except Exception as exc:
                    if not future.done():
                        future.set_exception(exc)
                else:
                    if not future.done():
                        future.set_result(result)
            finally:
                self._queue.task_done()

    def _is_on_cooldown(self, key: tuple[str, str]) -> bool:
        if key in self._in_flight:
            return True
        last = self._last_enriched.get(key)
        if last is None:
            return False
        return (self._clock() - last) < self.cooldown_seconds

    async def enrich_one(self, target: EnrichmentTarget) -> EnrichmentResult:
        """Enrich a single target with cooldown deduplication, scope gating, and pinned probing."""
        key = target.cooldown_key
        if self._is_on_cooldown(key):
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="skipped_cooldown",
            )

        host, port, _scheme, _path = _extract_host_port_scheme(target)
        if not host:
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="error",
                error="empty host",
            )

        effective_scope = target.scope if target.scope is not None else self._default_scope
        if effective_scope is not None and not _is_host_in_scope(
            host,
            effective_scope,
            require_operator_approval=self._require_operator_approval,
        ):
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="skipped_out_of_scope",
            )

        if not _is_ip_literal(host) and not self.resolver_config.is_enabled:
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="dns_disabled",
                error="DNS resolution is disabled",
            )

        self._in_flight.add(key)
        try:
            async with self._semaphore:
                result = await self._execute_enrichment(target, host, port)
                if result.status in {"enriched", "blocked"}:
                    self._last_enriched[key] = self._clock()
                return result
        finally:
            self._in_flight.discard(key)

    async def _execute_enrichment(
        self,
        target: EnrichmentTarget,
        host: str,
        port: int,
    ) -> EnrichmentResult:
        resolved_ips: list[str]
        if _is_ip_literal(host):
            resolved_ips = [host]
        else:
            try:
                raw_ips = await self._dns_fn(host, self.resolver_config.nameservers)
            except DnsDisabledError as exc:
                return EnrichmentResult(
                    kind=target.kind,
                    id=target.id,
                    value=target.value,
                    status="dns_disabled",
                    error=str(exc),
                )
            except Exception as exc:
                return EnrichmentResult(
                    kind=target.kind,
                    id=target.id,
                    value=target.value,
                    status="error",
                    error=f"DNS resolution error: {exc}",
                )
            resolved_ips = [str(ip).strip() for ip in raw_ips if str(ip).strip()]

        try:
            pinned = self._dialer.resolve_and_check(
                host,
                port,
                allow_private=self._allow_private,
                resolver=lambda _h, _p: resolved_ips,
            )
        except TargetBlockedError as exc:
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="blocked",
                resolved_ips=tuple(resolved_ips),
                error=str(exc),
            )

        if target.kind == "ip" and target.port is None:
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="enriched",
                resolved_ips=pinned.all_ips,
                pinned_ip=pinned.pinned_ip,
            )

        try:
            probe_raw = await self._http_fn(pinned, target)
        except Exception as exc:
            return EnrichmentResult(
                kind=target.kind,
                id=target.id,
                value=target.value,
                status="error",
                resolved_ips=pinned.all_ips,
                pinned_ip=pinned.pinned_ip,
                error=f"HTTP probe error: {exc}",
            )

        if isinstance(probe_raw, HttpProbeResult):
            probe = probe_raw
        else:
            probe = HttpProbeResult(
                status_code=int(probe_raw.get("status_code", 0)),
                headers={
                    str(k).lower(): str(v)
                    for k, v in dict(probe_raw.get("headers", {})).items()
                },
                server=str(probe_raw.get("server", "")),
                redirect_location=(
                    str(probe_raw["redirect_location"])
                    if probe_raw.get("redirect_location") is not None
                    else None
                ),
            )

        return EnrichmentResult(
            kind=target.kind,
            id=target.id,
            value=target.value,
            status="enriched",
            resolved_ips=pinned.all_ips,
            pinned_ip=pinned.pinned_ip,
            http_status=probe.status_code,
            headers=probe.headers,
            redirect_location=probe.redirect_location,
        )


__all__ = [
    "AssetEnricher",
    "DnsDisabledError",
    "DnsFn",
    "ENV_DNS_RESOLVERS",
    "EnrichmentResult",
    "EnrichmentTarget",
    "HttpFn",
    "HttpProbeResult",
    "ResolverConfig",
    "ResolverConfigError",
]
