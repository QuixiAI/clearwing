#!/usr/bin/env python3
"""Bounded TCP-connect (-sT) proxy-aware nmap shim for isolated workers.

Installed in isolated worker containers where raw sockets are unavailable and
all egress must traverse the task's SOCKS5 proxy (``ALL_PROXY``).

Enforces:
- Refuses raw-packet, OS-detection, version-probe, and NSE script flags
  (``-sS``, ``-sU``, ``-O``, ``-A``, ``-sV``, ``-sC``, ``--script``).
- Caps total ports (``max_ports=1024``), concurrency (``max_concurrency=16``),
  and per-connection timeout (``per_conn_timeout=10.0``).
- Routes TCP-connect probes over SOCKS5 (``ALL_PROXY``) using domain-name
  addressing for hostnames so DNS resolution stays at the proxy.
- Distinguishes ``open`` vs ``closed`` vs ``inconclusive`` and never falsely
  reports ``closed`` when the proxy refuses a connection by ruleset.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import struct
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlparse

DEFAULT_MAX_PORTS = 1024
DEFAULT_MAX_CONCURRENCY = 16
DEFAULT_PER_CONN_TIMEOUT = 10.0

DEFAULT_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1723,
    3306,
    3389,
    5900,
    8080,
    8443,
)

FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "-sS",
        "-sU",
        "-O",
        "-A",
        "-sV",
        "-sC",
        "--script",
    }
)

_IGNORED_NOOP_FLAGS: frozenset[str] = frozenset(
    {
        "-sT",
        "-Pn",
        "-n",
        "-v",
        "-vv",
        "-T0",
        "-T1",
        "-T2",
        "-T3",
        "-T4",
        "-T5",
    }
)

# RFC 1928 SOCKS5 reply codes
_SOCKS5_REP_SUCCEEDED = 0x00
_SOCKS5_REP_RULESET_DENIED = 0x02
_SOCKS5_REP_CONN_REFUSED = 0x05

_SOCKS5_REP_LABELS: dict[int, str] = {
    0x01: "general SOCKS server failure",
    0x02: "proxy refused connection (not allowed by ruleset)",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


class UnsupportedFlagError(ValueError):
    """Raised when a forbidden raw-packet or script nmap flag is passed."""


class PortState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Socks5ProxyConfig:
    host: str
    port: int
    username: str | None = None
    password: str | None = None


@dataclass(frozen=True)
class NmapScanRequest:
    targets: tuple[str, ...]
    ports: tuple[int, ...]
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    per_conn_timeout: float = DEFAULT_PER_CONN_TIMEOUT


@dataclass(frozen=True)
class PortProbeResult:
    target: str
    port: int
    state: PortState
    detail: str = ""


ProbeFn = Callable[[str, int, Socks5ProxyConfig, float], Awaitable[PortProbeResult]]


def parse_port_spec(spec: str, *, max_ports: int = DEFAULT_MAX_PORTS) -> list[int]:
    """Parse an nmap ``-p`` specification (e.g. ``80,443,8000-8010``)."""
    raw = spec.strip()
    if not raw:
        raise ValueError("port specification must not be empty")
    if max_ports < 1:
        raise ValueError("max_ports must be >= 1")

    ports: set[int] = set()
    for token in raw.split(","):
        part = token.strip()
        if not part:
            raise ValueError(f"empty port token in specification: {spec!r}")
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"invalid port range: {part!r}")
            start, end = int(bounds[0]), int(bounds[1])
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"port range out of bounds (1-65535): {part!r}")
            if (end - start + 1) > max_ports or len(ports) + (end - start + 1) > max_ports:
                # Check exact count after union if overlapping ranges exist,
                # but short-circuit huge spans (e.g. 1-65535) immediately.
                if (end - start + 1) > max_ports:
                    raise ValueError(
                        f"port range {part!r} exceeds maximum allowed ports ({max_ports})"
                    )
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"invalid port number: {part!r}")
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"port out of bounds (1-65535): {port}")
            ports.add(port)

        if len(ports) > max_ports:
            raise ValueError(f"port count ({len(ports)}) exceeds maximum allowed ({max_ports})")

    return sorted(ports)


def _check_forbidden_flag(arg: str) -> None:
    if arg in FORBIDDEN_FLAGS or arg.startswith("--script="):
        raise UnsupportedFlagError(
            f"flag {arg!r} is not supported in isolated worker nmap shim; "
            "only bounded TCP-connect (-sT) scans over SOCKS5 are permitted"
        )


def parse_args(
    argv: Sequence[str],
    *,
    max_ports: int = DEFAULT_MAX_PORTS,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    per_conn_timeout: float = DEFAULT_PER_CONN_TIMEOUT,
) -> NmapScanRequest:
    """Parse bounded nmap shim CLI arguments."""
    targets: list[str] = []
    port_spec: str | None = None
    concurrency = max_concurrency
    timeout = per_conn_timeout

    idx = 0
    args = list(argv)
    while idx < len(args):
        arg = args[idx]
        _check_forbidden_flag(arg)

        if arg in _IGNORED_NOOP_FLAGS:
            idx += 1
            continue

        if arg == "-p":
            if idx + 1 >= len(args):
                raise ValueError("-p requires a port specification")
            port_spec = args[idx + 1]
            idx += 2
            continue

        if arg.startswith("-p") and len(arg) > 2:
            port_spec = arg[2:]
            idx += 1
            continue

        if arg == "--max-concurrency":
            if idx + 1 >= len(args):
                raise ValueError("--max-concurrency requires an integer value")
            requested = int(args[idx + 1])
            if requested < 1:
                raise ValueError("--max-concurrency must be >= 1")
            concurrency = min(requested, max_concurrency)
            idx += 2
            continue

        if arg == "--timeout":
            if idx + 1 >= len(args):
                raise ValueError("--timeout requires a positive float value")
            requested_t = float(args[idx + 1])
            if requested_t <= 0:
                raise ValueError("--timeout must be > 0")
            timeout = min(requested_t, per_conn_timeout)
            idx += 2
            continue

        if arg.startswith("-"):
            raise UnsupportedFlagError(
                f"unsupported flag {arg!r}; only -sT, -p, and target host(s) are supported"
            )

        targets.append(arg)
        idx += 1

    if not targets:
        raise ValueError("at least one target host is required")

    ports = (
        tuple(parse_port_spec(port_spec, max_ports=max_ports))
        if port_spec is not None
        else DEFAULT_PORTS[:max_ports]
    )

    return NmapScanRequest(
        targets=tuple(targets),
        ports=ports,
        max_concurrency=concurrency,
        per_conn_timeout=timeout,
    )


def parse_socks5_proxy(proxy_url: str | None = None) -> Socks5ProxyConfig:
    """Parse ``ALL_PROXY`` (``socks5://`` or ``socks5h://``) into a config."""
    raw = (
        proxy_url
        if proxy_url is not None
        else (os.environ.get("ALL_PROXY") or os.environ.get("all_proxy") or "")
    ).strip()
    if not raw:
        raise ValueError("ALL_PROXY environment variable is required for SOCKS5 scanning")

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"socks5", "socks5h"}:
        raise ValueError(
            f"unsupported proxy scheme {parsed.scheme!r}; expected socks5:// or socks5h://"
        )
    if not parsed.hostname:
        raise ValueError(f"proxy URL missing hostname: {raw!r}")
    port = parsed.port or 1080
    return Socks5ProxyConfig(
        host=parsed.hostname,
        port=port,
        username=parsed.username,
        password=parsed.password,
    )


def _encode_socks5_address(target: str) -> bytes:
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        encoded = target.encode("idna")
        if not encoded or len(encoded) > 255:
            raise ValueError(f"invalid target hostname: {target!r}") from None
        return b"\x03" + bytes([len(encoded)]) + encoded

    if isinstance(addr, ipaddress.IPv4Address):
        return b"\x01" + addr.packed
    return b"\x04" + addr.packed


def _classify_socks5_reply(rep: int) -> tuple[PortState, str]:
    if rep == _SOCKS5_REP_SUCCEEDED:
        return PortState.OPEN, ""
    if rep == _SOCKS5_REP_CONN_REFUSED:
        return PortState.CLOSED, "connection refused"
    if rep == _SOCKS5_REP_RULESET_DENIED:
        return PortState.INCONCLUSIVE, _SOCKS5_REP_LABELS[rep]
    label = _SOCKS5_REP_LABELS.get(rep, f"SOCKS5 reply code 0x{rep:02x}")
    return PortState.INCONCLUSIVE, label


async def socks5_connect_probe(
    target: str,
    port: int,
    proxy: Socks5ProxyConfig,
    timeout: float,
) -> PortProbeResult:
    """Probe a single ``(target, port)`` via SOCKS5 CONNECT."""
    try:
        return await asyncio.wait_for(
            _socks5_handshake(target, port, proxy),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return PortProbeResult(
            target=target, port=port, state=PortState.INCONCLUSIVE, detail="timeout"
        )
    except (OSError, EOFError, ValueError) as exc:
        return PortProbeResult(
            target=target,
            port=port,
            state=PortState.INCONCLUSIVE,
            detail=f"proxy error: {exc}",
        )


async def _socks5_handshake(
    target: str,
    port: int,
    proxy: Socks5ProxyConfig,
) -> PortProbeResult:
    reader, writer = await asyncio.open_connection(proxy.host, proxy.port)
    try:
        use_auth = proxy.username is not None and proxy.password is not None
        methods = b"\x00\x02" if use_auth else b"\x00"
        writer.write(b"\x05" + bytes([len(methods)]) + methods)
        await writer.drain()

        greeting_resp = await reader.readexactly(2)
        if greeting_resp[0] != 0x05:
            return PortProbeResult(
                target=target,
                port=port,
                state=PortState.INCONCLUSIVE,
                detail="invalid SOCKS5 greeting response",
            )
        selected_method = greeting_resp[1]
        if selected_method == 0xFF:
            return PortProbeResult(
                target=target,
                port=port,
                state=PortState.INCONCLUSIVE,
                detail="SOCKS5 proxy rejected authentication methods",
            )
        if selected_method == 0x02:
            if not use_auth or proxy.username is None or proxy.password is None:
                return PortProbeResult(
                    target=target,
                    port=port,
                    state=PortState.INCONCLUSIVE,
                    detail="SOCKS5 proxy requires authentication",
                )
            u_bytes = proxy.username.encode("utf-8")
            p_bytes = proxy.password.encode("utf-8")
            writer.write(
                b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            )
            await writer.drain()
            auth_resp = await reader.readexactly(2)
            if auth_resp[1] != 0x00:
                return PortProbeResult(
                    target=target,
                    port=port,
                    state=PortState.INCONCLUSIVE,
                    detail="SOCKS5 authentication failed",
                )
        elif selected_method != 0x00:
            return PortProbeResult(
                target=target,
                port=port,
                state=PortState.INCONCLUSIVE,
                detail=f"unsupported SOCKS5 auth method 0x{selected_method:02x}",
            )

        addr_payload = _encode_socks5_address(target)
        connect_req = b"\x05\x01\x00" + addr_payload + struct.pack("!H", port)
        writer.write(connect_req)
        await writer.drain()

        header = await reader.readexactly(4)
        if header[0] != 0x05:
            return PortProbeResult(
                target=target,
                port=port,
                state=PortState.INCONCLUSIVE,
                detail="invalid SOCKS5 connect reply",
            )
        state, detail = _classify_socks5_reply(header[1])
        return PortProbeResult(target=target, port=port, state=state, detail=detail)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def scan_targets(
    request: NmapScanRequest,
    proxy: Socks5ProxyConfig,
    *,
    probe_fn: ProbeFn = socks5_connect_probe,
) -> list[PortProbeResult]:
    """Run bounded concurrent TCP-connect probes across all targets and ports."""
    effective_concurrency = min(max(1, request.max_concurrency), DEFAULT_MAX_CONCURRENCY)
    effective_timeout = min(request.per_conn_timeout, DEFAULT_PER_CONN_TIMEOUT)
    semaphore = asyncio.Semaphore(effective_concurrency)

    async def _bounded_probe(target: str, port: int) -> PortProbeResult:
        async with semaphore:
            return await probe_fn(target, port, proxy, effective_timeout)

    tasks = [
        _bounded_probe(target, port)
        for target in request.targets
        for port in request.ports
    ]
    return list(await asyncio.gather(*tasks))


def format_report(results: Sequence[PortProbeResult]) -> str:
    """Format scan results into a concise nmap-style report."""
    lines = ["PORT      STATE         TARGET                DETAIL"]
    for item in results:
        port_col = f"{item.port}/tcp"
        lines.append(
            f"{port_col:<9} {item.state.value:<13} {item.target:<21} {item.detail}".rstrip()
        )
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    *,
    proxy_url: str | None = None,
    probe_fn: ProbeFn = socks5_connect_probe,
) -> int:
    """CLI entrypoint for the isolated worker nmap shim."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        request = parse_args(args)
        proxy = parse_socks5_proxy(proxy_url)
    except (UnsupportedFlagError, ValueError) as exc:
        print(f"nmap-shim error: {exc}", file=sys.stderr)
        return 2

    results = asyncio.run(scan_targets(request, proxy, probe_fn=probe_fn))
    print(format_report(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
