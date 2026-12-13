"""Per-task scoped HTTP/CONNECT and SOCKS5 egress proxy with DNS pinning and JSONL audit."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from urllib.parse import urlsplit

from clearwing.safety.intercept.pinned_dialer import (
    DEFAULT_NEVER_CIDRS,
    IPNetwork,
    PinnedDialer,
    PinnedResolution,
    ResolverFn,
    TargetBlockedError,
    expand_with_nat64,
    is_ip_denied,
)

_MAX_HEADER_BYTES = 64 * 1024
_RELAY_CHUNK_SIZE = 65536
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authorization",
        "connection",
        "keep-alive",
    }
)

_SOCKS5_VERSION = 0x05
_SOCKS5_NO_AUTH = 0x00
_SOCKS5_NO_ACCEPTABLE = 0xFF
_SOCKS5_CMD_CONNECT = 0x01
_SOCKS5_ATYP_IPV4 = 0x01
_SOCKS5_ATYP_DOMAIN = 0x03
_SOCKS5_ATYP_IPV6 = 0x04

_SOCKS5_REP_SUCCEEDED = 0x00
_SOCKS5_REP_GENERAL_FAILURE = 0x01
_SOCKS5_REP_NOT_ALLOWED = 0x02
_SOCKS5_REP_CONNECTION_REFUSED = 0x05
_SOCKS5_REP_CMD_NOT_SUPPORTED = 0x07
_SOCKS5_REP_ADDR_NOT_SUPPORTED = 0x08


@dataclass(frozen=True)
class EgressPolicy:
    """Per-task egress allowlist, never-dial CIDRs, and audit log destination."""

    task_id: str
    allowed_domains: frozenset[str] = frozenset()
    allowed_cidrs: tuple[IPv4Network | IPv6Network, ...] = ()
    never_cidrs: tuple[IPv4Network | IPv6Network, ...] = DEFAULT_NEVER_CIDRS
    audit_log_path: Path | None = None


class EgressAuditLogger:
    """Append-only JSONL audit logger with strict ``0o600`` file permissions."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_file()

    def _ensure_file(self) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        os.chmod(self.path, 0o600)

    def log(
        self,
        *,
        task_id: str,
        host: str,
        port: int,
        resolved_ip: str | None,
        protocol: str,
        decision: str,
        reason: str,
        bytes_transferred: int = 0,
    ) -> None:
        """Append one structured JSONL audit event."""
        row = {
            "task_id": task_id,
            "ts": datetime.now(timezone.utc).isoformat(),
            "host": host,
            "port": port,
            "resolved_ip": resolved_ip,
            "protocol": protocol,
            "decision": decision,
            "reason": reason,
            "bytes": bytes_transferred,
        }
        payload = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        os.chmod(self.path, 0o600)


def _normalize_host(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _domain_matches(host: str, patterns: frozenset[str]) -> bool:
    normalized = _normalize_host(host)
    for raw in patterns:
        pat = _normalize_host(raw)
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]
            if normalized.endswith(suffix) and len(normalized) > len(suffix):
                return True
        elif normalized == pat:
            return True
    return False


def _parse_connect_authority(authority: str) -> tuple[str, int] | None:
    text = authority.strip()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or end + 2 > len(text) or text[end + 1] != ":":
            return None
        host = text[1:end]
        port_str = text[end + 2 :]
    else:
        if ":" not in text:
            return None
        host, port_str = text.rsplit(":", 1)
    if not host or not port_str.isdigit():
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    return host, port


def _build_socks5_reply(rep: int, bind_host: str = "0.0.0.0", bind_port: int = 0) -> bytes:
    try:
        addr = ipaddress.ip_address(bind_host)
    except ValueError:
        addr = IPv4Address("0.0.0.0")
    if isinstance(addr, IPv4Address):
        atyp = _SOCKS5_ATYP_IPV4
        addr_bytes = addr.packed
    else:
        atyp = _SOCKS5_ATYP_IPV6
        addr_bytes = addr.packed
    return bytes([_SOCKS5_VERSION, rep, 0x00, atyp]) + addr_bytes + struct.pack("!H", bind_port)


async def _pipe_one_way(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> int:
    total = 0
    try:
        while True:
            chunk = await reader.read(_RELAY_CHUNK_SIZE)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
            total += len(chunk)
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        if writer.can_write_eof():
            with contextlib.suppress(OSError):
                writer.write_eof()
    return total


async def _relay_streams(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
) -> int:
    up_bytes, down_bytes = await asyncio.gather(
        _pipe_one_way(client_reader, upstream_writer),
        _pipe_one_way(upstream_reader, client_writer),
    )
    return up_bytes + down_bytes


async def _send_http_error(
    writer: asyncio.StreamWriter,
    status: int,
    reason_phrase: str,
    body: str,
) -> None:
    encoded = body.encode("utf-8")
    response = (
        f"HTTP/1.1 {status} {reason_phrase}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(encoded)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + encoded
    writer.write(response)
    with contextlib.suppress(OSError, ConnectionError):
        await writer.drain()


class ScopedEgressProxy:
    """Async HTTP/CONNECT and SOCKS5 egress proxy enforcing per-task EgressPolicy."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        dialer: PinnedDialer | None = None,
        resolver: ResolverFn | None = None,
        allow_private: bool = False,
        connect_timeout: float = 10.0,
    ) -> None:
        self.policy = policy
        self._never_cidrs: tuple[IPNetwork, ...] = expand_with_nat64(policy.never_cidrs)
        self._dialer = dialer if dialer is not None else PinnedDialer(never_cidrs=self._never_cidrs)
        self._resolver = resolver
        self._allow_private = allow_private
        self._connect_timeout = connect_timeout
        self._audit = (
            EgressAuditLogger(policy.audit_log_path) if policy.audit_log_path is not None else None
        )
        self._http_server: asyncio.AbstractServer | None = None
        self._socks5_server: asyncio.AbstractServer | None = None
        self.http_address: tuple[str, int] | None = None
        self.socks5_address: tuple[str, int] | None = None

    def _audit_event(
        self,
        *,
        host: str,
        port: int,
        resolved_ip: str | None,
        protocol: str,
        decision: str,
        reason: str,
        bytes_transferred: int = 0,
    ) -> None:
        if self._audit is not None:
            self._audit.log(
                task_id=self.policy.task_id,
                host=host,
                port=port,
                resolved_ip=resolved_ip,
                protocol=protocol,
                decision=decision,
                reason=reason,
                bytes_transferred=bytes_transferred,
            )

    def _resolve_and_authorize(self, host: str, port: int) -> PinnedResolution:
        if not (1 <= port <= 65535):
            raise TargetBlockedError(f"Invalid destination port: {port}")
        normalized = _normalize_host(host)
        if not normalized:
            raise TargetBlockedError("Empty destination host")

        if not self.policy.allowed_domains and not self.policy.allowed_cidrs:
            raise TargetBlockedError("Egress policy has an empty allowlist")

        domain_allowed = _domain_matches(normalized, self.policy.allowed_domains)
        if domain_allowed:
            resolution = self._dialer.resolve_and_check(
                normalized,
                port,
                allowed_cidrs=(),
                allow_private=self._allow_private,
                resolver=self._resolver,
            )
        elif self.policy.allowed_cidrs:
            resolution = self._dialer.resolve_and_check(
                normalized,
                port,
                allowed_cidrs=self.policy.allowed_cidrs,
                allow_private=self._allow_private,
                resolver=self._resolver,
            )
        else:
            raise TargetBlockedError(f"Host {normalized!r} is not in allowed_domains")

        for ip_str in resolution.all_ips:
            denied, reason = is_ip_denied(
                ip_str,
                never_cidrs=self._never_cidrs,
                allow_private=self._allow_private,
            )
            if denied:
                raise TargetBlockedError(f"Blocked dial to {normalized!r}: {reason}")

        return resolution

    async def start_http(self, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        """Start the async HTTP/CONNECT proxy listener and return ``(host, port)``."""
        server = await asyncio.start_server(self._handle_http_client, host=host, port=port)
        self._http_server = server
        sock = server.sockets[0]
        sockname = sock.getsockname()
        self.http_address = (str(sockname[0]), int(sockname[1]))
        return self.http_address

    async def start_socks5(self, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        """Start the async SOCKS5 proxy listener and return ``(host, port)``."""
        server = await asyncio.start_server(self._handle_socks5_client, host=host, port=port)
        self._socks5_server = server
        sock = server.sockets[0]
        sockname = sock.getsockname()
        self.socks5_address = (str(sockname[0]), int(sockname[1]))
        return self.socks5_address

    async def stop(self) -> None:
        """Close all active proxy listeners cleanly."""
        for server in (self._http_server, self._socks5_server):
            if server is not None:
                server.close()
                await server.wait_closed()
        self._http_server = None
        self._socks5_server = None
        self.http_address = None
        self.socks5_address = None

    async def _read_http_head(self, reader: asyncio.StreamReader) -> bytes | None:
        buf = bytearray()
        while len(buf) < _MAX_HEADER_BYTES:
            line = await reader.readline()
            if not line:
                return None
            buf.extend(line)
            if buf.endswith(b"\r\n\r\n") or buf.endswith(b"\n\n"):
                return bytes(buf)
        return None

    async def _handle_http_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = await self._read_http_head(reader)
            if raw_head is None:
                return
            lines = raw_head.decode("iso-8859-1").splitlines()
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) != 3:
                await _send_http_error(writer, 400, "Bad Request", "Malformed HTTP request line")
                return
            method, target, version = parts
            headers = [line for line in lines[1:] if line]

            if method.upper() == "CONNECT":
                await self._handle_http_connect(target, reader, writer)
            else:
                await self._handle_http_forward(method, target, version, headers, reader, writer)
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await writer.wait_closed()

    async def _handle_http_connect(
        self,
        authority: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = _parse_connect_authority(authority)
        if parsed is None:
            await _send_http_error(client_writer, 400, "Bad Request", "Invalid CONNECT authority")
            return
        host, port = parsed

        try:
            resolution = self._resolve_and_authorize(host, port)
        except TargetBlockedError as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=None,
                protocol="http_connect",
                decision="deny",
                reason=str(exc),
            )
            await _send_http_error(client_writer, 403, "Forbidden", str(exc))
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(resolution.pinned_ip, port),
                timeout=self._connect_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="http_connect",
                decision="error",
                reason=f"upstream connect failed: {exc}",
            )
            await _send_http_error(client_writer, 502, "Bad Gateway", "Upstream connection failed")
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            total_bytes = await _relay_streams(client_reader, client_writer, up_reader, up_writer)
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="http_connect",
                decision="allow",
                reason="ok",
                bytes_transferred=total_bytes,
            )
        finally:
            up_writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await up_writer.wait_closed()

    async def _handle_http_forward(
        self,
        method: str,
        target: str,
        version: str,
        headers: list[str],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urlsplit(target)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            await _send_http_error(
                client_writer,
                400,
                "Bad Request",
                "Proxy requires an absolute http:// URI",
            )
            return
        host = parsed.hostname
        port = parsed.port or 80

        try:
            resolution = self._resolve_and_authorize(host, port)
        except TargetBlockedError as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=None,
                protocol="http",
                decision="deny",
                reason=str(exc),
            )
            await _send_http_error(client_writer, 403, "Forbidden", str(exc))
            return

        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path = f"{origin_path}?{parsed.query}"

        filtered_headers: list[str] = []
        has_host = False
        content_length = 0
        for line in headers:
            if ":" not in line:
                continue
            name, val = line.split(":", 1)
            lname = name.strip().lower()
            if lname in _HOP_BY_HOP_HEADERS:
                continue
            if lname == "host":
                has_host = True
            if lname == "content-length" and val.strip().isdigit():
                content_length = int(val.strip())
            filtered_headers.append(f"{name.strip()}: {val.strip()}")

        if not has_host:
            host_header = host if port == 80 else f"{host}:{port}"
            filtered_headers.insert(0, f"Host: {host_header}")
        filtered_headers.append("Connection: close")

        body = b""
        if content_length > 0:
            body = await client_reader.readexactly(content_length)

        request_bytes = (
            f"{method} {origin_path} {version}\r\n" + "\r\n".join(filtered_headers) + "\r\n\r\n"
        ).encode("iso-8859-1") + body

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(resolution.pinned_ip, port),
                timeout=self._connect_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="http",
                decision="error",
                reason=f"upstream connect failed: {exc}",
            )
            await _send_http_error(client_writer, 502, "Bad Gateway", "Upstream connection failed")
            return

        try:
            up_writer.write(request_bytes)
            await up_writer.drain()
            resp_bytes = await _pipe_one_way(up_reader, client_writer)
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="http",
                decision="allow",
                reason="ok",
                bytes_transferred=len(request_bytes) + resp_bytes,
            )
        finally:
            up_writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await up_writer.wait_closed()

    async def _read_socks5_address(
        self,
        reader: asyncio.StreamReader,
        atyp: int,
    ) -> tuple[str, int] | None:
        if atyp == _SOCKS5_ATYP_IPV4:
            raw = await reader.readexactly(4)
            host = socket.inet_ntop(socket.AF_INET, raw)
        elif atyp == _SOCKS5_ATYP_DOMAIN:
            (length,) = await reader.readexactly(1)
            raw_domain = await reader.readexactly(length)
            host = raw_domain.decode("utf-8", errors="strict")
        elif atyp == _SOCKS5_ATYP_IPV6:
            raw = await reader.readexactly(16)
            host = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            return None
        (port,) = struct.unpack("!H", await reader.readexactly(2))
        return host, int(port)

    async def _negotiate_socks5_auth(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        header = await reader.readexactly(2)
        ver, nmethods = header[0], header[1]
        if ver != _SOCKS5_VERSION or nmethods == 0:
            return False
        methods = await reader.readexactly(nmethods)
        if _SOCKS5_NO_AUTH not in methods:
            writer.write(bytes([_SOCKS5_VERSION, _SOCKS5_NO_ACCEPTABLE]))
            await writer.drain()
            return False
        writer.write(bytes([_SOCKS5_VERSION, _SOCKS5_NO_AUTH]))
        await writer.drain()
        return True

    async def _handle_socks5_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            if not await self._negotiate_socks5_auth(reader, writer):
                return

            req_hdr = await reader.readexactly(4)
            ver, cmd, _rsv, atyp = req_hdr[0], req_hdr[1], req_hdr[2], req_hdr[3]
            if ver != _SOCKS5_VERSION:
                return

            target = await self._read_socks5_address(reader, atyp)
            if target is None:
                writer.write(_build_socks5_reply(_SOCKS5_REP_ADDR_NOT_SUPPORTED))
                await writer.drain()
                return
            host, port = target

            if cmd != _SOCKS5_CMD_CONNECT:
                self._audit_event(
                    host=host,
                    port=port,
                    resolved_ip=None,
                    protocol="socks5",
                    decision="deny",
                    reason=f"unsupported SOCKS5 command 0x{cmd:02x}",
                )
                writer.write(_build_socks5_reply(_SOCKS5_REP_CMD_NOT_SUPPORTED))
                await writer.drain()
                return

            await self._execute_socks5_connect(host, port, reader, writer)
        except (asyncio.IncompleteReadError, UnicodeDecodeError, OSError, ConnectionError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await writer.wait_closed()

    async def _execute_socks5_connect(
        self,
        host: str,
        port: int,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            resolution = self._resolve_and_authorize(host, port)
        except TargetBlockedError as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=None,
                protocol="socks5",
                decision="deny",
                reason=str(exc),
            )
            client_writer.write(_build_socks5_reply(_SOCKS5_REP_NOT_ALLOWED))
            await client_writer.drain()
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(resolution.pinned_ip, port),
                timeout=self._connect_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="socks5",
                decision="error",
                reason=f"upstream connect failed: {exc}",
            )
            rep = (
                _SOCKS5_REP_CONNECTION_REFUSED
                if isinstance(exc, ConnectionRefusedError)
                else _SOCKS5_REP_GENERAL_FAILURE
            )
            client_writer.write(_build_socks5_reply(rep))
            await client_writer.drain()
            return

        try:
            sockname = up_writer.get_extra_info("sockname")
            bind_host = str(sockname[0]) if sockname else "0.0.0.0"
            bind_port = int(sockname[1]) if sockname else 0
            client_writer.write(_build_socks5_reply(_SOCKS5_REP_SUCCEEDED, bind_host, bind_port))
            await client_writer.drain()
            total_bytes = await _relay_streams(client_reader, client_writer, up_reader, up_writer)
            self._audit_event(
                host=host,
                port=port,
                resolved_ip=resolution.pinned_ip,
                protocol="socks5",
                decision="allow",
                reason="ok",
                bytes_transferred=total_bytes,
            )
        finally:
            up_writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await up_writer.wait_closed()


__all__ = [
    "EgressAuditLogger",
    "EgressPolicy",
    "IPv4Address",
    "IPv6Address",
    "ScopedEgressProxy",
]
