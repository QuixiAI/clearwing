"""Lightweight asyncio HTTP/HTTPS recording MITM proxy."""

from __future__ import annotations

import asyncio
import ssl
import time
from collections.abc import Sequence
from urllib.parse import urlsplit

from clearwing.traffic.ca import LocalCA
from clearwing.traffic.governor import EgressGovernor, strip_pace_marker
from clearwing.traffic.replay import ReplayNonceRegistry
from clearwing.traffic.rewrite import RewriteEngine, RewriteMessage, RewriteTrace
from clearwing.traffic.store import TrafficStore

_HOP_BY_HOP: frozenset[str] = frozenset(
    {
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    }
)


async def _read_http_head(reader: asyncio.StreamReader) -> tuple[str, list[tuple[str, str]]] | None:
    raw = await reader.readuntil(b"\r\n\r\n")
    text = raw.decode("iso-8859-1")
    lines = text.split("\r\n")
    if not lines or not lines[0].strip():
        return None
    start_line = lines[0]
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if ":" in line:
            name, val = line.split(":", 1)
            headers.append((name.strip(), val.strip()))
    return start_line, headers


def _get_header(headers: Sequence[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    chunks: list[bytes] = []
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size_str = size_line.strip().split(b";", 1)[0]
        size = int(size_str, 16)
        if size == 0:
            # Drain trailing headers until empty line
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    break
            break
        data = await reader.readexactly(size)
        chunks.append(data)
        await reader.readexactly(2)  # CRLF
    return b"".join(chunks)


async def _read_http_body(
    reader: asyncio.StreamReader,
    headers: Sequence[tuple[str, str]],
    *,
    read_until_eof: bool = False,
) -> bytes:
    te = _get_header(headers, "transfer-encoding")
    if te and "chunked" in te.lower():
        return await _read_chunked_body(reader)
    cl = _get_header(headers, "content-length")
    if cl is not None:
        length = max(0, int(cl.strip()))
        return await reader.readexactly(length) if length > 0 else b""
    if read_until_eof:
        return await reader.read()
    return b""


def _build_http_request_bytes(
    method: str,
    path_query: str,
    host: str,
    port: int,
    scheme: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
) -> bytes:
    default_port = 443 if scheme == "https" else 80
    host_hdr = host if port == default_port else f"{host}:{port}"
    out_headers: list[tuple[str, str]] = []
    has_host = False
    for k, v in headers:
        lk = k.lower()
        if lk in _HOP_BY_HOP or lk == "content-length":
            continue
        if lk == "host":
            has_host = True
        out_headers.append((k, v))
    if not has_host:
        out_headers.insert(0, ("Host", host_hdr))
    out_headers.append(("Connection", "close"))
    if body or method.upper() in {"POST", "PUT", "PATCH"}:
        out_headers.append(("Content-Length", str(len(body))))

    head_lines = [f"{method} {path_query} HTTP/1.1"]
    head_lines.extend(f"{k}: {v}" for k, v in out_headers)
    return ("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1") + body


def _build_http_response_bytes(
    status: int,
    reason: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
) -> bytes:
    out_headers = [
        (k, v)
        for k, v in headers
        if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
    ]
    out_headers.append(("Content-Length", str(len(body))))
    out_headers.append(("Connection", "close"))
    head_lines = [f"HTTP/1.1 {status} {reason or 'OK'}"]
    head_lines.extend(f"{k}: {v}" for k, v in out_headers)
    return ("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1") + body


class RecordingProxy:
    """Standalone asyncio HTTP/HTTPS MITM recording proxy."""

    def __init__(
        self,
        store: TrafficStore,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        ca: LocalCA | None = None,
        rewrite_engine: RewriteEngine | None = None,
        replay_registry: ReplayNonceRegistry | None = None,
        governor: EgressGovernor | None = None,
        upstream_ssl_verify: bool = False,
    ) -> None:
        self._store = store
        self._host = host
        self._port = port
        self._ca = ca
        self._rewrite = rewrite_engine
        self._replay = replay_registry
        self._governor = governor
        self._upstream_ssl_verify = upstream_ssl_verify
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = 0

    @property
    def address(self) -> tuple[str, int]:
        return self._host, self._bound_port

    async def start(self) -> tuple[str, int]:
        """Start listening and return the bound (host, port)."""
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._host,
            port=self._port,
        )
        sock = self._server.sockets[0] if self._server.sockets else None
        if sock is not None:
            self._bound_port = int(sock.getsockname()[1])
        return self._host, self._bound_port

    async def stop(self) -> None:
        """Stop the proxy server."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if peer else ""
        try:
            head = await _read_http_head(reader)
            if head is None:
                return
            start_line, headers = head
            parts = start_line.split(" ", 2)
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            protocol = parts[2] if len(parts) > 2 else "HTTP/1.1"

            if method == "CONNECT":
                await self._handle_connect(reader, writer, target, client_ip)
                return

            body = await _read_http_body(reader, headers)
            await self._process_http_request(
                writer=writer,
                method=method,
                target=target,
                protocol=protocol,
                headers=headers,
                body=body,
                scheme="http",
                default_host=None,
                default_port=80,
                client_ip=client_ip,
            )
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        client_ip: str,
    ) -> None:
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = target, 443

        if self._ca is None:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        loop = asyncio.get_running_loop()
        server_ctx = self._ca.create_server_ssl_context(host)
        transport = writer.transport
        protocol_obj = transport.get_protocol()
        tls_transport = await loop.start_tls(
            transport,
            protocol_obj,
            server_ctx,
            server_side=True,
        )
        writer._transport = tls_transport  # type: ignore[attr-defined]

        head = await _read_http_head(reader)
        if head is None:
            return
        start_line, headers = head
        parts = start_line.split(" ", 2)
        if len(parts) < 2:
            return
        method, path_target = parts[0].upper(), parts[1]
        http_proto = parts[2] if len(parts) > 2 else "HTTP/1.1"
        body = await _read_http_body(reader, headers)

        await self._process_http_request(
            writer=writer,
            method=method,
            target=path_target,
            protocol=http_proto,
            headers=headers,
            body=body,
            scheme="https",
            default_host=host,
            default_port=port,
            client_ip=client_ip,
        )

    async def _process_http_request(
        self,
        *,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        protocol: str,
        headers: list[tuple[str, str]],
        body: bytes,
        scheme: str,
        default_host: str | None,
        default_port: int,
        client_ip: str,
    ) -> None:
        host, port, path_query, full_url = self._resolve_target(
            target, headers, scheme, default_host, default_port
        )
        cleaned_headers, nonce = ReplayNonceRegistry.strip_header(headers)
        is_replay = False
        if nonce is not None and self._replay is not None:
            is_replay = self._replay.consume(nonce)

        req_trace = RewriteTrace()
        msg = RewriteMessage(
            method=method,
            scheme=scheme,
            host=host,
            port=port,
            path_query=path_query,
            headers=cleaned_headers,
            body=body,
        )
        if self._rewrite is not None:
            msg, req_trace = self._rewrite.apply_request(msg)

        sem = None
        if self._governor is not None:
            sem = await self._governor.acquire(msg.host, headers=msg.headers)

        started = time.monotonic()
        try:
            upstream_headers = strip_pace_marker(msg.headers)
            status, reason, resp_headers, resp_body = await self._forward_upstream(
                method=msg.method,
                scheme=msg.scheme,
                host=msg.host,
                port=msg.port,
                path_query=msg.path_query,
                headers=upstream_headers,
                body=msg.body,
            )
            if self._governor is not None:
                self._governor.record_response_status(
                    msg.host,
                    msg.method,
                    status,
                    _get_header(resp_headers, "retry-after"),
                )
        finally:
            if sem is not None:
                sem.release()

        resp_trace = RewriteTrace()
        resp_msg = RewriteMessage(
            method=msg.method,
            scheme=msg.scheme,
            host=msg.host,
            port=msg.port,
            path_query=msg.path_query,
            headers=resp_headers,
            body=resp_body,
            status=status,
        )
        if self._rewrite is not None:
            resp_msg, resp_trace = self._rewrite.apply_response(resp_msg)

        duration_ms = (time.monotonic() - started) * 1000.0
        wire_resp = _build_http_response_bytes(
            resp_msg.status, reason, resp_msg.headers, resp_msg.body
        )
        writer.write(wire_resp)
        await writer.drain()

        ex_id = self._store.record_exchange(
            method=msg.method,
            url=full_url,
            request_headers=upstream_headers,
            request_body=msg.body,
            response_status=resp_msg.status,
            response_reason=reason,
            response_headers=resp_msg.headers,
            response_body=resp_msg.body,
            duration_ms=duration_ms,
            source="proxy",
            client_ip=client_ip,
            protocol=protocol,
            is_replay=is_replay,
        )
        if ex_id is not None:
            for entry in (*req_trace.entries, *resp_trace.entries):
                self._store.record_rewrite(
                    exchange_id=ex_id,
                    phase=entry.phase,
                    rule_id=entry.rule_id,
                    action_type=entry.action_type,
                    target=entry.target,
                    tainted=entry.tainted,
                    value_hmac=entry.value_hmac,
                    detail=entry.detail,
                )

    def _resolve_target(
        self,
        target: str,
        headers: Sequence[tuple[str, str]],
        scheme: str,
        default_host: str | None,
        default_port: int,
    ) -> tuple[str, int, str, str]:
        if target.startswith(("http://", "https://")):
            parsed = urlsplit(target)
            eff_scheme = parsed.scheme or scheme
            host = parsed.hostname or default_host or ""
            port = parsed.port or (443 if eff_scheme == "https" else 80)
            path_query = parsed.path or "/"
            if parsed.query:
                path_query = f"{path_query}?{parsed.query}"
            return host, port, path_query, target

        host_hdr = _get_header(headers, "host") or ""
        if default_host:
            host, port = default_host, default_port
        elif ":" in host_hdr:
            host, port_s = host_hdr.rsplit(":", 1)
            port = int(port_s)
        else:
            host = host_hdr
            port = default_port

        path_query = target if target.startswith("/") else f"/{target}"
        default_for_scheme = 443 if scheme == "https" else 80
        netloc = host if port == default_for_scheme else f"{host}:{port}"
        full_url = f"{scheme}://{netloc}{path_query}"
        return host, port, path_query, full_url

    async def _forward_upstream(
        self,
        *,
        method: str,
        scheme: str,
        host: str,
        port: int,
        path_query: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> tuple[int, str, list[tuple[str, str]], bytes]:
        ssl_ctx: ssl.SSLContext | None = None
        if scheme == "https":
            ssl_ctx = ssl.create_default_context()
            if not self._upstream_ssl_verify:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

        up_reader, up_writer = await asyncio.open_connection(
            host,
            port,
            ssl=ssl_ctx,
            server_hostname=host if ssl_ctx is not None else None,
        )
        try:
            wire_req = _build_http_request_bytes(
                method, path_query, host, port, scheme, headers, body
            )
            up_writer.write(wire_req)
            await up_writer.drain()

            resp_head = await _read_http_head(up_reader)
            if resp_head is None:
                return 502, "Bad Gateway", [], b""
            status_line, resp_headers = resp_head
            sparts = status_line.split(" ", 2)
            status = int(sparts[1]) if len(sparts) > 1 else 502
            reason = sparts[2] if len(sparts) > 2 else ""
            if method.upper() == "HEAD" or status in {204, 304}:
                resp_body = b""
            else:
                resp_body = await _read_http_body(up_reader, resp_headers, read_until_eof=True)
            return status, reason, resp_headers, resp_body
        finally:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except OSError:
                pass
