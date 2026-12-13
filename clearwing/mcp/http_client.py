"""SSRF-hardened remote MCP client for Streamable HTTP (2025-11-25) and legacy SSE (2024-11-05)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from collections.abc import Mapping
from ipaddress import IPv4Network, IPv6Network
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from clearwing.safety.intercept.pinned_dialer import (
    IPNetwork,
    PinnedDialer,
    PinnedResolution,
    ResolverFn,
    TargetBlockedError,
)

STREAMABLE_HTTP_PROTOCOL_VERSION: str = "2025-11-25"
LEGACY_SSE_PROTOCOL_VERSION: str = "2024-11-05"
DEFAULT_MAX_RESPONSE_BYTES: int = 8 * 1024 * 1024
MAX_REDIRECTS: int = 5

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

_LOOPBACK_CIDRS: tuple[IPNetwork, ...] = (
    IPv4Network("127.0.0.0/8"),
    IPv6Network("::1/128"),
)

_BASE_MCP_NEVER_CIDRS: tuple[IPNetwork, ...] = (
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
    # IPv4-mapped IPv6
    IPv6Network("::ffff:0:0/96"),
    # NAT64 well-known prefix (RFC 6052) and local-use prefix (RFC 8215)
    IPv6Network("64:ff9b::/96"),
    IPv6Network("64:ff9b:1::/48"),
)

_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class MCPSSRFError(RuntimeError):
    """Raised when a remote MCP URL or redirect violates SSRF protections."""


class MCPResponseTooLargeError(RuntimeError):
    """Raised when a remote MCP response exceeds the configured byte limit."""


def _allow_local_from_env() -> bool:
    return os.environ.get("CLEARWING_MCP_ALLOW_LOCAL", "").strip().lower() in {"1", "true", "yes"}


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _extract_origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise MCPSSRFError(f"Unsupported MCP URL scheme {scheme!r} in {url!r}")
    if not parsed.hostname:
        raise MCPSSRFError(f"Missing host in MCP URL {url!r}")
    try:
        port = parsed.port if parsed.port is not None else _default_port(scheme)
    except ValueError as exc:
        raise MCPSSRFError(f"Invalid port in MCP URL {url!r}: {exc}") from exc
    host = parsed.hostname.strip().lower().rstrip(".")
    return scheme, host, port


def validate_mcp_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Validate HTTP headers for remote MCP requests, rejecting CR/LF injection."""
    validated: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ValueError("MCP header names and values must be strings")
        if any(ch in raw_name for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"CR/LF or NUL character forbidden in header name: {raw_name!r}")
        if any(ch in raw_value for ch in ("\r", "\n", "\x00")):
            raise ValueError(
                f"CR/LF or NUL character forbidden in header value for {raw_name!r}"
            )
        if not _HEADER_NAME_RE.match(raw_name):
            raise ValueError(f"Invalid HTTP header name: {raw_name!r}")
        validated[raw_name] = raw_value
    return validated


def check_mcp_ssrf(
    url: str,
    *,
    allow_local: bool | None = None,
    resolver: ResolverFn | None = None,
) -> PinnedResolution:
    """Validate and DNS-pin a remote MCP URL against SSRF rules.

    Blocks loopback (unless ``allow_local=True`` or ``CLEARWING_MCP_ALLOW_LOCAL=1``),
    link-local, unspecified, multicast, cloud metadata, IPv4-mapped IPv6,
    NAT64 ``64:ff9b::/96``, and RFC 8215 ``64:ff9b:1::/48``, while intentionally
    permitting RFC 1918 LAN servers.
    """
    _, host, port = _extract_origin(url)
    effective_allow_local = _allow_local_from_env() if allow_local is None else allow_local

    never_cidrs: tuple[IPNetwork, ...] = (
        _BASE_MCP_NEVER_CIDRS
        if effective_allow_local
        else _LOOPBACK_CIDRS + _BASE_MCP_NEVER_CIDRS
    )
    dialer = PinnedDialer(never_cidrs=never_cidrs)
    try:
        return dialer.resolve_and_check(
            host,
            port,
            allow_private=True,
            resolver=resolver,
        )
    except TargetBlockedError as exc:
        raise MCPSSRFError(str(exc)) from exc


def check_same_origin_redirect(prev_url: str, next_url: str) -> None:
    """Refuse cross-origin redirects to prevent Bearer token exfiltration."""
    prev_origin = _extract_origin(prev_url)
    next_origin = _extract_origin(next_url)
    if prev_origin != next_origin:
        raise MCPSSRFError(
            f"Refused cross-origin redirect from {prev_origin[0]}://{prev_origin[1]}:{prev_origin[2]} "
            f"to {next_origin[0]}://{next_origin[1]}:{next_origin[2]}"
        )


def parse_sse_events(raw_text: str) -> list[dict[str, str]]:
    """Parse raw ``text/event-stream`` text into a list of ``{event, data, id}`` dicts."""
    events: list[dict[str, str]] = []
    event_type = "message"
    event_id = ""
    data_lines: list[str] = []

    def _flush() -> None:
        nonlocal event_type, event_id, data_lines
        if data_lines:
            events.append(
                {
                    "event": event_type,
                    "data": "\n".join(data_lines),
                    "id": event_id,
                }
            )
        event_type = "message"
        event_id = ""
        data_lines = []

    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_type = value
        elif field == "data":
            data_lines.append(value)
        elif field == "id":
            event_id = value

    _flush()
    return events


def _extract_jsonrpc_from_sse(raw_text: str, req_id: int | None) -> dict[str, Any]:
    events = parse_sse_events(raw_text)
    last_obj: dict[str, Any] | None = None
    for event in events:
        data = event.get("data", "").strip()
        if not data:
            continue
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        last_obj = parsed
        if req_id is not None and parsed.get("id") == req_id:
            return parsed
    if last_obj is not None:
        return last_obj
    raise RuntimeError("No JSON-RPC payload found in text/event-stream response")


class _PinnedResolver(AbstractResolver):
    """aiohttp resolver that always returns the SSRF-checked pinned IP."""

    def __init__(self, pinned_ip: str) -> None:
        self._pinned_ip = pinned_ip

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_INET,
    ) -> list[ResolveResult]:
        addr = ipaddress.ip_address(self._pinned_ip)
        addr_family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        return [
            {
                "hostname": host,
                "host": self._pinned_ip,
                "port": port,
                "family": addr_family,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            }
        ]

    async def close(self) -> None:
        return None


class RemoteMCPClient:
    """SSRF-hardened remote MCP client supporting Streamable HTTP and legacy SSE.

    Enforces dial-time DNS pinning via ``check_mcp_ssrf``, disables proxy
    environment variables (``trust_env=False`` and ``proxy=None``), refuses
    cross-origin redirects, validates headers against CR/LF injection, and
    caps response bodies at ``max_response_bytes`` (default 8 MiB).
    """

    def __init__(
        self,
        url: str,
        *,
        transport: Literal["http", "sse"] = "http",
        headers: Mapping[str, str] = {},  # noqa: B006
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        timeout: float = 30.0,
        allow_local: bool | None = None,
        resolver: ResolverFn | None = None,
    ) -> None:
        if transport not in {"http", "sse"}:
            raise ValueError(f"Unsupported MCP transport {transport!r}; expected 'http' or 'sse'")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        _extract_origin(url)
        self.url: str = url
        self.transport: Literal["http", "sse"] = transport
        self.headers: dict[str, str] = validate_mcp_headers(headers)
        self.max_response_bytes: int = max_response_bytes
        self.timeout: float = timeout
        self.allow_local: bool | None = allow_local
        self._resolver: ResolverFn | None = resolver
        self._session_id: str | None = None
        self._sse_post_url: str | None = None
        self._req_id: int = 0

    @property
    def protocol_version(self) -> str:
        """Return the MCP protocol version negotiated by this transport."""
        if self.transport == "sse":
            return LEGACY_SSE_PROTOCOL_VERSION
        return STREAMABLE_HTTP_PROTOCOL_VERSION

    @property
    def session_id(self) -> str | None:
        """Return the ``Mcp-Session-Id`` assigned by a Streamable HTTP server."""
        return self._session_id

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    async def _read_bounded(self, resp: aiohttp.ClientResponse) -> bytes:
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.content.iter_chunked(65536):
            total += len(chunk)
            if total > self.max_response_bytes:
                raise MCPResponseTooLargeError(
                    f"Remote MCP response exceeded {self.max_response_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)

    async def _request_pinned(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None = None,
    ) -> tuple[int, Mapping[str, str], bytes]:
        current_url = url
        current_method = method
        current_body = body

        for _ in range(MAX_REDIRECTS + 1):
            resolution = check_mcp_ssrf(
                current_url,
                allow_local=self.allow_local,
                resolver=self._resolver,
            )
            connector = aiohttp.TCPConnector(resolver=_PinnedResolver(resolution.pinned_ip))
            client_timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(
                connector=connector,
                timeout=client_timeout,
                trust_env=False,
            ) as session:
                async with session.request(
                    current_method,
                    current_url,
                    headers=headers,
                    data=current_body,
                    proxy=None,
                    allow_redirects=False,
                ) as resp:
                    if resp.status in _REDIRECT_STATUSES:
                        location = resp.headers.get("Location")
                        if not location:
                            raise MCPSSRFError(
                                f"Redirect status {resp.status} missing Location header"
                            )
                        next_url = urljoin(current_url, location)
                        check_same_origin_redirect(current_url, next_url)
                        current_url = next_url
                        if resp.status == 303:
                            current_method = "GET"
                            current_body = None
                        continue

                    raw_body = await self._read_bounded(resp)
                    return resp.status, dict(resp.headers), raw_body

        raise MCPSSRFError(f"Too many redirects (exceeded {MAX_REDIRECTS})")

    async def _discover_sse_endpoint(self) -> str:
        if self._sse_post_url is not None:
            return self._sse_post_url

        req_headers = {
            **self.headers,
            "Accept": "text/event-stream",
        }
        status, _, raw_body = await self._request_pinned("GET", self.url, headers=req_headers)
        if status >= 400:
            raise RuntimeError(f"Legacy SSE handshake failed with HTTP {status}")

        events = parse_sse_events(raw_body.decode("utf-8", errors="replace"))
        for event in events:
            if event.get("event") == "endpoint" and event.get("data", "").strip():
                endpoint = urljoin(self.url, event["data"].strip())
                check_same_origin_redirect(self.url, endpoint)
                check_mcp_ssrf(
                    endpoint,
                    allow_local=self.allow_local,
                    resolver=self._resolver,
                )
                self._sse_post_url = endpoint
                return endpoint

        raise RuntimeError("Legacy SSE server did not advertise an 'endpoint' event")

    async def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a JSON-RPC 2.0 request and return the ``result`` object."""
        req_id = self._next_id()
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params or {},
            },
            separators=(",", ":"),
        ).encode("utf-8")

        if self.transport == "sse":
            target_url = await self._discover_sse_endpoint()
            req_headers = {
                **self.headers,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
        else:
            target_url = self.url
            req_headers = {
                **self.headers,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": STREAMABLE_HTTP_PROTOCOL_VERSION,
            }
            if self._session_id:
                req_headers["Mcp-Session-Id"] = self._session_id

        status, resp_headers, raw_body = await self._request_pinned(
            "POST",
            target_url,
            headers=req_headers,
            body=payload,
        )
        if status >= 400:
            raise RuntimeError(f"Remote MCP request {method!r} failed with HTTP {status}")

        lower_headers = {k.lower(): v for k, v in resp_headers.items()}
        if "mcp-session-id" in lower_headers:
            self._session_id = lower_headers["mcp-session-id"]

        content_type = lower_headers.get("content-type", "").lower()
        body_text = raw_body.decode("utf-8")

        if "text/event-stream" in content_type:
            parsed = _extract_jsonrpc_from_sse(body_text, req_id)
        else:
            parsed_raw = json.loads(body_text)
            if not isinstance(parsed_raw, dict):
                raise RuntimeError("Remote MCP server returned non-object JSON-RPC payload")
            parsed = parsed_raw

        if "error" in parsed:
            raise RuntimeError(f"Remote MCP error: {parsed['error']}")

        result = parsed.get("result", {})
        if isinstance(result, dict):
            return result
        return {"value": result}

    async def initialize(self) -> dict[str, Any]:
        """Perform the MCP ``initialize`` handshake."""
        return await self.call(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "clearwing-client", "version": "1.0.0"},
            },
        )

    async def list_tools(self) -> list[dict[str, Any]]:
        """Return the list of tools advertised by the remote MCP server."""
        result = await self.call("tools/list")
        tools = result.get("tools", [])
        if not isinstance(tools, list):
            return []
        return [item for item in tools if isinstance(item, dict)]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Invoke a named tool on the remote MCP server."""
        return await self.call("tools/call", {"name": name, "arguments": arguments})


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "LEGACY_SSE_PROTOCOL_VERSION",
    "MAX_REDIRECTS",
    "MCPResponseTooLargeError",
    "MCPSSRFError",
    "RemoteMCPClient",
    "STREAMABLE_HTTP_PROTOCOL_VERSION",
    "check_mcp_ssrf",
    "check_same_origin_redirect",
    "parse_sse_events",
    "validate_mcp_headers",
]
