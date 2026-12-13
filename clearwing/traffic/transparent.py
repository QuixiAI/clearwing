"""Linux transparent TCP proxy helpers (SO_ORIGINAL_DST and loop guard)."""

from __future__ import annotations

import ipaddress
import socket
import struct
import sys
from collections.abc import Iterable

SOL_IP = 0
SO_ORIGINAL_DST = 80
_SOCKADDR_IN_LEN = 16


class TransparentProxyError(RuntimeError):
    """Raised when SO_ORIGINAL_DST cannot be resolved."""


def parse_original_dst(raw: bytes) -> tuple[str, int]:
    """Parse a 16-byte Linux sockaddr_in buffer into (ipv4_str, port)."""
    if len(raw) < _SOCKADDR_IN_LEN:
        raise TransparentProxyError(
            f"Invalid sockaddr_in buffer length: {len(raw)} < {_SOCKADDR_IN_LEN}"
        )
    family, port, ip_bytes = struct.unpack("!HH4s", raw[:8])
    # Linux stores sin_family in host byte order (AF_INET == 2), while port is network order.
    host_family = struct.unpack("=H", raw[:2])[0]
    if host_family != socket.AF_INET and family != socket.AF_INET:
        raise TransparentProxyError(f"Unsupported address family: {host_family}")
    return socket.inet_ntoa(ip_bytes), int(port)


def get_original_dst(sock: socket.socket) -> tuple[str, int]:
    """Query Linux SO_ORIGINAL_DST on an accepted transparent-proxy socket."""
    if not sys.platform.startswith("linux"):
        raise TransparentProxyError(
            f"SO_ORIGINAL_DST is only supported on Linux (current platform: {sys.platform})"
        )
    try:
        raw = sock.getsockopt(SOL_IP, SO_ORIGINAL_DST, _SOCKADDR_IN_LEN)
    except OSError as exc:
        raise TransparentProxyError(f"getsockopt(SO_ORIGINAL_DST) failed: {exc}") from exc
    return parse_original_dst(raw)


def _normalize_ip(host: str) -> str:
    cleaned = host.strip().lower().strip("[]")
    if cleaned == "localhost":
        return "127.0.0.1"
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return cleaned


def is_self_redirect(
    dst_host: str,
    dst_port: int,
    listen_addrs: Iterable[tuple[str, int]],
) -> bool:
    """Return True if (dst_host, dst_port) loops back into one of *listen_addrs*."""
    norm_dst = _normalize_ip(dst_host)
    for l_host, l_port in listen_addrs:
        if int(l_port) != int(dst_port):
            continue
        norm_listen = _normalize_ip(l_host)
        if norm_listen in {"0.0.0.0", "::"}:
            try:
                if ipaddress.ip_address(norm_dst).is_loopback:
                    return True
            except ValueError:
                pass
        if norm_dst == norm_listen:
            return True
    return False
