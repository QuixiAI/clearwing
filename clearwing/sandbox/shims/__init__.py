"""Proxy-aware security tool shims installed inside isolated sandbox workers."""

from __future__ import annotations

from .nmap_shim import (
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_PORTS,
    DEFAULT_PER_CONN_TIMEOUT,
    FORBIDDEN_FLAGS,
    NmapScanRequest,
    PortProbeResult,
    PortState,
    UnsupportedFlagError,
    format_report,
    parse_args,
    parse_port_spec,
    parse_socks5_proxy,
    scan_targets,
    socks5_connect_probe,
)
from .nmap_shim import (
    main as nmap_main,
)

__all__ = [
    "DEFAULT_MAX_CONCURRENCY",
    "DEFAULT_MAX_PORTS",
    "DEFAULT_PER_CONN_TIMEOUT",
    "FORBIDDEN_FLAGS",
    "NmapScanRequest",
    "PortProbeResult",
    "PortState",
    "UnsupportedFlagError",
    "format_report",
    "nmap_main",
    "parse_args",
    "parse_port_spec",
    "parse_socks5_proxy",
    "scan_targets",
    "socks5_connect_probe",
]
