"""Never-dial CIDR builder combining default deny lists, Docker networks, and NAT64."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any

from clearwing.safety.intercept.pinned_dialer import (
    DEFAULT_NEVER_CIDRS,
    IPNetwork,
    expand_with_nat64,
)


def _gateway_to_host_network(raw_gateway: str) -> IPNetwork | None:
    cleaned = raw_gateway.strip()
    if not cleaned:
        return None
    try:
        addr: IPv4Address | IPv6Address = ipaddress.ip_interface(cleaned).ip
    except ValueError:
        return None
    if isinstance(addr, IPv4Address):
        return IPv4Network((addr, 32))
    return IPv6Network((addr, 128))


def _parse_network(raw_cidr: str) -> IPNetwork | None:
    cleaned = raw_cidr.strip()
    if not cleaned:
        return None
    try:
        return ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        return None


def _extract_ipam_configs(network: dict[str, Any]) -> list[dict[str, Any]]:
    ipam = network.get("IPAM") or network.get("ipam")
    if isinstance(ipam, dict):
        configs = ipam.get("Config") or ipam.get("config")
        if isinstance(configs, list):
            return [cfg for cfg in configs if isinstance(cfg, dict)]
        return []
    if "Subnet" in network or "Gateway" in network or "subnet" in network or "gateway" in network:
        return [network]
    return []


def build_never_cidrs(
    docker_networks: Sequence[dict[str, Any]] = (),
    extra_cidrs: Sequence[str] = (),
) -> tuple[IPv4Network | IPv6Network, ...]:
    """Build an expanded never-dial CIDR tuple including Docker IPAM and NAT64 ranges.

    Inspects Docker network IPAM ``Config`` entries for ``Subnet`` and ``Gateway``
    fields (converting gateways to ``/32`` or ``/128`` host networks), merges them
    with ``DEFAULT_NEVER_CIDRS`` and ``extra_cidrs``, and expands every IPv4 CIDR
    with its NAT64 ``64:ff9b::/96`` equivalent.
    """
    collected: list[IPNetwork] = list(DEFAULT_NEVER_CIDRS)

    for net_obj in docker_networks:
        if not isinstance(net_obj, dict):
            continue
        for cfg in _extract_ipam_configs(net_obj):
            raw_subnet = cfg.get("Subnet") or cfg.get("subnet")
            if isinstance(raw_subnet, str):
                subnet = _parse_network(raw_subnet)
                if subnet is not None:
                    collected.append(subnet)

            raw_gateway = cfg.get("Gateway") or cfg.get("gateway")
            if isinstance(raw_gateway, str):
                gw_net = _gateway_to_host_network(raw_gateway)
                if gw_net is not None:
                    collected.append(gw_net)

    for raw_extra in extra_cidrs:
        parsed = _parse_network(raw_extra)
        if parsed is None:
            raise ValueError(f"Invalid CIDR in extra_cidrs: {raw_extra!r}")
        collected.append(parsed)

    return expand_with_nat64(collected)


__all__ = [
    "DEFAULT_NEVER_CIDRS",
    "build_never_cidrs",
    "expand_with_nat64",
]
