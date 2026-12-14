"""Born-confined RoE policy compiler with fail-closed disjointness proofs and TOCTOU admission."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

SENSITIVE_TLDS: frozenset[str] = frozenset({"gov", "mil", "edu", "int"})
CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.azure.com",
        "100.100.100.200",
    }
)


class RoEPolicyError(ValueError):
    """Raised when RoE scope fails disjointness or safety validation."""


@dataclass(frozen=True)
class RoESpec:
    """Machine-enforced Rules of Engagement scope specification."""

    in_scope: tuple[str, ...] = ()
    out_of_scope: tuple[str, ...] = ()
    forbidden_destinations: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (80, 443)
    approval_hash: str = ""
    run_as_uid: int = 1000
    run_as_gid: int = 1000


@dataclass(frozen=True)
class CompiledSandboxPolicy:
    """Deterministic, content-addressed sandbox policy compiled at birth."""

    sandbox_name: str
    binding_digest: str
    canonical_roe_hash: str
    approval_hash: str
    workspace_path: str
    allowed_domains: frozenset[str] = field(default_factory=frozenset)
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    allowed_ports: tuple[int, ...] = (80, 443)
    run_as_uid: int = 1000
    run_as_gid: int = 1000

    def verify_admission(
        self,
        *,
        observed_binding_digest: str,
        observed_roe_hash: str,
        observed_uid: int,
        observed_gid: int,
    ) -> None:
        """Fail-closed TOCTOU admission check before executing any operation."""
        if observed_binding_digest != self.binding_digest:
            raise RoEPolicyError("Sandbox admission rejected: binding_digest mismatch (TOCTOU)")
        if observed_roe_hash != self.canonical_roe_hash:
            raise RoEPolicyError("Sandbox admission rejected: RoE hash drifted since provisioning")
        if observed_uid != self.run_as_uid or observed_gid != self.run_as_gid:
            raise RoEPolicyError(
                f"Sandbox admission rejected: workload UID:GID {observed_uid}:{observed_gid} "
                f"!= expected {self.run_as_uid}:{self.run_as_gid}"
            )


def _normalize_entry(raw: str) -> str:
    return raw.strip().lower().rstrip(".")


def _parse_network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def _domains_overlap(a: str, b: str) -> bool:
    """Return True if two domain/wildcard patterns can match a common hostname."""
    if a == b:
        return True
    if a.startswith("*."):
        suffix = a[2:]
        return b == suffix or b.endswith("." + suffix) or (b.startswith("*.") and b[2:].endswith(suffix))
    if b.startswith("*."):
        suffix = b[2:]
        return a == suffix or a.endswith("." + suffix)
    return False


def _validate_wildcard(entry: str) -> None:
    if "*" in entry:
        if not entry.startswith("*.") or "*" in entry[2:]:
            raise RoEPolicyError(f"Non-leading or malformed wildcard rejected fail-closed: {entry!r}")


def _check_sensitive_tld(entry: str) -> None:
    bare = entry[2:] if entry.startswith("*.") else entry
    if "." in bare:
        tld = bare.rsplit(".", 1)[-1]
        if tld in SENSITIVE_TLDS:
            raise RoEPolicyError(f"Sensitive TLD '.{tld}' forbidden in RoE in_scope: {entry!r}")


def compile_roe_policy(roe: RoESpec, workspace_path: str | Path) -> CompiledSandboxPolicy:
    """Compile RoE into a born-confined sandbox policy with fail-closed disjointness proof."""
    if roe.run_as_uid <= 0 or roe.run_as_gid <= 0:
        raise RoEPolicyError("Mandatory non-root numeric UID/GID required for sandbox admission")

    in_entries = [_normalize_entry(x) for x in roe.in_scope if x.strip()]
    deny_entries = [
        _normalize_entry(x)
        for x in (*roe.out_of_scope, *roe.forbidden_destinations, *CLOUD_METADATA_HOSTS)
        if x.strip()
    ]

    if not in_entries:
        raise RoEPolicyError("RoE in_scope must contain at least one authorized target")

    allowed_domains: set[str] = set()
    allowed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    deny_nets = [net for d in deny_entries if (net := _parse_network(d)) is not None]
    deny_domains = [d for d in deny_entries if _parse_network(d) is None]

    for entry in in_entries:
        _validate_wildcard(entry)
        net = _parse_network(entry)
        if net is not None:
            for dnet in deny_nets:
                if net.version == dnet.version and net.overlaps(dnet):
                    raise RoEPolicyError(
                        f"RoE disjointness violation: in_scope {entry!r} overlaps denied {dnet}"
                    )
            allowed_cidrs.append(net)
        else:
            _check_sensitive_tld(entry)
            for ddom in deny_domains:
                if _domains_overlap(entry, ddom):
                    raise RoEPolicyError(
                        f"RoE disjointness violation: in_scope {entry!r} overlaps denied {ddom!r}"
                    )
            allowed_domains.add(entry)

    canonical_payload = json.dumps(
        {
            "in_scope": sorted(in_entries),
            "out_of_scope": sorted(_normalize_entry(x) for x in roe.out_of_scope if x.strip()),
            "forbidden": sorted(_normalize_entry(x) for x in roe.forbidden_destinations if x.strip()),
            "allowed_ports": sorted(set(roe.allowed_ports)),
            "uid": roe.run_as_uid,
            "gid": roe.run_as_gid,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    canonical_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    ws_str = str(Path(workspace_path).resolve())
    binding_digest = hashlib.sha256(
        f"{ws_str}|{canonical_hash}|{roe.approval_hash}".encode()
    ).hexdigest()
    sandbox_name = f"cw-{binding_digest[:16]}"

    return CompiledSandboxPolicy(
        sandbox_name=sandbox_name,
        binding_digest=binding_digest,
        canonical_roe_hash=canonical_hash,
        approval_hash=roe.approval_hash,
        workspace_path=ws_str,
        allowed_domains=frozenset(allowed_domains),
        allowed_cidrs=tuple(allowed_cidrs),
        allowed_ports=tuple(sorted(set(roe.allowed_ports))),
        run_as_uid=roe.run_as_uid,
        run_as_gid=roe.run_as_gid,
    )
