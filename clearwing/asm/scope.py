"""The engagement scope — the key that ties a surface together across runs.

A scope is just a named set of roots (domains / CIDRs / seed URLs) plus
exclusions. Its ``name`` is the engagement key used everywhere else (the
:class:`~clearwing.asm.assets.AssetStore` partition, the report directory, the
knowledge-graph namespace) — the ASM analog of a source-hunt ``repo_url``.

Scopes can be defined once in ``~/.clearwing/config.yaml`` under
``asm.scopes.<name>`` and referenced by name, or synthesized on the fly from a
single domain on the command line.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

_SCOPE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_-]{1,63}\.)+[A-Za-z]{2,}$")


class ScopeError(ValueError):
    """A scope definition is malformed or unsafe."""


def _normalize_target(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.hostname:
            return parsed.hostname.strip().lower().rstrip(".")
    cleaned = raw.lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _target_matches_rule(candidate: str, rule: str) -> bool:
    norm_rule = _normalize_target(rule)
    if not norm_rule:
        return False

    # CIDR match if rule is an IP network and candidate is an IP address
    if "/" in norm_rule:
        try:
            net = ipaddress.ip_network(norm_rule, strict=False)
            addr = ipaddress.ip_address(candidate)
            return addr.version == net.version and addr in net
        except ValueError:
            return False

    if candidate == norm_rule:
        return True
    if _DOMAIN_RE.fullmatch(norm_rule) and candidate.endswith("." + norm_rule):
        return True
    return False


@dataclass
class ScopeEntry:
    """An individual scope rule with explicit operator-approval tracking."""

    target: str
    approved_by_operator: bool = False
    reason: str = ""

    def __post_init__(self) -> None:
        self.target = self.target.strip()
        if not self.target:
            raise ScopeError("ScopeEntry target must be non-empty")


@dataclass
class Scope:
    """A named attack-surface engagement."""

    name: str
    domains: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    seed_urls: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)
    approved_by_operator: bool = False
    entries: list[ScopeEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not _SCOPE_NAME_RE.fullmatch(self.name):
            raise ScopeError(
                f"Invalid scope name {self.name!r}; use letters, digits, '.', '_' or '-'"
            )
        self.domains = [d.strip().lower() for d in self.domains if d.strip()]
        for domain in self.domains:
            if not _DOMAIN_RE.fullmatch(domain):
                raise ScopeError(f"Invalid domain in scope {self.name!r}: {domain!r}")

    def in_scope(self, name: str) -> bool:
        """Whether a discovered name belongs to this scope (and isn't excluded)."""
        candidate = name.strip().lower().rstrip(".")
        if any(candidate == ex or candidate.endswith("." + ex) for ex in self.exclusions):
            return False
        return any(candidate == root or candidate.endswith("." + root) for root in self.domains)

    def add_entry(
        self,
        target: str,
        *,
        approved_by_operator: bool = False,
        reason: str = "",
    ) -> ScopeEntry:
        """Append a :class:`ScopeEntry` rule to this scope."""
        entry = ScopeEntry(
            target=target,
            approved_by_operator=approved_by_operator,
            reason=reason,
        )
        self.entries.append(entry)
        return entry

    def is_egress_approved(self, target: str) -> bool:
        """Return True ONLY when ``target`` matches an ``approved_by_operator=True`` rule."""
        candidate = _normalize_target(target)
        if not candidate:
            return False
        if any(candidate == ex or candidate.endswith("." + ex) for ex in self.exclusions):
            return False

        for entry in self.entries:
            if entry.approved_by_operator and _target_matches_rule(candidate, entry.target):
                return True

        if self.approved_by_operator:
            if self.in_scope(candidate):
                return True
            if any(_target_matches_rule(candidate, cidr) for cidr in self.cidrs):
                return True
            if any(_target_matches_rule(candidate, seed) for seed in self.seed_urls):
                return True

        return False

    @classmethod
    def from_domain(cls, domain: str, name: str | None = None) -> Scope:
        """Build an ad-hoc single-domain scope (the `asm scan <domain>` path)."""
        domain = domain.strip().lower().rstrip(".")
        scope_name = name or domain.replace(".", "_")
        return cls(name=scope_name, domains=[domain])

    @classmethod
    def from_config(cls, name: str, config_section: dict[str, Any]) -> Scope:
        """Load a named scope from an ``asm.scopes`` mapping."""
        scopes = (config_section or {}).get("scopes") or {}
        raw = scopes.get(name)
        if raw is None:
            raise ScopeError(f"No scope named {name!r} configured under asm.scopes")
        parsed_entries: list[ScopeEntry] = []
        for item in raw.get("entries") or []:
            if isinstance(item, dict) and item.get("target"):
                parsed_entries.append(
                    ScopeEntry(
                        target=str(item["target"]),
                        approved_by_operator=bool(item.get("approved_by_operator", False)),
                        reason=str(item.get("reason", "")),
                    )
                )
        return cls(
            name=name,
            domains=list(raw.get("domains") or []),
            cidrs=list(raw.get("cidrs") or []),
            seed_urls=list(raw.get("seed_urls") or []),
            exclusions=[e.strip().lower() for e in (raw.get("exclusions") or [])],
            approved_by_operator=bool(raw.get("approved_by_operator", False)),
            entries=parsed_entries,
        )

    @classmethod
    def resolve(cls, target: str, config_section: dict[str, Any] | None = None) -> Scope:
        """Resolve a CLI target to a Scope: a configured name, else a bare domain."""
        section = config_section or {}
        if (section.get("scopes") or {}).get(target) is not None:
            return cls.from_config(target, section)
        if _DOMAIN_RE.fullmatch(target.strip().lower().rstrip(".")):
            return cls.from_domain(target)
        raise ScopeError(f"{target!r} is neither a configured asm scope nor a valid domain")


__all__ = ["Scope", "ScopeEntry", "ScopeError"]
