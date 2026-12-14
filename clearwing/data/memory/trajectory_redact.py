"""3-layer fail-closed session-stable trajectory redaction for RL/RSI corpus export."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]+?-----END [A-Z0-9 ]+-----")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|senha|contrase(?:na|ña)|пароль|api[_-]?key|secret|token)\s*[:=]\s*(['\"]?)([^\s'\"]{4,})\2"
)
_IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
# Require 4+ colon-separated hex groups so timestamps like 21:35:00 are never masked.
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b")
# Negative lookahead (?!\() avoids mangling dotted code calls like json.loads(
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|dev|app|internal|local|corp|lan|co|uk|de|jp)\b(?!\()"
)

_TIER_C_RESIDUAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem", _PEM_RE),
    ("jwt", _JWT_RE),
    ("aws_key", _AWS_KEY_RE),
    ("ipv4", _IPV4_RE),
)


@dataclass
class TrajectoryRedactor:
    """Session-stable ``<TYPE_n>`` masker preserving multi-step reasoning coherence."""

    known_terms: tuple[tuple[str, str], ...] = ()  # (raw_term, placeholder_type)
    _mapping: dict[tuple[str, str], str] = field(default_factory=dict)
    _counters: Counter[str] = field(default_factory=Counter)
    drop_counts: Counter[str] = field(default_factory=Counter)

    def _placeholder(self, kind: str, raw: str) -> str:
        key = (kind, raw)
        if key not in self._mapping:
            self._counters[kind] += 1
            self._mapping[key] = f"<{kind}_{self._counters[kind]}>"
        return self._mapping[key]

    def redact(self, text: str) -> str:
        """Layer 1: stateful session-stable placeholder replacement."""
        out = text
        # 1a. Known engagement terms longest-match-first
        for term, kind in sorted(self.known_terms, key=lambda kv: len(kv[0]), reverse=True):
            if term and term in out:
                out = out.replace(term, self._placeholder(kind, term))

        # 1b. High-signal secrets & network identifiers
        out = _PEM_RE.sub(lambda m: self._placeholder("CRED", m.group(0)), out)
        out = _JWT_RE.sub(lambda m: self._placeholder("CRED", m.group(0)), out)
        out = _AWS_KEY_RE.sub(lambda m: self._placeholder("CRED", m.group(0)), out)
        out = _KV_SECRET_RE.sub(
            lambda m: f"{m.group(1)}={self._placeholder('CRED', m.group(3))}", out
        )
        out = _IPV4_RE.sub(lambda m: self._placeholder("IP", m.group(0)), out)
        out = _IPV6_RE.sub(lambda m: self._placeholder("IP", m.group(0)), out)
        out = _DOMAIN_RE.sub(lambda m: self._placeholder("DOMAIN", m.group(0)), out)
        return out

    def scan_tier_c(self, redacted_text: str) -> list[str]:
        """Layer 2: fail-closed residual leak scanner recording drop tallies (never values)."""
        hits: list[str] = []
        for category, pattern in _TIER_C_RESIDUAL_PATTERNS:
            if pattern.search(redacted_text):
                hits.append(category)
                self.drop_counts[category] += 1
        return hits
