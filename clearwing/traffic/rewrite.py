"""Declarative two-phase HTTP rewrite engine with taint-tracked audit traces."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum

FORBIDDEN_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
    }
)


def is_forbidden_header(name: str) -> bool:
    """Return True if *name* is a hop-by-hop or framing header that cannot be mutated."""
    lowered = name.strip().lower()
    return lowered in FORBIDDEN_HEADERS or lowered.startswith("proxy-")


class RewriteActionType(str, Enum):
    """Supported declarative rewrite actions."""

    SET_METHOD = "set_method"
    SET_PATH_QUERY = "set_path_query"
    DELETE_HEADER = "delete_header"
    SET_HEADER = "set_header"
    REPLACE_HEADER = "replace_header"
    SET_BODY = "set_body"
    REPLACE_BODY = "replace_body"
    SET_STATUS = "set_status"


@dataclass(frozen=True)
class RewriteAction:
    """A single mutation step within a RewriteRule."""

    action_type: RewriteActionType | str
    target: str = ""
    value: str = ""
    replacement: str = ""
    sensitive: bool = False

    def normalized_type(self) -> RewriteActionType:
        if isinstance(self.action_type, RewriteActionType):
            return self.action_type
        return RewriteActionType(self.action_type)


@dataclass(frozen=True)
class RewriteRule:
    """Priority-ordered declarative rule for request or response phase."""

    rule_id: str
    phase: str  # "request" or "response"
    actions: tuple[RewriteAction, ...]
    priority: int = 100
    enabled: bool = True
    host_pattern: str | None = None
    path_pattern: str | None = None
    method: str | None = None
    status_code: int | None = None


@dataclass(frozen=True)
class RewriteTraceEntry:
    """Audit record for a single rewrite action application."""

    rule_id: str
    phase: str
    action_type: str
    target: str
    applied: bool
    tainted: bool
    value_hmac: str | None = None
    detail: str = ""


@dataclass
class RewriteTrace:
    """Container for ordered RewriteTraceEntry audit records."""

    entries: list[RewriteTraceEntry] = field(default_factory=list)


@dataclass
class RewriteMessage:
    """Mutable HTTP request/response view passed through RewriteEngine."""

    method: str = "GET"
    scheme: str = "http"
    host: str = ""
    port: int = 80
    path_query: str = "/"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    status: int = 200

    def clone(self) -> RewriteMessage:
        return RewriteMessage(
            method=self.method,
            scheme=self.scheme,
            host=self.host,
            port=self.port,
            path_query=self.path_query,
            headers=list(self.headers),
            body=self.body,
            status=self.status,
        )


def _field_key(action_type: RewriteActionType, target: str) -> str:
    if action_type in {
        RewriteActionType.DELETE_HEADER,
        RewriteActionType.SET_HEADER,
        RewriteActionType.REPLACE_HEADER,
    }:
        return f"header:{target.strip().lower()}"
    if action_type in {RewriteActionType.SET_BODY, RewriteActionType.REPLACE_BODY}:
        return "body"
    if action_type == RewriteActionType.SET_PATH_QUERY:
        return "path_query"
    if action_type == RewriteActionType.SET_METHOD:
        return "method"
    return "status"


def _is_safe_path_query(path_query: str) -> bool:
    if not path_query or not path_query.startswith("/"):
        return False
    if path_query.startswith("//"):
        return False
    if "\r" in path_query or "\n" in path_query:
        return False
    return True


class RewriteEngine:
    """Two-phase, priority-ordered, fail-open HTTP rewrite engine."""

    def __init__(
        self,
        rules: Sequence[RewriteRule] = (),
        *,
        hmac_key: bytes | None = None,
    ) -> None:
        self._rules: list[RewriteRule] = sorted(
            rules, key=lambda r: (r.priority, r.rule_id)
        )
        self._hmac_key = hmac_key if hmac_key is not None else secrets.token_bytes(32)

    @property
    def rules(self) -> tuple[RewriteRule, ...]:
        return tuple(self._rules)

    def _compute_hmac(self, payload: bytes | str) -> str:
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        return hmac.new(self._hmac_key, raw, hashlib.sha256).hexdigest()

    def apply_request(self, msg: RewriteMessage) -> tuple[RewriteMessage, RewriteTrace]:
        """Apply all matching request-phase rules in priority order."""
        return self._apply_phase("request", msg)

    def apply_response(self, msg: RewriteMessage) -> tuple[RewriteMessage, RewriteTrace]:
        """Apply all matching response-phase rules in priority order."""
        return self._apply_phase("response", msg)

    def _apply_phase(
        self, phase: str, msg: RewriteMessage
    ) -> tuple[RewriteMessage, RewriteTrace]:
        out = msg.clone()
        orig_scheme, orig_host, orig_port = out.scheme, out.host, out.port
        trace = RewriteTrace()
        tainted_fields: set[str] = set()

        for rule in self._rules:
            if not rule.enabled or rule.phase != phase:
                continue
            if not self._matches_rule(rule, out, phase):
                continue
            for action in rule.actions:
                entry = self._execute_action(rule, phase, action, out, tainted_fields)
                trace.entries.append(entry)

        # Invariant: scheme, host, and port can never be mutated by rewrite rules.
        out.scheme = orig_scheme
        out.host = orig_host
        out.port = orig_port
        return out, trace

    def _matches_rule(self, rule: RewriteRule, msg: RewriteMessage, phase: str) -> bool:
        try:
            if rule.host_pattern and not re.search(rule.host_pattern, msg.host):
                return False
            if rule.path_pattern and not re.search(rule.path_pattern, msg.path_query):
                return False
            if rule.method and rule.method.upper() != msg.method.upper():
                return False
            if phase == "response" and rule.status_code is not None:
                if int(rule.status_code) != int(msg.status):
                    return False
        except re.error:
            return False
        return True

    def _execute_action(
        self,
        rule: RewriteRule,
        phase: str,
        action: RewriteAction,
        msg: RewriteMessage,
        tainted_fields: set[str],
    ) -> RewriteTraceEntry:
        try:
            atype = action.normalized_type()
        except ValueError as exc:
            return RewriteTraceEntry(
                rule_id=rule.rule_id,
                phase=phase,
                action_type=str(action.action_type),
                target=action.target,
                applied=False,
                tainted=action.sensitive,
                detail=f"invalid_action:{exc}",
            )

        fkey = _field_key(atype, action.target)
        is_tainted = action.sensitive or (fkey in tainted_fields)

        try:
            applied, result_value, reason = self._dispatch_action(atype, action, phase, msg)
        except Exception as exc:  # fail-open
            return RewriteTraceEntry(
                rule_id=rule.rule_id,
                phase=phase,
                action_type=atype.value,
                target=action.target,
                applied=False,
                tainted=is_tainted,
                detail=f"error:{type(exc).__name__}",
            )

        if applied and is_tainted:
            tainted_fields.add(fkey)

        if is_tainted:
            digest = self._compute_hmac(result_value) if applied else None
            detail = "redacted" if applied else reason
            return RewriteTraceEntry(
                rule_id=rule.rule_id,
                phase=phase,
                action_type=atype.value,
                target=action.target,
                applied=applied,
                tainted=True,
                value_hmac=digest,
                detail=detail,
            )

        return RewriteTraceEntry(
            rule_id=rule.rule_id,
            phase=phase,
            action_type=atype.value,
            target=action.target,
            applied=applied,
            tainted=False,
            value_hmac=None,
            detail=reason,
        )

    def _dispatch_action(
        self,
        atype: RewriteActionType,
        action: RewriteAction,
        phase: str,
        msg: RewriteMessage,
    ) -> tuple[bool, bytes | str, str]:
        if atype == RewriteActionType.SET_METHOD:
            if phase != "request" or not action.value.strip():
                return False, "", "wrong_phase_or_empty"
            msg.method = action.value.strip().upper()
            return True, msg.method, f"method={msg.method}"

        if atype == RewriteActionType.SET_PATH_QUERY:
            if phase != "request" or not _is_safe_path_query(action.value):
                return False, "", "forbidden_path_query"
            msg.path_query = action.value
            return True, msg.path_query, f"path_query={msg.path_query}"

        if atype == RewriteActionType.SET_STATUS:
            if phase != "response":
                return False, "", "wrong_phase"
            code = int(action.value)
            if not (100 <= code <= 599):
                return False, "", "invalid_status"
            msg.status = code
            return True, str(code), f"status={code}"

        if atype in {
            RewriteActionType.DELETE_HEADER,
            RewriteActionType.SET_HEADER,
            RewriteActionType.REPLACE_HEADER,
        }:
            return self._apply_header_action(atype, action, msg)

        return self._apply_body_action(atype, action, msg)

    def _apply_header_action(
        self,
        atype: RewriteActionType,
        action: RewriteAction,
        msg: RewriteMessage,
    ) -> tuple[bool, str, str]:
        header_name = action.target.strip()
        if not header_name or is_forbidden_header(header_name):
            return False, "", "forbidden_header"
        lower_target = header_name.lower()

        if atype == RewriteActionType.DELETE_HEADER:
            before = len(msg.headers)
            msg.headers = [(k, v) for k, v in msg.headers if k.lower() != lower_target]
            removed = before - len(msg.headers)
            return removed > 0, "", f"deleted={removed}"

        if atype == RewriteActionType.SET_HEADER:
            msg.headers = [(k, v) for k, v in msg.headers if k.lower() != lower_target]
            msg.headers.append((header_name, action.value))
            return True, action.value, f"set={action.value}"

        # REPLACE_HEADER: regex replace action.value -> action.replacement
        changed = False
        new_headers: list[tuple[str, str]] = []
        last_val = ""
        for k, v in msg.headers:
            if k.lower() == lower_target:
                updated = re.sub(action.value, action.replacement, v)
                if updated != v:
                    changed = True
                last_val = updated
                new_headers.append((k, updated))
            else:
                new_headers.append((k, v))
        msg.headers = new_headers
        return changed, last_val, f"replaced={last_val}" if changed else "no_match"

    def _apply_body_action(
        self,
        atype: RewriteActionType,
        action: RewriteAction,
        msg: RewriteMessage,
    ) -> tuple[bool, bytes, str]:
        if atype == RewriteActionType.SET_BODY:
            msg.body = action.value.encode("utf-8")
            return True, msg.body, f"bytes={len(msg.body)}"

        # REPLACE_BODY
        pattern = action.value.encode("utf-8")
        repl = action.replacement.encode("utf-8")
        updated, count = re.subn(pattern, repl, msg.body)
        if count == 0:
            return False, b"", "no_match"
        msg.body = updated
        return True, msg.body, f"replacements={count}"
