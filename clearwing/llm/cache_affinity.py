from __future__ import annotations

import hashlib
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from urllib.parse import urlsplit

FORBIDDEN_AFFINITY_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "host",
        "content-length",
    }
)


def _validate_header_name(header_name: str | None) -> str | None:
    if header_name is None:
        return None
    normalized = header_name.strip()
    if not normalized:
        return None
    if normalized.lower() in FORBIDDEN_AFFINITY_HEADERS:
        raise ValueError(f"Header {header_name!r} is forbidden for cache affinity routing")
    return normalized


@dataclass(frozen=True)
class AffinityPolicy:
    header_name: str | None
    body_cache_key_field: str | None
    supports_410_rotation: bool = False

    def __post_init__(self) -> None:
        _validate_header_name(self.header_name)


_NO_AFFINITY = AffinityPolicy(
    header_name=None,
    body_cache_key_field=None,
    supports_410_rotation=False,
)


def _path_matches_prefix(path: str, prefix: str) -> bool:
    clean_path = path.rstrip("/")
    clean_prefix = prefix.rstrip("/")
    if not clean_prefix:
        return True
    if not clean_path:
        return True
    return clean_path == clean_prefix or clean_path.startswith(f"{clean_prefix}/")


def resolve_cache_affinity(
    base_url: str | None,
    wire_format: str = "openai",
    *,
    custom_header: str | None = None,
) -> AffinityPolicy:
    """Resolve provider cache-affinity policy using exact HTTPS host + path-prefix matching."""
    validated_custom = _validate_header_name(custom_header)
    fmt = wire_format.strip().lower()

    if base_url is None:
        if fmt == "openai":
            return AffinityPolicy(
                header_name=validated_custom,
                body_cache_key_field="prompt_cache_key",
                supports_410_rotation=False,
            )
        if fmt == "anthropic":
            return AffinityPolicy(
                header_name=validated_custom,
                body_cache_key_field=None,
                supports_410_rotation=False,
            )
        return AffinityPolicy(
            header_name=validated_custom,
            body_cache_key_field=None,
            supports_410_rotation=False,
        )

    parsed = urlsplit(base_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return _NO_AFFINITY

    host = parsed.hostname.lower()
    path = parsed.path or ""

    if host == "openrouter.ai" and _path_matches_prefix(path, "/api"):
        return AffinityPolicy(
            header_name=validated_custom or "x-session-id",
            body_cache_key_field="prompt_cache_key" if fmt == "openai" else None,
            supports_410_rotation=False,
        )

    if host == "api.fireworks.ai" and _path_matches_prefix(path, "/inference"):
        return AffinityPolicy(
            header_name=validated_custom or "x-session-affinity",
            body_cache_key_field=None,
            supports_410_rotation=True,
        )

    if host == "api.openai.com" and _path_matches_prefix(path, "/v1"):
        return AffinityPolicy(
            header_name=validated_custom,
            body_cache_key_field="prompt_cache_key" if fmt == "openai" else None,
            supports_410_rotation=False,
        )

    if host == "api.anthropic.com" and _path_matches_prefix(path, "/v1"):
        return AffinityPolicy(
            header_name=validated_custom,
            body_cache_key_field=None,
            supports_410_rotation=False,
        )

    if validated_custom is not None:
        return AffinityPolicy(
            header_name=validated_custom,
            body_cache_key_field=None,
            supports_410_rotation=False,
        )

    return _NO_AFFINITY


@dataclass
class _AffinityEntry:
    routing_id: str
    prompt_cache_key: str
    last_used: float


class AffinityTracker:
    """Tracks logical session -> routing ID & prompt_cache_key with LRU and TTL eviction."""

    def __init__(
        self,
        max_entries: int = 4096,
        idle_ttl_seconds: float = 86400.0,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if idle_ttl_seconds <= 0:
            raise ValueError("idle_ttl_seconds must be > 0")
        self._max_entries = max_entries
        self._idle_ttl_seconds = float(idle_ttl_seconds)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _AffinityEntry] = OrderedDict()

    @staticmethod
    def compute_prompt_cache_key(logical_session_id: str) -> str:
        return hashlib.sha256(logical_session_id.encode("utf-8")).hexdigest()

    def _evict_unlocked(self, now: float) -> None:
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if (now - entry.last_used) > self._idle_ttl_seconds
        ]
        for key in expired_keys:
            del self._entries[key]
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def _get_or_create_unlocked(self, logical_session_id: str, now: float) -> _AffinityEntry:
        self._evict_unlocked(now)
        entry = self._entries.get(logical_session_id)
        if entry is not None:
            entry.last_used = now
            self._entries.move_to_end(logical_session_id)
            return entry

        new_entry = _AffinityEntry(
            routing_id=uuid.uuid4().hex,
            prompt_cache_key=self.compute_prompt_cache_key(logical_session_id),
            last_used=now,
        )
        self._entries[logical_session_id] = new_entry
        self._evict_unlocked(now)
        return new_entry

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def build_headers_and_body_fields(
        self,
        logical_session_id: str,
        base_url: str | None,
        wire_format: str = "openai",
        *,
        custom_header: str | None = None,
        now: float | None = None,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Build provider-appropriate affinity headers and body fields for a session."""
        policy = resolve_cache_affinity(
            base_url,
            wire_format=wire_format,
            custom_header=custom_header,
        )
        current_time = time.time() if now is None else now

        with self._lock:
            entry = self._get_or_create_unlocked(logical_session_id, current_time)

        headers: dict[str, str] = {}
        body_fields: dict[str, str] = {}

        if policy.header_name is not None:
            _validate_header_name(policy.header_name)
            headers[policy.header_name] = entry.routing_id

        if policy.body_cache_key_field is not None:
            body_fields[policy.body_cache_key_field] = entry.prompt_cache_key

        return headers, body_fields

    def rotate_on_expired_binding(
        self,
        logical_session_id: str,
        *,
        now: float | None = None,
    ) -> str:
        """Rotate only the routing header ID (e.g. on HTTP 410) while preserving cache key."""
        current_time = time.time() if now is None else now
        with self._lock:
            entry = self._get_or_create_unlocked(logical_session_id, current_time)
            new_routing_id = uuid.uuid4().hex
            while new_routing_id == entry.routing_id:
                new_routing_id = uuid.uuid4().hex
            entry.routing_id = new_routing_id
            entry.last_used = current_time
            self._entries.move_to_end(logical_session_id)
            return new_routing_id
