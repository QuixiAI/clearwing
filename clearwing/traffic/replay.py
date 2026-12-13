"""Single-use nonce registry for gated replay requests."""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Sequence

REPLAY_NONCE_HEADER = "X-Clearwing-Replay-Nonce"


class ReplayNonceRegistry:
    """Issues and consumes single-use 32-byte hex replay nonces."""

    def __init__(self, *, default_ttl_seconds: float = 300.0) -> None:
        self._default_ttl = float(default_ttl_seconds)
        self._lock = threading.Lock()
        self._tokens: dict[str, float] = {}

    def issue(self, *, ttl_seconds: float | None = None) -> str:
        """Issue a new 32-byte hex single-use nonce."""
        ttl = self._default_ttl if ttl_seconds is None else float(ttl_seconds)
        nonce = secrets.token_hex(32)
        expires_at = time.monotonic() + max(0.0, ttl)
        with self._lock:
            self._prune_locked()
            self._tokens[nonce] = expires_at
        return nonce

    def consume(self, nonce: str) -> bool:
        """Consume *nonce* once. Returns True only if valid and unexpired."""
        if not nonce or len(nonce) != 64:
            return False
        now = time.monotonic()
        with self._lock:
            expires_at = self._tokens.pop(nonce, None)
        if expires_at is None:
            return False
        return now <= expires_at

    def pending_count(self) -> int:
        """Return count of currently active unexpired nonces."""
        with self._lock:
            self._prune_locked()
            return len(self._tokens)

    def _prune_locked(self) -> None:
        now = time.monotonic()
        expired = [tok for tok, exp in self._tokens.items() if exp < now]
        for tok in expired:
            del self._tokens[tok]

    @staticmethod
    def strip_header(
        headers: Sequence[tuple[str, str]],
    ) -> tuple[list[tuple[str, str]], str | None]:
        """Unconditionally strip X-Clearwing-Replay-Nonce from *headers*."""
        target = REPLAY_NONCE_HEADER.lower()
        cleaned: list[tuple[str, str]] = []
        extracted: str | None = None
        for name, value in headers:
            if name.lower() == target:
                if extracted is None:
                    extracted = value.strip()
                continue
            cleaned.append((name, value))
        return cleaned, extracted
