"""Stateful target guard enforcing readonly baselines and exclusive mutation leases."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass


class StatefulGuardError(RuntimeError):
    """Raised when a stateful target safety invariant is violated."""


class MutationLeaseBusyError(StatefulGuardError):
    """Raised when another worker holds an active mutation lease for a host."""


@dataclass
class _MutationLease:
    worker_id: str
    expires_at: float


class StatefulTargetGuard:
    """Enforces pre-mutation readonly baselines and per-host exclusive mutation leases."""

    def __init__(self, lease_ttl_seconds: float = 900.0) -> None:
        if lease_ttl_seconds <= 0:
            raise ValueError("lease_ttl_seconds must be positive")
        self.lease_ttl_seconds: float = lease_ttl_seconds
        self._lock = threading.Lock()
        self._readonly_visits: dict[tuple[str, str], int] = {}
        self._leases: dict[tuple[str, str], _MutationLease] = {}

    @staticmethod
    def _normalize_host(host: str) -> str:
        return host.strip().lower().rstrip(".")

    def record_readonly_visit(self, session_id: str, host: str) -> None:
        """Record a completed readonly GET/HEAD visit for ``(session_id, host)``."""
        key = (session_id, self._normalize_host(host))
        with self._lock:
            self._readonly_visits[key] = self._readonly_visits.get(key, 0) + 1

    def check_and_acquire_mutation(
        self,
        session_id: str,
        host: str,
        worker_id: str,
        *,
        now: float | None = None,
    ) -> None:
        """Verify baseline readonly visit and acquire/renew the exclusive mutation lease."""
        normalized_host = self._normalize_host(host)
        key = (session_id, normalized_host)
        current_time = time.monotonic() if now is None else now

        with self._lock:
            if self._readonly_visits.get(key, 0) < 1:
                raise StatefulGuardError(
                    f"Pre-mutation baseline required: no completed GET/HEAD visit "
                    f"recorded for session {session_id!r} on host {normalized_host!r}"
                )

            existing = self._leases.get(key)
            if existing is not None and current_time < existing.expires_at:
                if existing.worker_id != worker_id:
                    raise MutationLeaseBusyError(
                        f"Mutation lease for host {normalized_host!r} in session "
                        f"{session_id!r} is held by worker {existing.worker_id!r}"
                    )
                existing.expires_at = current_time + self.lease_ttl_seconds
                return

            self._leases[key] = _MutationLease(
                worker_id=worker_id,
                expires_at=current_time + self.lease_ttl_seconds,
            )

    def release_lease(self, session_id: str, host: str, worker_id: str) -> None:
        """Release the mutation lease for ``(session_id, host)`` if owned by ``worker_id``."""
        key = (session_id, self._normalize_host(host))
        with self._lock:
            existing = self._leases.get(key)
            if existing is not None and existing.worker_id == worker_id:
                del self._leases[key]
