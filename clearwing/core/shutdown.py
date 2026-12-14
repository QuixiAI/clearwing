"""Bounded graceful shutdown coordinator with per-component timeouts and double-SIGINT fast exit."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

logger = logging.getLogger(__name__)


class GracefulShutdownManager:
    """Runs registered flush hooks inside per-component 2s daemon threads under a 5s deadline."""

    def __init__(
        self,
        *,
        per_hook_timeout: float = 2.0,
        total_deadline: float = 5.0,
        double_signal_window: float = 2.0,
    ) -> None:
        self.per_hook_timeout = per_hook_timeout
        self.total_deadline = total_deadline
        self.double_signal_window = double_signal_window
        self._hooks: list[tuple[str, Callable[[], None]]] = []
        self._first_signal_ts: float | None = None
        self._shutting_down = False

    def register(self, name: str, fn: Callable[[], None]) -> None:
        self._hooks.append((name, fn))

    def should_fast_exit(self, *, now: float | None = None) -> bool:
        """Return True on a duplicate signal within ``double_signal_window`` seconds."""
        ts = time.monotonic() if now is None else now
        if self._first_signal_ts is not None and (ts - self._first_signal_ts) <= self.double_signal_window:
            return True
        self._first_signal_ts = ts
        return False

    def flush_all(self) -> dict[str, str]:
        """Run all registered flush hooks with bounded deadlines; returns status per hook."""
        if self._shutting_down:
            return {}
        self._shutting_down = True
        deadline = time.monotonic() + self.total_deadline
        results: dict[str, str] = {}

        for name, fn in self._hooks:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                results[name] = "skipped_deadline"
                continue

            outcome: list[str] = ["ok"]

            def _runner(hook_fn: Callable[[], None] = fn, box: list[str] = outcome) -> None:
                try:
                    hook_fn()
                except Exception as exc:
                    box[0] = f"error:{type(exc).__name__}"

            t = threading.Thread(target=_runner, name=f"cw-shutdown-{name}", daemon=True)
            t.start()
            t.join(timeout=min(self.per_hook_timeout, remaining))
            if t.is_alive():
                logger.warning("Shutdown hook %r timed out", name)
                results[name] = "timeout"
            else:
                results[name] = outcome[0]

        return results
