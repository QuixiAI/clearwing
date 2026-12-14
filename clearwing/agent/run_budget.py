"""Hierarchical run budgets and seed-phase wakeup clock."""

from __future__ import annotations

import asyncio
import time


class RunBudget:
    """Hierarchical token/turn/USD budget with wrap-up reserve and worker cost estimation."""

    DEFAULT_WORKER_TOKENS: int = 50_000
    DEFAULT_WORKER_TURNS: int = 10
    MIN_WRAPUP_TOKENS: int = 20_000
    WRAPUP_FRACTION: float = 0.05
    SUBAGENT_CUTOFF: float = 0.90
    WRAPUP_TURNS: int = 2

    def __init__(
        self,
        max_tokens: int = 0,
        max_turns: int = 0,
        max_usd: float = 0.0,
        *,
        parent: RunBudget | None = None,
        _tokens_bounded: bool | None = None,
        _turns_bounded: bool | None = None,
        _usd_bounded: bool | None = None,
    ) -> None:
        if max_tokens < 0:
            raise ValueError("max_tokens must be >= 0")
        if max_turns < 0:
            raise ValueError("max_turns must be >= 0")
        if max_usd < 0.0:
            raise ValueError("max_usd must be >= 0.0")
        self.max_tokens = max_tokens
        self.max_turns = max_turns
        self.max_usd = max_usd
        self._parent = parent
        self._tokens_bounded = max_tokens > 0 if _tokens_bounded is None else _tokens_bounded
        self._turns_bounded = max_turns > 0 if _turns_bounded is None else _turns_bounded
        self._usd_bounded = max_usd > 0.0 if _usd_bounded is None else _usd_bounded

        self.used_tokens: int = 0
        self.used_turns: int = 0
        self.used_usd: float = 0.0

        self._completed_workers: int = 0
        self._completed_worker_tokens: int = 0
        self._completed_worker_turns: int = 0

    def record_usage(
        self,
        *,
        tokens: int = 0,
        turns: int = 0,
        usd: float = 0.0,
    ) -> None:
        """Record resource consumption and propagate to parent budget if present."""
        self.used_tokens += max(0, tokens)
        self.used_turns += max(0, turns)
        self.used_usd += max(0.0, usd)
        if self._parent is not None:
            self._parent.record_usage(tokens=tokens, turns=turns, usd=usd)

    def record_worker_completion(self, *, tokens: int, turns: int) -> None:
        """Update the running average worker cost estimator."""
        self._completed_workers += 1
        self._completed_worker_tokens += max(0, tokens)
        self._completed_worker_turns += max(0, turns)

    def estimated_worker_cost(self) -> tuple[int, int]:
        """Return ``(tokens, turns)`` estimated for starting one new worker."""
        if self._completed_workers == 0:
            return (self.DEFAULT_WORKER_TOKENS, self.DEFAULT_WORKER_TURNS)
        avg_tokens = round(self._completed_worker_tokens / self._completed_workers)
        avg_turns = round(self._completed_worker_turns / self._completed_workers)
        return (avg_tokens, avg_turns)

    def wrapup_reserve(self) -> tuple[int, int]:
        """Return ``(reserve_tokens, reserve_turns)`` held back for wrap-up settlement."""
        reserve_tokens = (
            max(int(self.max_tokens * self.WRAPUP_FRACTION), self.MIN_WRAPUP_TOKENS)
            if self._tokens_bounded
            else 0
        )
        reserve_turns = self.WRAPUP_TURNS if self._turns_bounded else 0
        return (reserve_tokens, reserve_turns)

    def remaining_tokens(self) -> int | None:
        """Return remaining tokens, or ``None`` if token budget is unbounded."""
        if not self._tokens_bounded:
            return None
        return max(0, self.max_tokens - self.used_tokens)

    def remaining_turns(self) -> int | None:
        """Return remaining turns, or ``None`` if turn budget is unbounded."""
        if not self._turns_bounded:
            return None
        return max(0, self.max_turns - self.used_turns)

    def remaining_usd(self) -> float | None:
        """Return remaining USD, or ``None`` if USD budget is unbounded."""
        if not self._usd_bounded:
            return None
        return max(0.0, self.max_usd - self.used_usd)

    def child_budget(
        self,
        own_tokens: int = 0,
        own_turns: int = 0,
        own_usd: float = 0.0,
    ) -> RunBudget:
        """Derive a child budget capped at ``min(own, parent_remaining - wrapup_margin)``."""
        reserve_tokens, reserve_turns = self.wrapup_reserve()

        if self._tokens_bounded:
            parent_avail_tokens = max(0, (self.max_tokens - self.used_tokens) - reserve_tokens)
            eff_tokens = min(own_tokens, parent_avail_tokens) if own_tokens > 0 else parent_avail_tokens
            child_tokens_bounded = True
        else:
            eff_tokens = own_tokens
            child_tokens_bounded = own_tokens > 0

        if self._turns_bounded:
            parent_avail_turns = max(0, (self.max_turns - self.used_turns) - reserve_turns)
            eff_turns = min(own_turns, parent_avail_turns) if own_turns > 0 else parent_avail_turns
            child_turns_bounded = True
        else:
            eff_turns = own_turns
            child_turns_bounded = own_turns > 0

        if self._usd_bounded:
            usd_reserve = self.max_usd * self.WRAPUP_FRACTION
            parent_avail_usd = max(0.0, (self.max_usd - self.used_usd) - usd_reserve)
            eff_usd = min(own_usd, parent_avail_usd) if own_usd > 0.0 else parent_avail_usd
            child_usd_bounded = True
        else:
            eff_usd = own_usd
            child_usd_bounded = own_usd > 0.0

        return RunBudget(
            max_tokens=eff_tokens,
            max_turns=eff_turns,
            max_usd=eff_usd,
            parent=self,
            _tokens_bounded=child_tokens_bounded,
            _turns_bounded=child_turns_bounded,
            _usd_bounded=child_usd_bounded,
        )

    def is_hard_exhausted(self) -> bool:
        """Return ``True`` if any bounded resource dimension has reached zero remaining."""
        if self._tokens_bounded and self.used_tokens >= self.max_tokens:
            return True
        if self._turns_bounded and self.used_turns >= self.max_turns:
            return True
        if self._usd_bounded and self.used_usd >= self.max_usd:
            return True
        return False

    def in_wrapup_reserve(self) -> bool:
        """Return ``True`` if remaining budget has entered the wrap-up reserve window."""
        reserve_tokens, reserve_turns = self.wrapup_reserve()
        if self._tokens_bounded and (self.max_tokens - self.used_tokens) <= reserve_tokens:
            return True
        if self._turns_bounded and (self.max_turns - self.used_turns) <= reserve_turns:
            return True
        if self._usd_bounded and (self.max_usd - self.used_usd) <= (
            self.max_usd * self.WRAPUP_FRACTION
        ):
            return True
        return False

    def can_start_worker(self) -> bool:
        """Return ``True`` if enough budget remains above wrap-up reserve for one worker."""
        if self.is_hard_exhausted() or self.in_wrapup_reserve():
            return False
        est_tokens, est_turns = self.estimated_worker_cost()
        reserve_tokens, reserve_turns = self.wrapup_reserve()
        if self._tokens_bounded:
            avail_tokens = (self.max_tokens - self.used_tokens) - reserve_tokens
            if avail_tokens < est_tokens:
                return False
        if self._turns_bounded:
            avail_turns = (self.max_turns - self.used_turns) - reserve_turns
            if avail_turns < est_turns:
                return False
        if self._usd_bounded:
            if self.used_usd >= (self.max_usd * self.SUBAGENT_CUTOFF):
                return False
            avail_usd = (self.max_usd - self.used_usd) - (self.max_usd * self.WRAPUP_FRACTION)
            if avail_usd <= 0.0:
                return False
        return True


class SeedClock:
    """Caps initial recon seed duration and wakes the planner on first recorded write."""

    def __init__(
        self,
        task_timeout_seconds: float,
        seed_fraction: float = 0.20,
        default_seed_seconds: float = 180.0,
    ) -> None:
        if task_timeout_seconds < 0.0:
            raise ValueError("task_timeout_seconds must be >= 0.0")
        if seed_fraction <= 0.0 or seed_fraction > 1.0:
            raise ValueError("seed_fraction must be in (0.0, 1.0]")
        if default_seed_seconds <= 0.0:
            raise ValueError("default_seed_seconds must be > 0.0")
        self.task_timeout_seconds = task_timeout_seconds
        self.seed_fraction = seed_fraction
        self.default_seed_seconds = default_seed_seconds
        self.seed_seconds: float = (
            min(default_seed_seconds, task_timeout_seconds * seed_fraction)
            if task_timeout_seconds > 0.0
            else default_seed_seconds
        )
        self._first_write_event: asyncio.Event = asyncio.Event()
        self._started_at: float = time.monotonic()

    @property
    def first_write_event(self) -> asyncio.Event:
        """Expose the underlying asyncio.Event for planner coordination."""
        return self._first_write_event

    @property
    def has_first_write(self) -> bool:
        """Return ``True`` once the first fact/asset/finding write has been signaled."""
        return self._first_write_event.is_set()

    def notify_first_write(self) -> None:
        """Wake any planner waiting on the initial recon seed phase."""
        self._first_write_event.set()

    def remaining_seconds(self) -> float:
        """Return remaining seconds in the seed window from clock creation."""
        elapsed = time.monotonic() - self._started_at
        return max(0.0, self.seed_seconds - elapsed)

    async def wait_for_seed(self) -> bool:
        """Wait until ``notify_first_write()`` fires or ``seed_seconds`` elapses.

        Returns ``True`` if woken early by a write, or ``False`` on timeout.
        """
        if self._first_write_event.is_set():
            return True
        try:
            await asyncio.wait_for(self._first_write_event.wait(), timeout=self.seed_seconds)
            return True
        except asyncio.TimeoutError:
            return False
