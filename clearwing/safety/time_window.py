"""RoE authorized time-window and blackout-window enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class TimeWindow:
    """UTC half-open time interval [start, end)."""

    start: datetime
    end: datetime
    label: str = ""

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("TimeWindow start and end must be timezone-aware")
        if self.end <= self.start:
            raise ValueError("TimeWindow end must be strictly after start")

    def contains(self, ts: datetime) -> bool:
        return self.start <= ts < self.end


@dataclass(frozen=True)
class TimeWindowDecision:
    allowed: bool
    resume_at: datetime | None = None
    reason: str = ""


class TimeWindowPolicy:
    """Evaluates whether an engagement is permitted to execute at a given timestamp."""

    def __init__(
        self,
        *,
        authorized_windows: tuple[TimeWindow, ...] = (),
        blackout_windows: tuple[TimeWindow, ...] = (),
    ) -> None:
        self.authorized_windows = tuple(sorted(authorized_windows, key=lambda w: w.start))
        self.blackout_windows = tuple(sorted(blackout_windows, key=lambda w: w.start))

    def evaluate(self, now: datetime | None = None) -> TimeWindowDecision:
        ts = datetime.now(tz=timezone.utc) if now is None else now
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        for bw in self.blackout_windows:
            if bw.contains(ts):
                return TimeWindowDecision(
                    allowed=False,
                    resume_at=bw.end,
                    reason=f"Inside blackout window ({bw.label or 'blackout'}) until {bw.end.isoformat()}",
                )

        if not self.authorized_windows:
            return TimeWindowDecision(allowed=True)

        for aw in self.authorized_windows:
            if aw.contains(ts):
                return TimeWindowDecision(allowed=True)

        upcoming = [aw.start for aw in self.authorized_windows if aw.start > ts]
        next_start = min(upcoming) if upcoming else None
        return TimeWindowDecision(
            allowed=False,
            resume_at=next_start,
            reason="Outside authorized RoE testing window",
        )
