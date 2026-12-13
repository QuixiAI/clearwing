"""Notification filtering with strict write-time validation and lenient read-time degradation."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class NotificationEvent:
    """Normalized notification event emitted by Clearwing."""

    event_id: str
    event_type: str
    severity: str
    task_id: str
    title: str
    body: str
    asset_id: str = ""
    vulnclass: str = ""
    status_from: str = ""
    status_to: str = ""
    created_at: float = 0.0


@dataclass(frozen=True)
class NotificationFilter:
    """Routing filter for findings and task status changes.

    Call ``validate_strict()`` when persisting user configuration to reject typos
    such as ``"hgih"``. At read/evaluation time, ``matches()`` degrades leniently
    on unknown or malformed stored values so critical findings are never silently
    dropped.
    """

    min_severity: str | None = None
    task_ids: tuple[str, ...] = ()
    asset_ids: tuple[str, ...] = ()
    vulnclass_include: tuple[str, ...] = ()
    vulnclass_exclude: tuple[str, ...] = ()
    on_status_change: bool = True

    def validate_strict(self) -> None:
        """Strictly validate filter fields before writing configuration."""
        if self.min_severity is not None:
            normalized = self.min_severity.strip().lower()
            if normalized not in SEVERITY_RANK:
                valid = ", ".join(SEVERITY_RANK)
                raise ValueError(
                    f"Invalid min_severity {self.min_severity!r}; expected one of: {valid}"
                )

        for field_name, values in (
            ("task_ids", self.task_ids),
            ("asset_ids", self.asset_ids),
            ("vulnclass_include", self.vulnclass_include),
            ("vulnclass_exclude", self.vulnclass_exclude),
        ):
            for item in values:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(f"{field_name} entries must be non-empty strings")

        inc_set = {v.strip().lower() for v in self.vulnclass_include}
        exc_set = {v.strip().lower() for v in self.vulnclass_exclude}
        overlap = inc_set & exc_set
        if overlap:
            raise ValueError(
                f"vulnclass_include and vulnclass_exclude overlap on: {sorted(overlap)}"
            )

    def _matches_severity_lenient(self, event_severity: str) -> bool:
        if self.min_severity is None:
            return True

        min_rank = SEVERITY_RANK.get(self.min_severity.strip().lower())
        if min_rank is None:
            # Lenient degradation: corrupted/unknown stored threshold never drops findings.
            return True

        event_rank = SEVERITY_RANK.get(event_severity.strip().lower())
        if event_rank is None:
            # Lenient degradation: unknown event severity is treated as deliverable.
            return True

        return event_rank >= min_rank

    def _matches_vulnclass(self, vulnclass: str) -> bool:
        normalized = vulnclass.strip().lower()
        exc = {v.strip().lower() for v in self.vulnclass_exclude if v.strip()}
        if normalized and normalized in exc:
            return False

        inc = {v.strip().lower() for v in self.vulnclass_include if v.strip()}
        if inc:
            return normalized in inc
        return True

    def matches(self, event: NotificationEvent) -> bool:
        """Evaluate whether ``event`` should be delivered under this filter."""
        if self.task_ids and event.task_id not in self.task_ids:
            return False

        if self.asset_ids and event.asset_id not in self.asset_ids:
            return False

        if event.event_type.strip().lower() == "status_change":
            return self.on_status_change

        if not self._matches_severity_lenient(event.severity):
            return False

        return self._matches_vulnclass(event.vulnclass)
