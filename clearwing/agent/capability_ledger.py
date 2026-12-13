from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from enum import Enum


class CapabilityStatus(str, Enum):
    """Status of an exploitation capability in the ledger."""

    HELD = "held"
    REQUIRED = "required"
    CLOSED = "closed"


@dataclass(frozen=True)
class CapabilityRecord:
    """Structured record of a held, required, or closed exploitation capability."""

    capability_id: str
    status: CapabilityStatus
    holder: str
    verb: str
    obj: str
    precondition: str = ""
    evidence: str = ""
    confidence: float = 1.0
    proving_ids: tuple[str, ...] = ()
    traffic_refs: tuple[str, ...] = ()
    verified: bool = False


class CapabilityLedger:
    """Tracks exploitation capabilities and enforces proof binding for HELD claims."""

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self._records: dict[str, CapabilityRecord] = {}

    def record_capability(
        self,
        capability_id: str,
        *,
        status: CapabilityStatus | str,
        holder: str,
        verb: str,
        obj: str,
        precondition: str = "",
        evidence: str = "",
        confidence: float = 1.0,
        proving_ids: Sequence[str] = (),
        traffic_refs: Sequence[str] = (),
        known_proving_ids: Collection[str] | None = None,
        known_traffic_refs: Collection[str] | None = None,
    ) -> CapabilityRecord:
        """Record a capability and verify proof bindings for HELD capabilities.

        A ``HELD`` capability is marked ``verified=False`` unless at least one valid
        ``proving_id`` (present in ``known_proving_ids`` when provided) or valid
        ``traffic_ref`` (present in ``known_traffic_refs`` when provided) is supplied.
        When ``strict=True``, unverified ``HELD`` capabilities raise ``ValueError``.
        """
        norm_id = capability_id.strip()
        norm_holder = holder.strip()
        norm_verb = verb.strip()
        norm_obj = obj.strip()
        if not norm_id:
            raise ValueError("capability_id must be non-empty")
        if not norm_holder:
            raise ValueError("holder must be non-empty")
        if not norm_verb:
            raise ValueError("verb must be non-empty")
        if not norm_obj:
            raise ValueError("obj must be non-empty")

        resolved_status = (
            status if isinstance(status, CapabilityStatus) else CapabilityStatus(status)
        )
        clean_proving = tuple(pid.strip() for pid in proving_ids if pid and pid.strip())
        clean_traffic = tuple(ref.strip() for ref in traffic_refs if ref and ref.strip())

        valid_proving = [
            pid for pid in clean_proving if known_proving_ids is None or pid in known_proving_ids
        ]
        valid_traffic = [
            ref for ref in clean_traffic if known_traffic_refs is None or ref in known_traffic_refs
        ]

        if resolved_status == CapabilityStatus.HELD:
            verified = bool(valid_proving or valid_traffic)
            if not verified and self.strict:
                raise ValueError(
                    f"Strict capability ledger rejected unverified HELD capability '{norm_id}': "
                    "a valid proving_id or traffic_ref is required"
                )
        else:
            verified = False

        record = CapabilityRecord(
            capability_id=norm_id,
            status=resolved_status,
            holder=norm_holder,
            verb=norm_verb,
            obj=norm_obj,
            precondition=precondition.strip(),
            evidence=evidence.strip(),
            confidence=confidence,
            proving_ids=clean_proving,
            traffic_refs=clean_traffic,
            verified=verified,
        )
        self._records[norm_id] = record
        return record

    def get(self, capability_id: str) -> CapabilityRecord | None:
        """Return a capability record by ID, or None if absent."""
        return self._records.get(capability_id.strip())

    def list_capabilities(
        self,
        *,
        status: CapabilityStatus | None = None,
        verified_only: bool = False,
    ) -> list[CapabilityRecord]:
        """Return recorded capabilities matching optional filters."""
        result: list[CapabilityRecord] = []
        for rec in self._records.values():
            if status is not None and rec.status != status:
                continue
            if verified_only and not rec.verified:
                continue
            result.append(rec)
        return result

    def can_satisfy_goal(self, capability_id: str) -> bool:
        """Return True iff the capability exists, is HELD, and is verified."""
        rec = self._records.get(capability_id.strip())
        if rec is None:
            return False
        return rec.status == CapabilityStatus.HELD and rec.verified


__all__ = [
    "CapabilityLedger",
    "CapabilityRecord",
    "CapabilityStatus",
]
