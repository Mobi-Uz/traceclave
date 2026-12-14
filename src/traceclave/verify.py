"""Verification engine for TraceClave audit chains."""

from dataclasses import dataclass, field
from typing import Any
from .core import AuditEvent, GENESIS_PREVIOUS_HASH


@dataclass
class IntegrityReport:
    """Result structure for audit chain verification."""

    is_valid: bool
    total_events: int
    corrupted_index: int | None = None
    error_message: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class AuditVerifier:
    """Verifies structural integrity and cryptographic hash continuity of audit chains."""

    @staticmethod
    def verify_event(event: AuditEvent, expected_previous_hash: str) -> str | None:
        """Verifies a single event against cryptographic constraints."""
        if event.previous_hash != expected_previous_hash:
            return (
                f"Previous hash mismatch at index {event.index}. "
                f"Expected {expected_previous_hash}, got {event.previous_hash}"
            )

        computed = event.compute_hash()
        if event.event_hash != computed:
            return (
                f"Event hash mismatch at index {event.index}. "
                f"Recorded: {event.event_hash}, Computed: {computed}"
            )

        return None

    @classmethod
    def verify(cls, events: list[AuditEvent]) -> IntegrityReport:
        """Verifies sequential indexing, link hashes, and payload checksums."""
        if not events:
            return IntegrityReport(is_valid=True, total_events=0)

        expected_prev = GENESIS_PREVIOUS_HASH
        for idx, event in enumerate(events):
            if event.index != idx:
                return IntegrityReport(
                    is_valid=False,
                    total_events=len(events),
                    corrupted_index=idx,
                    error_message=f"Index discontinuity at position {idx}. Event reports index {event.index}",
                )

            err = cls.verify_event(event, expected_prev)
            if err:
                return IntegrityReport(
                    is_valid=False,
                    total_events=len(events),
                    corrupted_index=idx,
                    error_message=err,
                    details={"event_index": idx, "action": event.action},
                )
            expected_prev = event.event_hash

        return IntegrityReport(is_valid=True, total_events=len(events))
