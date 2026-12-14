"""Core cryptographic audit event and chain data structures."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any
from .redact import Redactor

GENESIS_PREVIOUS_HASH = "0" * 64


def canonical_json(data: Any) -> str:
    """Produces deterministic canonical JSON representation for hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True)
class AuditEvent:
    """Immutably represents an audited event record inside a chain."""

    index: int
    timestamp: str
    action: str
    actor: str
    payload: dict[str, Any]
    previous_hash: str
    event_hash: str = field(default="")

    def compute_hash(self) -> str:
        """Computes SHA-256 hash of event metadata and payload content."""
        content = {
            "index": self.index,
            "timestamp": self.timestamp,
            "action": self.action,
            "actor": self.actor,
            "payload": self.payload,
            "previous_hash": self.previous_hash,
        }
        raw_bytes = canonical_json(content).encode("utf-8")
        return hashlib.sha256(raw_bytes).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Exports event details as a dictionary."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "action": self.action,
            "actor": self.actor,
            "payload": self.payload,
            "previous_hash": self.previous_hash,
            "event_hash": self.event_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditEvent":
        """Instantiates an AuditEvent from a dictionary."""
        return cls(
            index=int(data["index"]),
            timestamp=str(data["timestamp"]),
            action=str(data["action"]),
            actor=str(data["actor"]),
            payload=dict(data.get("payload", {})),
            previous_hash=str(data["previous_hash"]),
            event_hash=str(data.get("event_hash", "")),
        )


class AuditChain:
    """Manages an append-only sequence of linked cryptographic audit events."""

    def __init__(
        self,
        chain_id: str,
        redactor: Redactor | None = None,
    ) -> None:
        self.chain_id = chain_id
        self.redactor = redactor or Redactor()
        self._events: list[AuditEvent] = []

    @property
    def events(self) -> list[AuditEvent]:
        """Returns read-only copy of current audit events."""
        return list(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def append(
        self,
        action: str,
        actor: str,
        payload: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> AuditEvent:
        """Sanitizes payload and appends a new signed event to the chain."""
        payload_data = payload or {}
        sanitized_payload = self.redactor.redact(payload_data)

        index = len(self._events)
        prev_hash = (
            self._events[-1].event_hash if self._events else GENESIS_PREVIOUS_HASH
        )
        ts = (
            timestamp
            if timestamp is not None
            else datetime.now(timezone.utc).isoformat()
        )

        unhashed = AuditEvent(
            index=index,
            timestamp=ts,
            action=action,
            actor=actor,
            payload=sanitized_payload,
            previous_hash=prev_hash,
            event_hash="",
        )

        computed_hash = unhashed.compute_hash()
        final_event = AuditEvent(
            index=unhashed.index,
            timestamp=unhashed.timestamp,
            action=unhashed.action,
            actor=unhashed.actor,
            payload=unhashed.payload,
            previous_hash=unhashed.previous_hash,
            event_hash=computed_hash,
        )

        self._events.append(final_event)
        return final_event

    def to_json(self) -> str:
        """Serializes the full chain into canonical JSON string."""
        return canonical_json([evt.to_dict() for evt in self._events])

    @classmethod
    def from_json(
        cls, chain_id: str, json_str: str, redactor: Redactor | None = None
    ) -> "AuditChain":
        """Reconstructs an AuditChain from JSON string."""
        raw_list = json.loads(json_str)
        chain = cls(chain_id=chain_id, redactor=redactor)
        for item in raw_list:
            evt = AuditEvent.from_dict(item)
            chain._events.append(evt)
        return chain
