"""Unit tests for TraceClave tamper-evident audit logging."""

import sys
from pathlib import Path
import unittest

# Include src folder in Python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from traceclave import AuditChain, AuditEvent, Redactor, AuditVerifier


class TestTraceClave(unittest.TestCase):
    def setUp(self) -> None:
        self.chain = AuditChain("test-chain")

    def test_append_event_generates_valid_hash(self) -> None:
        evt = self.chain.append("user.login", "user1", {"ip": "127.0.0.1"})
        self.assertEqual(evt.index, 0)
        self.assertEqual(evt.action, "user.login")
        self.assertEqual(evt.actor, "user1")
        self.assertEqual(len(evt.event_hash), 64)
        self.assertEqual(len(self.chain), 1)

    def test_valid_chain_verification(self) -> None:
        self.chain.append("user.login", "user1")
        self.chain.append("file.access", "user1", {"file": "doc.pdf"})
        self.chain.append("user.logout", "user1")

        report = AuditVerifier.verify(self.chain.events)
        self.assertTrue(report.is_valid)
        self.assertEqual(report.total_events, 3)
        self.assertIsNone(report.corrupted_index)

    def test_redaction_masks_sensitive_keys(self) -> None:
        redactor = Redactor(sensitive_keys={"password", "token"})
        chain = AuditChain("secure-chain", redactor=redactor)
        evt = chain.append(
            "user.login",
            "user2",
            {"password": "secret123", "nested": {"token": "abc-xyz", "keep": "visible"}},
        )

        self.assertEqual(evt.payload["password"], "[REDACTED]")
        self.assertEqual(evt.payload["nested"]["token"], "[REDACTED]")
        self.assertEqual(evt.payload["nested"]["keep"], "visible")

    def test_detects_tampered_payload(self) -> None:
        self.chain.append("payment.process", "system", {"amount": 100})
        self.chain.append("payment.process", "system", {"amount": 200})

        events = self.chain.events
        tampered_event = AuditEvent(
            index=events[0].index,
            timestamp=events[0].timestamp,
            action=events[0].action,
            actor=events[0].actor,
            payload={"amount": 999999},
            previous_hash=events[0].previous_hash,
            event_hash=events[0].event_hash,
        )
        tampered_chain = [tampered_event, events[1]]

        report = AuditVerifier.verify(tampered_chain)
        self.assertFalse(report.is_valid)
        self.assertEqual(report.corrupted_index, 0)
        self.assertIn("Event hash mismatch", str(report.error_message))

    def test_detects_broken_hash_chain_link(self) -> None:
        self.chain.append("action.one", "admin")
        self.chain.append("action.two", "admin")

        events = self.chain.events
        corrupted_event_1 = AuditEvent(
            index=events[1].index,
            timestamp=events[1].timestamp,
            action=events[1].action,
            actor=events[1].actor,
            payload=events[1].payload,
            previous_hash="0" * 64,
            event_hash=events[1].event_hash,
        )
        tampered_chain = [events[0], corrupted_event_1]

        report = AuditVerifier.verify(tampered_chain)
        self.assertFalse(report.is_valid)
        self.assertEqual(report.corrupted_index, 1)
        self.assertIn("Previous hash mismatch", str(report.error_message))

    def test_json_serialization_roundtrip(self) -> None:
        self.chain.append("event.alpha", "actor1", {"key": "val1"})
        self.chain.append("event.beta", "actor2", {"key": "val2"})

        json_str = self.chain.to_json()
        reconstructed = AuditChain.from_json("test-chain", json_str)

        self.assertEqual(len(reconstructed), 2)
        report = AuditVerifier.verify(reconstructed.events)
        self.assertTrue(report.is_valid)
        self.assertEqual(reconstructed.events[0].action, "event.alpha")


if __name__ == "__main__":
    unittest.main()
