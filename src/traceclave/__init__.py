"""TraceClave: Tamper-evident audit logging engine with cryptographic hash chaining."""

from .core import AuditChain, AuditEvent
from .redact import Redactor
from .verify import AuditVerifier, IntegrityReport

__version__ = "0.1.0"
__all__ = [
    "AuditChain",
    "AuditEvent",
    "Redactor",
    "AuditVerifier",
    "IntegrityReport",
]
