# TraceClave

> Zero-dependency tamper-evident audit logging engine with cryptographic hash chaining and field redaction for Python 3.12.

## Overview

TraceClave is a high-assurance security library for generating, managing, and verifying append-only audit event streams. Every event logged in TraceClave is immutably linked to its predecessor using SHA-256 hash chaining. Any downstream alteration, payload tampering, or sequence corruption is instantly detected during verification.

## Key Features

- **Cryptographic Hash Chaining**: Every event derives its hash from its metadata, payload, and the preceding record's hash.
- **Automated Field Redaction**: Recursively mask passwords, auth tokens, API keys, and sensitive data prior to hashing.
- **Integrity Verification Engine**: Comprehensive chain auditing that verifies structural integrity, sequential indexing, and cryptographic hashes.
- **Zero External Dependencies**: Built strictly using the Python 3.12 standard library.

## Quickstart

```python
from traceclave import AuditChain, Redactor, AuditVerifier

# Configure sensitive field redactor
redactor = Redactor(sensitive_keys={"password", "secret", "token"})
chain = AuditChain(chain_id="auth-service", redactor=redactor)

# Append events with automatic sensitive data masking
chain.append(
    action="user.login",
    actor="admin@example.com",
    payload={"ip": "192.168.1.1", "status": "success"}
)

chain.append(
    action="user.update_password",
    actor="admin@example.com",
    payload={"password": "SuperSecret123!", "notify": True}
)

# Verify integrity
report = AuditVerifier.verify(chain.events)
print(f"Is valid: {report.is_valid}")  # True
```

## License

MIT License
