"""Field redaction and sensitive data sanitization for TraceClave."""

from typing import Any


class Redactor:
    """Recursively sanitizes sensitive key-value pairs before logging or hashing."""

    DEFAULT_SENSITIVE_KEYS = {
        "password",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "authorization",
        "ssn",
        "credit_card",
    }

    def __init__(
        self,
        sensitive_keys: set[str] | None = None,
        replacement: str = "[REDACTED]",
    ) -> None:
        self.sensitive_keys = {
            k.lower() for k in (sensitive_keys or self.DEFAULT_SENSITIVE_KEYS)
        }
        self.replacement = replacement

    def redact(self, data: Any) -> Any:
        """Recursively replace values of sensitive keys."""
        if isinstance(data, dict):
            cleaned = {}
            for key, value in data.items():
                if str(key).lower() in self.sensitive_keys:
                    cleaned[key] = self.replacement
                else:
                    cleaned[key] = self.redact(value)
            return cleaned
        elif isinstance(data, list):
            return [self.redact(item) for item in data]
        elif isinstance(data, tuple):
            return tuple(self.redact(item) for item in data)
        return data
