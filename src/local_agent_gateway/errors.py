"""Structured gateway errors.

Every denial or failure is reported with a stable machine-readable ``code`` and
a short human-readable ``message``. Messages never include file contents,
environment values or absolute host paths outside the workspace.
"""

from __future__ import annotations


class GatewayError(Exception):
    """A deterministic, client-reportable failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


class AuditError(GatewayError):
    """The audit trail could not be written; the operation must not proceed."""

    def __init__(self, message: str) -> None:
        super().__init__("audit_unavailable", message)


class ConfigError(Exception):
    """Invalid gateway configuration or policy. Raised at startup only."""
