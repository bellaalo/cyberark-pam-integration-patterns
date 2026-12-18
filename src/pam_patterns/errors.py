"""Errors for the reference PAM client.

Messages stay generic on purpose. Request bodies are never copied into an
exception, because those bodies can hold a password or an API key.
"""

from __future__ import annotations

import httpx


class PamError(Exception):
    """Base error for this package."""


class ConfigError(PamError):
    """The caller pointed the client at an unsafe or incomplete configuration."""


class UsageError(PamError):
    """The caller invoked an operation with missing or inconsistent arguments."""


class SecretUnavailable(PamError):
    """A provider responded, but the secret is empty or mid-rotation."""


class ApiError(PamError):
    """A non-success HTTP response from PVWA, CCP, or Conjur."""

    def __init__(self, *, status_code: int, error_code: str | None, message: str) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        super().__init__(str(self))

    def __str__(self) -> str:
        prefix = f"{self.error_code}: " if self.error_code else ""
        return f"HTTP {self.status_code} {prefix}{self.message}"

    @classmethod
    def from_response(cls, response: httpx.Response) -> ApiError:
        code: str | None = None
        message = "request failed"
        data: object = None
        try:
            data = response.json()
        except Exception:
            data = None
        if isinstance(data, dict):
            raw_code = data.get("ErrorCode") or data.get("errorCode")
            if isinstance(raw_code, str) and raw_code.strip():
                code = raw_code.strip()
            raw_message = (
                data.get("ErrorMessage") or data.get("errorMessage") or data.get("message")
            )
            if isinstance(raw_message, str) and raw_message.strip():
                message = raw_message.strip()[:300]
        return cls(status_code=response.status_code, error_code=code, message=message)
