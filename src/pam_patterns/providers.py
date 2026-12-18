"""Small adapters so an application asks a provider for a name, not a URL."""

from __future__ import annotations

from typing import Protocol

from pam_patterns.ccp import CcpClient
from pam_patterns.conjur import ConjurClient


class SecretProvider(Protocol):
    """Something an application calls instead of embedding a password."""

    name: str

    def get(self, secret_name: str) -> str:
        """Return the secret for ``secret_name``. Callers must not log the result."""


class CcpPasswordProvider:
    """Map a logical name to a CCP object in one Safe."""

    name = "ccp"

    def __init__(self, client: CcpClient, *, app_id: str, safe: str, reason: str) -> None:
        self._client = client
        self._app_id = app_id
        self._safe = safe
        self._reason = reason

    def get(self, secret_name: str) -> str:
        secret = self._client.get_password(
            app_id=self._app_id,
            safe=self._safe,
            object_name=secret_name,
            reason=self._reason,
        )
        return secret.content

    def close(self) -> None:
        self._client.close()


class ConjurVariableProvider:
    """Map a logical name to a Conjur variable identifier."""

    name = "conjur"

    def __init__(self, client: ConjurClient, *, account: str) -> None:
        self._client = client
        self._account = account

    def get(self, secret_name: str) -> str:
        return self._client.get_secret(account=self._account, identifier=secret_name)

    def close(self) -> None:
        self._client.close()
