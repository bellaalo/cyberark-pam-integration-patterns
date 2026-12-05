"""Conjur-style secret retrieval.

Two documented calls:

* API-key authentication, ``POST /authn/{account}/{login}/authenticate`` with
  ``Accept-Encoding: base64``. The body is the raw API key. The response is the
  access token. Tokens expire after 8 minutes.
* JWT authentication, ``POST /authn-jwt/{service-id}/{account}/authenticate``
  with a form field ``jwt``. This is the GitHub Actions OIDC pattern: the
  workflow presents its short-lived token and holds no long-lived API key.
* Secret retrieval, ``GET /secrets/{account}/variable/{identifier}`` with
  ``Authorization: Token token="..."``. The identifier is a single URL-encoded
  segment, so ``prod/db/password`` is sent as ``prod%2Fdb%2Fpassword``.

Secrets Manager SaaS prefixes these routes with ``/api``. Pass ``api_prefix="api"``
for that deployment. Self-hosted and Conjur Open Source use an empty prefix.
"""

from __future__ import annotations

from urllib.parse import quote, urlencode

import httpx

from pam_patterns.errors import ApiError, SecretUnavailable, UsageError
from pam_patterns.http import JsonApi, https_origin


def _segment(value: str, *, what: str) -> str:
    if not value or not value.strip():
        raise UsageError(f"{what} is required")
    return quote(value.strip(), safe="")


class ConjurClient:
    def __init__(
        self,
        appliance_url: str,
        *,
        api_prefix: str = "",
        timeout: float = 30.0,
        verify: bool | str = True,
        proxy: str | None = None,
        cert: str | tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if api_prefix not in {"", "api"}:
            raise UsageError("api_prefix must be empty or 'api'")
        origin = https_origin(appliance_url, strip_suffix=f"/{api_prefix}" if api_prefix else None)
        self._prefix = f"{api_prefix}/" if api_prefix else ""
        self._http = JsonApi(
            origin,
            timeout=timeout,
            verify=verify,
            proxy=proxy,
            cert=cert,
            transport=transport,
        )
        self._token: str | None = None

    def close(self) -> None:
        self._token = None
        self._http.set_authorization(None)
        self._http.close()

    def __enter__(self) -> ConjurClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def authenticate(self, *, account: str, login: str, api_key: str) -> str:
        """Exchange a host or user API key for a short-lived access token."""

        if not api_key:
            raise UsageError("api key is required")
        path = (
            f"{self._prefix}authn/{_segment(account, what='account')}/"
            f"{_segment(login, what='login')}/authenticate"
        )
        response = self._http.request(
            "POST",
            path,
            headers={"Accept-Encoding": "base64", "Content-Type": "text/plain"},
            content=api_key.encode("utf-8"),
            authenticated=False,
        )
        return self._store_token(response)

    def authenticate_jwt(
        self,
        *,
        account: str,
        service_id: str,
        jwt: str,
        host_id: str | None = None,
    ) -> str:
        """Exchange a JWT (for example a GitHub Actions OIDC token) for an access token.

        ``host_id`` is optional. Include it only when the authenticator is not
        using ``token-app-property`` to derive the host identity. A host id such
        as ``host/jwt-apps/myapp`` must be passed raw; this method encodes it.
        """

        if not jwt:
            raise UsageError("jwt is required")
        path = (
            f"{self._prefix}authn-jwt/{_segment(service_id, what='service id')}/"
            f"{_segment(account, what='account')}/"
        )
        if host_id:
            path += f"{_segment(host_id, what='host id')}/"
        path += "authenticate"
        response = self._http.request(
            "POST",
            path,
            headers={
                "Accept-Encoding": "base64",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=urlencode({"jwt": jwt}).encode("utf-8"),
            authenticated=False,
        )
        return self._store_token(response)

    def get_secret(self, *, account: str, identifier: str, version: int | None = None) -> str:
        """Return the variable value. Requires :meth:`authenticate` or :meth:`authenticate_jwt`."""

        if version is not None and version < 1:
            raise UsageError("version must be a positive integer")
        path = (
            f"{self._prefix}secrets/{_segment(account, what='account')}/variable/"
            f"{_segment(identifier, what='identifier')}"
        )
        params = {"version": version} if version is not None else None
        response = self._http.request("GET", path, params=params)
        secret = response.text
        if secret == "":
            raise SecretUnavailable("Conjur returned an empty secret")
        return secret

    def _store_token(self, response: httpx.Response) -> str:
        token = response.text.strip()
        if not token or any(char in token for char in '"\r\n'):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Authentication did not return a usable token",
            )
        self._token = token
        self._http.set_authorization(f'Token token="{token}"')
        return token
