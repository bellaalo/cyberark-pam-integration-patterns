"""Small HTTPS helper shared by the PVWA, CCP, and Conjur clients.

Hardening choices, and why they are on by default:

* ``https`` only. A password or session token must not be posted to ``http``.
* Credentials in the URL userinfo are rejected.
* Redirects are not followed. A 302 could otherwise replay the Authorization
  header to another host.
* ``trust_env`` is off, so ``HTTP_PROXY`` cannot silently intercept Vault traffic.
  Pass ``proxy`` when a proxy is actually required.
* Responses at status 300 and above become :class:`ApiError`. Non-JSON error
  bodies are not copied into the exception text.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import httpx

from pam_patterns.errors import ApiError, ConfigError, UsageError

USER_AGENT = "pam-patterns-reference/0.1.0"


def encode_query(params: Mapping[str, Any] | None) -> str:
    """Encode a query with ``%20`` for spaces.

    ``httpx`` defaults to ``+`` for spaces. CyberArk documents ``+`` as a
    character that is not supported in URL values, so this client encodes
    spaces as ``%20`` instead.
    """

    if not params:
        return ""
    pairs = [(key, value) for key, value in params.items() if value is not None]
    if not pairs:
        return ""
    return "?" + urlencode(pairs, quote_via=quote)


def https_origin(url: str, *, strip_suffix: str | None = None) -> str:
    """Return ``https://host[:port]`` or raise :class:`ConfigError`."""

    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ConfigError("URL must be an https origin, for example https://pvwa.lab.example")
    if parsed.username or parsed.password:
        raise ConfigError("URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ConfigError("URL must not include a query string or fragment")
    path = parsed.path.rstrip("/")
    if strip_suffix and path.lower().endswith(strip_suffix.lower()):
        path = path[: -len(strip_suffix)].rstrip("/")
    if path:
        raise ConfigError(
            f"Unexpected URL path {parsed.path!r}. Pass the origin only"
            + (f" (a trailing {strip_suffix} is accepted)." if strip_suffix else ".")
        )
    host = parsed.netloc
    return f"https://{host}"


class JsonApi:
    """One ``httpx.Client`` bound to an origin. Not safe to share across threads."""

    def __init__(
        self,
        origin: str,
        *,
        timeout: float = 30.0,
        verify: bool | str = True,
        proxy: str | None = None,
        cert: str | tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.origin = origin
        self._authorization: str | None = None
        self._extra_headers: dict[str, str] = {}
        self._client = httpx.Client(
            base_url=origin,
            timeout=timeout,
            verify=verify,
            proxy=proxy,
            cert=cert,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )

    def set_authorization(
        self, value: str | None, *, extra: Mapping[str, str] | None = None
    ) -> None:
        self._authorization = value
        self._extra_headers = dict(extra or {})

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        if path.startswith("/"):
            raise UsageError("Paths are relative to the origin and must not start with '/'")
        hdrs: dict[str, str] = {}
        if authenticated:
            if not self._authorization:
                raise UsageError(
                    "Not authenticated. Call logon() or the provider authenticate method first."
                )
            hdrs["Authorization"] = self._authorization
            hdrs.update(self._extra_headers)
        if headers:
            hdrs.update(headers)
        if json_body is not None:
            hdrs.setdefault("Content-Type", "application/json")
        response = self._client.request(
            method,
            path + encode_query(params),
            json=json_body,
            headers=hdrs,
            content=content,
        )
        if response.status_code >= 300:
            raise ApiError.from_response(response)
        return response

    @staticmethod
    def read_json(response: httpx.Response) -> Any:
        if response.status_code == 204 or not response.content or not response.content.strip():
            return None
        try:
            return response.json()
        except Exception as exc:
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Response was not JSON",
            ) from exc
