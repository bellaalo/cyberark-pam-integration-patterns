"""Central Credential Provider GetPassword client.

Applications retrieve one secret by AppID plus at least one other criterion.
That is the documented CCP contract. POST is the default because the POST
page describes it as the more secure call: the criteria are not written into
the URL, access logs, or shell history.

CCP is a different host from PVWA in most deployments. Authentication to CCP
is an IIS concern (client certificate or OS user), configured with ``cert``.
This client does not call the PVWA human retrieve API.
"""

from __future__ import annotations

from typing import Any

import httpx

from pam_patterns.errors import ApiError, SecretUnavailable, UsageError
from pam_patterns.http import JsonApi, https_origin
from pam_patterns.models import CcpSecret


class CcpClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        verify: bool | str = True,
        proxy: str | None = None,
        cert: str | tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        origin = https_origin(base_url, strip_suffix="/AIMWebService")
        self._http = JsonApi(
            origin,
            timeout=timeout,
            verify=verify,
            proxy=proxy,
            cert=cert,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> CcpClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def get_password(
        self,
        *,
        app_id: str,
        safe: str | None = None,
        object_name: str | None = None,
        username: str | None = None,
        address: str | None = None,
        database: str | None = None,
        folder: str | None = None,
        reason: str | None = None,
        query: str | None = None,
        query_format: str | None = None,
        method: str = "POST",
        fail_if_change_in_process: bool = True,
    ) -> CcpSecret:
        """Retrieve one secret from ``/AIMWebService/api/Accounts``.

        ``app_id`` is required, plus at least one other criterion, matching the
        CCP documentation. ``fail_if_change_in_process`` is client policy on top
        of the ``PasswordChangeInProcess`` response field.
        """

        if not app_id or not app_id.strip():
            raise UsageError("AppID is required")
        criteria = {
            "Safe": safe,
            "Object": object_name,
            "UserName": username,
            "Address": address,
            "Database": database,
            "Folder": folder,
            "Query": query,
        }
        present = {key: value for key, value in criteria.items() if value}
        if not present:
            raise UsageError("CCP requires AppID and at least one other parameter")
        if query_format and query_format not in {"Exact", "Regexp"}:
            raise UsageError("query_format must be Exact or Regexp")
        body: dict[str, Any] = {"AppID": app_id.strip(), **present}
        if reason:
            body["Reason"] = reason
        if query_format:
            body["QueryFormat"] = query_format
        verb = method.upper()
        if verb not in {"POST", "GET"}:
            raise UsageError("CCP method must be POST or GET")
        if verb == "POST":
            response = self._http.request(
                "POST",
                "AIMWebService/api/Accounts",
                json_body=body,
                authenticated=False,
            )
        else:
            response = self._http.request(
                "GET",
                "AIMWebService/api/Accounts",
                params=body,
                authenticated=False,
            )
        payload = self._http.read_json(response)
        if not isinstance(payload, dict) or not isinstance(payload.get("Content"), str):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="CCP response did not include Content",
            )
        content = payload["Content"]
        if content == "":
            raise SecretUnavailable("CCP returned an empty Content value")
        change = payload.get("PasswordChangeInProcess")
        secret = CcpSecret(
            content=content,
            user_name=payload.get("UserName") if isinstance(payload.get("UserName"), str) else None,
            address=payload.get("Address") if isinstance(payload.get("Address"), str) else None,
            database=payload.get("Database") if isinstance(payload.get("Database"), str) else None,
            password_change_in_process=change if isinstance(change, bool) else None,
        )
        if fail_if_change_in_process and secret.password_change_in_process:
            raise SecretUnavailable("CCP reports a password change in process")
        return secret
