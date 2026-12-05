"""CyberArk PVWA REST client for the 2nd generation API.

Version floor and doc links: ``docs/api-assumptions.md``.

A client holds one session. It is not thread-safe. Call ``logon`` once, reuse
the token for the work, then ``logoff``. CyberArk documents session reuse as
the way to avoid exhausting Vault concurrent-user capacity.

The Logon response is a JSON string. That string is sent as the ``Authorization``
header on later calls. It is already the session token (the docs describe it
as base64). This client does not base64-encode it a second time. OAuth is the
exception: the official OAuth example uses ``Authorization: Bearer`` plus
``X-CA-Authentication-Type: OAuth``, and it skips Logon.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from pam_patterns.endpoints import LOGON_METHODS
from pam_patterns.errors import ApiError, UsageError
from pam_patterns.http import JsonApi, https_origin
from pam_patterns.models import Account, AccountPage, AccountRequest, Safe, SafeMember
from pam_patterns.permissions import resolve_permissions

_URL_FORBIDDEN = set("+&%")


class _Unset:
    """Marks an update field the caller did not pass."""


_UNSET = _Unset()
_MEMBER_FORBIDDEN = set('\\/:*<>"|?%&+')
_ACCOUNT_PAGE_LIMIT = 1000


def _reject_url_chars(value: str, *, what: str) -> str:
    if not value or not value.strip():
        raise UsageError(f"{what} is required")
    if any(char.isspace() for char in value) or any(char in value for char in _URL_FORBIDDEN):
        raise UsageError(
            f"{what} contains whitespace or a character CyberArk excludes from URL values (+, &, %)"
        )
    return value


def _quote_segment(value: str, *, what: str) -> str:
    _reject_url_chars(value, what=what)
    return quote(value, safe="")


def _member_name(value: str) -> str:
    _reject_url_chars(value, what="member name")
    forbidden = sorted({char for char in value if char in _MEMBER_FORBIDDEN})
    if forbidden:
        raise UsageError(
            "member name contains a character CyberArk excludes from Safe member names: "
            + " ".join(forbidden)
        )
    return value


def _epoch(value: datetime | int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        if value < 0:
            raise UsageError("membershipExpirationDate must be a positive Unix timestamp")
        return value
    if value.tzinfo is None:
        raise UsageError("membership expiration must be timezone-aware")
    return int(value.timestamp())


class PvwaClient:
    """Session-scoped client for ``https://<pvwa>/PasswordVault/API``."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        verify: bool | str = True,
        proxy: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        origin = https_origin(base_url, strip_suffix="/PasswordVault")
        self._http = JsonApi(
            origin,
            timeout=timeout,
            verify=verify,
            proxy=proxy,
            transport=transport,
        )
        self._mode: str | None = None

    def close(self) -> None:
        try:
            if self._mode == "password":
                try:
                    self.logoff()
                except ApiError:
                    # Dropping the local token matters more than a failed logoff
                    # while the process is exiting. logoff() already cleared it.
                    pass
        finally:
            self._http.close()

    def __enter__(self) -> PvwaClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @property
    def authenticated(self) -> bool:
        return self._http._authorization is not None

    def logon(
        self,
        username: str,
        password: str,
        *,
        method: str = "Cyberark",
        concurrent_session: bool = True,
    ) -> str:
        """Authenticate and keep the session token on this client.

        ``POST /PasswordVault/API/auth/{Cyberark|LDAP|RADIUS}/Logon/``

        ``concurrent_session`` defaults to true so an automation logon does not
        invalidate another session for the same Vault user. The API default is
        false. Requires Vault and PVWA 11.3 or newer.

        Windows integrated authentication is documented and intentionally not
        implemented: it depends on the IIS Windows identity, not this JSON body.
        Interactive RADIUS challenges are also not implemented; a challenge
        comes back as :class:`ApiError`.
        """

        if not username or not password:
            raise UsageError("username and password are required")
        segment = LOGON_METHODS.get(method.strip().lower())
        if segment is None:
            if method.strip().lower() == "windows":
                raise UsageError(
                    "Windows logon is documented at /PasswordVault/API/auth/Windows/Logon/ "
                    "but is not implemented. It uses the IIS Windows identity."
                )
            known = ", ".join(sorted(LOGON_METHODS.values()))
            raise UsageError(f"Unknown logon method {method!r}. Use one of: {known}")
        response = self._http.request(
            "POST",
            f"PasswordVault/API/auth/{segment}/Logon/",
            json_body={
                "username": username,
                "password": password,
                "concurrentSession": concurrent_session,
            },
            authenticated=False,
        )
        token = self._http.read_json(response)
        if not isinstance(token, str) or not token.strip():
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Logon did not return a session token string",
            )
        token = token.strip()
        self._http.set_authorization(token)
        self._mode = "password"
        return token

    def use_oauth_token(self, access_token: str) -> None:
        """Use an OAuth access token. Does not call Logon.

        Matches the PAM Self-Hosted OAuth example: ``Authorization: Bearer``
        and ``X-CA-Authentication-Type: OAuth``.
        """

        if not access_token or not access_token.strip():
            raise UsageError("access token is required")
        if access_token.lower().startswith("bearer "):
            header = access_token.strip()
        else:
            header = f"Bearer {access_token.strip()}"
        self._http.set_authorization(header, extra={"X-CA-Authentication-Type": "OAuth"})
        self._mode = "oauth"

    def logoff(self) -> None:
        """``POST /PasswordVault/API/Auth/Logoff/`` for a password session.

        OAuth sessions skip Logoff. The local token is dropped either way.
        Logoff failures still clear the local token so it is not reused.
        """

        if self._mode != "password" or not self._http._authorization:
            self._http.set_authorization(None)
            self._mode = None
            return
        try:
            self._http.request("POST", "PasswordVault/API/Auth/Logoff/")
        finally:
            self._http.set_authorization(None)
            self._mode = None

    def add_account(self, request: AccountRequest) -> Account:
        """``POST /PasswordVault/API/Accounts``.

        Requires Add account plus Update password or Update password properties
        on the Safe. ``platformId`` is case-sensitive and must already exist.
        ``secret`` is optional here: omit it and call :meth:`change_credentials_now`
        so the CPM generates the first value and the source file stays secret-free.
        """

        response = self._http.request(
            "POST",
            "PasswordVault/API/Accounts",
            json_body=request.to_api_body(),
        )
        payload = self._http.read_json(response)
        if not isinstance(payload, dict) or "id" not in payload:
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Add account did not return an account id",
            )
        return Account.from_api(payload)

    def list_accounts(
        self,
        *,
        safe_name: str | None = None,
        search: str | None = None,
        filter_expression: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> AccountPage:
        """``GET /PasswordVault/API/Accounts``.

        ``safe_name`` sends ``filter=safeName eq <name>``. The Get accounts page
        also shows the form ``safename = mySafe``; this client uses the ``eq``
        form, which matches the Safe member filter syntax on the same PVWA API.
        ``limit`` follows the documented maximum of 1000. Requires List accounts.
        """

        if safe_name and filter_expression:
            raise UsageError("Pass safe_name or filter_expression, not both")
        if offset < 0:
            raise UsageError("offset must be zero or greater")
        if limit < 1 or limit > _ACCOUNT_PAGE_LIMIT:
            raise UsageError(f"limit must be between 1 and {_ACCOUNT_PAGE_LIMIT}")
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if safe_name:
            params["filter"] = f"safeName eq {_reject_url_chars(safe_name, what='safe name')}"
        elif filter_expression:
            params["filter"] = filter_expression
        if search:
            params["search"] = search
        response = self._http.request("GET", "PasswordVault/API/Accounts", params=params)
        payload = self._http.read_json(response)
        if not isinstance(payload, dict):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Get accounts did not return an object",
            )
        raw_values = payload.get("value") or []
        if not isinstance(raw_values, list):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Get accounts did not return a value array",
            )
        accounts = tuple(Account.from_api(item) for item in raw_values if isinstance(item, dict))
        count = payload.get("count")
        return AccountPage(
            accounts=accounts, count=count if isinstance(count, int) else len(accounts)
        )

    def iter_accounts(self, **kwargs: Any) -> tuple[Account, ...]:
        """Page with ``offset`` and ``limit`` until a short page or ``count`` is reached.

        ``nextLink`` is ignored so a response cannot redirect the client at another host.
        """

        limit = int(kwargs.pop("limit", 50))
        offset = int(kwargs.pop("offset", 0))
        collected: list[Account] = []
        for _ in range(200):
            page = self.list_accounts(offset=offset, limit=limit, **kwargs)
            collected.extend(page.accounts)
            if len(page.accounts) < limit or len(collected) >= page.count:
                break
            offset += limit
        else:
            raise UsageError("account listing exceeded 200 pages")
        return tuple(collected)

    def get_account(self, account_id: str) -> Account:
        """``GET /PasswordVault/API/Accounts/{id}/``. Requires List accounts."""

        segment = _quote_segment(account_id, what="account id")
        response = self._http.request("GET", f"PasswordVault/API/Accounts/{segment}/")
        payload = self._http.read_json(response)
        if not isinstance(payload, dict) or "id" not in payload:
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Get account did not return an account",
            )
        return Account.from_api(payload)

    def retrieve_password(
        self,
        account_id: str,
        *,
        reason: str,
        ticket_id: str | None = None,
        ticketing_system: str | None = None,
        action_type: str = "show",
    ) -> str:
        """``POST /PasswordVault/API/Accounts/{id}/Password/Retrieve/``.

        CyberArk documents this method as human use. Applications and CI jobs
        should use Central Credential Provider or Conjur instead. A reason is
        required by this client even when the Master Policy does not require
        one, so the audit event has a purpose. ``action_type`` is ``show``,
        ``copy``, or ``connect``.
        """

        if not reason or not reason.strip():
            raise UsageError("A reason is required to retrieve a secret")
        if action_type not in {"show", "copy", "connect"}:
            raise UsageError("action_type must be show, copy, or connect")
        body: dict[str, Any] = {"reason": reason.strip(), "ActionType": action_type}
        if ticket_id:
            body["TicketId"] = ticket_id
        if ticketing_system:
            body["TicketingSystemName"] = ticketing_system
        segment = _quote_segment(account_id, what="account id")
        response = self._http.request(
            "POST",
            f"PasswordVault/API/Accounts/{segment}/Password/Retrieve/",
            json_body=body,
        )
        payload = self._http.read_json(response)
        if not isinstance(payload, str):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Retrieve did not return a JSON string",
            )
        return payload

    def change_credentials_now(self, account_id: str, *, change_entire_group: bool = False) -> None:
        """``POST /PasswordVault/API/Accounts/{id}/Change/``.

        Marks the account for an immediate CPM change to a new random value.
        The call returns when PVWA accepts the request, not when the target
        password has changed. Requires Initiate CPM password management operations.
        The JSON key ``ChangeEntireGroup`` is the 2nd gen example body. The
        documented default of that flag is true; this client sends false unless
        asked, so a group is not rotated by accident.
        """

        segment = _quote_segment(account_id, what="account id")
        self._http.request(
            "POST",
            f"PasswordVault/API/Accounts/{segment}/Change/",
            json_body={"ChangeEntireGroup": change_entire_group},
        )

    def list_safes(
        self, *, search: str | None = None, offset: int = 0, limit: int = 50
    ) -> tuple[Safe, ...]:
        """``GET /PasswordVault/API/Safes/``. Returns safes the caller is a member of."""

        if offset < 0 or limit < 1:
            raise UsageError("offset and limit must be positive")
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if search:
            params["search"] = search
        response = self._http.request("GET", "PasswordVault/API/Safes/", params=params)
        payload = self._http.read_json(response)
        values = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(values, list):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Get safes did not return a value array",
            )
        return tuple(Safe.from_api(item) for item in values if isinstance(item, dict))

    def list_members(
        self, safe_url_id: str, *, offset: int = 0, limit: int = 50
    ) -> tuple[SafeMember, ...]:
        """``GET /PasswordVault/API/Safes/{safeUrlId}/Members/``. Requires View Safe members."""

        if offset < 0 or limit < 1:
            raise UsageError("offset and limit must be positive")
        segment = _quote_segment(safe_url_id, what="safe url id")
        response = self._http.request(
            "GET",
            f"PasswordVault/API/Safes/{segment}/Members/",
            params={"offset": offset, "limit": limit},
        )
        payload = self._http.read_json(response)
        values = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(values, list):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Get Safe members did not return a value array",
            )
        return tuple(SafeMember.from_api(item) for item in values if isinstance(item, dict))

    def add_member(
        self,
        safe_url_id: str,
        member_name: str,
        *,
        member_type: str = "User",
        search_in: str = "Vault",
        membership_expiration: datetime | int | None = None,
        preset: str | None = None,
        permissions: Mapping[str, bool] | None = None,
    ) -> SafeMember:
        """``POST /PasswordVault/API/Safes/{safeUrlId}/Members/``.

        Requires Manage Safe members. ``membershipExpirationDate`` is a Unix
        timestamp in seconds, matching the integer in the Add Safe member
        example. ``null`` means no expiration (standing access).

        The parameter table calls the field ``memberType``. The sample body on
        the same page uses ``MemberType``. This client sends ``memberType``.
        """

        if member_type not in {"User", "Group"}:
            raise UsageError("member_type must be User or Group")
        safe_segment = _quote_segment(safe_url_id, what="safe url id")
        checked_name = _member_name(member_name)
        body: dict[str, Any] = {
            "memberName": checked_name,
            "searchIn": search_in,
            "memberType": member_type,
            "membershipExpirationDate": _epoch(membership_expiration),
            "permissions": resolve_permissions(preset=preset, permissions=permissions),
        }
        response = self._http.request(
            "POST",
            f"PasswordVault/API/Safes/{safe_segment}/Members/",
            json_body=body,
        )
        payload = self._http.read_json(response)
        if not isinstance(payload, dict):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Add Safe member did not return a member",
            )
        return SafeMember.from_api(payload)

    def grant_timeboxed_membership(
        self,
        safe_url_id: str,
        member_name: str,
        *,
        expires_at: datetime,
        member_type: str = "User",
        preset: str = "operator-use",
        search_in: str = "Vault",
    ) -> SafeMember:
        """Add a Safe member that expires at ``expires_at``.

        This is the just-in-time pattern implemented by this client: no standing
        membership, ``operator-use`` unless another preset is named, and no
        ``accessWithoutConfirmation``. See ``docs/jit-access.md``.
        """

        if expires_at.tzinfo is None:
            raise UsageError("expires_at must be timezone-aware")
        if expires_at <= datetime.now(UTC):
            raise UsageError("expires_at must be in the future")
        return self.add_member(
            safe_url_id,
            member_name,
            member_type=member_type,
            search_in=search_in,
            membership_expiration=expires_at,
            preset=preset,
        )

    def update_member(
        self,
        safe_url_id: str,
        member_name: str,
        *,
        membership_expiration: datetime | int | None | _Unset = _UNSET,
        preset: str | None = None,
        permissions: Mapping[str, bool] | None = None,
    ) -> SafeMember:
        """``PUT /PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/``.

        ``membership_expiration`` is omitted unless the caller passes it.
        Passing ``None`` sends JSON null, which the Add/Update examples use for
        no expiration (standing access). Omitting it avoids turning a
        time-boxed member into a standing member during a permission change.
        """

        safe_segment = _quote_segment(safe_url_id, what="safe url id")
        member_segment = quote(_member_name(member_name), safe="")
        body: dict[str, Any] = {
            "permissions": resolve_permissions(preset=preset, permissions=permissions),
        }
        if membership_expiration is not _UNSET:
            body["membershipExpirationDate"] = _epoch(membership_expiration)
        response = self._http.request(
            "PUT",
            f"PasswordVault/API/Safes/{safe_segment}/Members/{member_segment}/",
            json_body=body,
        )
        payload = self._http.read_json(response)
        if not isinstance(payload, dict):
            raise ApiError(
                status_code=response.status_code,
                error_code=None,
                message="Update Safe member did not return a member",
            )
        return SafeMember.from_api(payload)

    def remove_member(self, safe_url_id: str, member_name: str) -> None:
        """``DELETE /PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/``.

        Requires Manage Safe members. The verb and path were checked on the
        Privilege Cloud Delete Safe member page, which uses the same 2nd gen
        resource as PAM Self-Hosted. See ``docs/api-assumptions.md``.
        """

        safe_segment = _quote_segment(safe_url_id, what="safe url id")
        member_segment = quote(_member_name(member_name), safe="")
        self._http.request(
            "DELETE",
            f"PasswordVault/API/Safes/{safe_segment}/Members/{member_segment}/",
        )
