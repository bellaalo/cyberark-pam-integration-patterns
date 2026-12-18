"""PVWA client behavior against mocked HTTP."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from pam_patterns.errors import ApiError, ConfigError, UsageError
from pam_patterns.models import AccountRequest
from pam_patterns.permissions import PERMISSION_KEYS, PRESETS
from pam_patterns.pvwa import PvwaClient
from tests.router import Router

ORIGIN = "https://pvwa.lab.example"
ACCOUNT = {
    "id": "22_1",
    "name": "payroll-db-svc",
    "address": "db-payroll.lab.example",
    "userName": "payroll_svc",
    "platformId": "UnixSSH",
    "safeName": "App_Payroll",
    "secretType": "password",
    "secretManagement": {"automaticManagementEnabled": True, "status": "success"},
}


def _client(router: Router) -> PvwaClient:
    return PvwaClient(ORIGIN, transport=router.transport())


def _logon(router: Router, token: str = "fake-session-token") -> None:
    router.add("POST", "/PasswordVault/API/auth/Cyberark/Logon/", json=token)


def test_rejects_http_and_userinfo() -> None:
    with pytest.raises(ConfigError):
        PvwaClient("http://pvwa.lab.example")
    with pytest.raises(ConfigError):
        PvwaClient("https://user:secret@pvwa.lab.example")


def test_logon_sends_token_without_reencoding() -> None:
    router = Router()
    _logon(router)
    router.add("POST", "/PasswordVault/API/Auth/Logoff/", json={})
    with _client(router) as client:
        token = client.logon("svc-pam-automation", "not-a-real-password", method="cyberark")
        assert token == "fake-session-token"
        assert client.authenticated
    logon = router.calls[0]
    body = json.loads(logon.content)
    assert body == {
        "username": "svc-pam-automation",
        "password": "not-a-real-password",
        "concurrentSession": True,
    }
    assert "authorization" not in logon.headers
    assert router.calls[-1].method == "POST"
    assert router.calls[-1].url.path.endswith("/Logoff/")
    assert router.calls[-1].headers["authorization"] == "fake-session-token"


def test_logon_failure_does_not_echo_password() -> None:
    router = Router()
    router.add(
        "POST",
        "/PasswordVault/API/auth/Cyberark/Logon/",
        status=401,
        json={"ErrorCode": "ITATS004E", "ErrorMessage": "Authentication failure"},
    )
    client = _client(router)
    with pytest.raises(ApiError) as caught:
        client.logon("svc", "correct-horse-battery")
    assert "correct-horse-battery" not in str(caught.value)
    assert caught.value.error_code == "ITATS004E"
    client.close()


def test_windows_logon_is_refused() -> None:
    client = _client(Router())
    with pytest.raises(UsageError, match="Windows"):
        client.logon("svc", "x", method="Windows")
    client.close()


def test_redirect_is_not_followed() -> None:
    router = Router()
    router.add(
        "POST",
        "/PasswordVault/API/auth/Cyberark/Logon/",
        status=302,
        json={"ErrorMessage": "redirect"},
    )
    client = _client(router)
    with pytest.raises(ApiError) as caught:
        client.logon("svc", "not-a-real-password")
    assert caught.value.status_code == 302
    assert len(router.calls) == 1
    client.close()


def test_non_json_error_body_is_not_copied() -> None:
    router = Router()
    _logon(router)
    router.add(
        "POST",
        "/PasswordVault/API/Accounts/22_1/Password/Retrieve/",
        status=500,
        text="not-a-real-secret",
    )
    client = _client(router)
    client.logon("svc", "not-a-real-password")
    with pytest.raises(ApiError) as caught:
        client.retrieve_password("22_1", reason="ticket")
    assert "not-a-real-secret" not in str(caught.value)
    client.close()


def test_oauth_skips_logon_and_logoff() -> None:
    router = Router()
    router.add("GET", "/PasswordVault/API/Accounts/22_1/", json=ACCOUNT)
    client = _client(router)
    client.use_oauth_token("header.payload.sig")
    account = client.get_account("22_1")
    assert account.id == "22_1"
    client.close()
    assert len(router.calls) == 1
    call = router.calls[0]
    assert call.headers["authorization"] == "Bearer header.payload.sig"
    assert call.headers["x-ca-authentication-type"] == "OAuth"


def test_add_and_list_and_rotate() -> None:
    router = Router()
    _logon(router)
    router.add("POST", "/PasswordVault/API/Accounts", json=ACCOUNT)
    router.add(
        "GET",
        "/PasswordVault/API/Accounts",
        json={"value": [ACCOUNT, {**ACCOUNT, "id": "22_2"}], "count": 2},
    )
    router.add("POST", "/PasswordVault/API/Accounts/22_1/Change/", json={})
    client = _client(router)
    client.logon("svc", "not-a-real-password")
    created = client.add_account(
        AccountRequest(
            line_number=2,
            address="db-payroll.lab.example",
            user_name="payroll_svc",
            platform_id="UnixSSH",
            safe_name="App_Payroll",
            name="payroll-db-svc",
        )
    )
    assert created.id == "22_1"
    add_body = json.loads(router.by_method("POST")[1].content)
    assert "secret" not in add_body
    assert add_body["secretType"] == "Password"
    assert add_body["secretManagement"]["automaticManagementEnabled"] is True
    page = client.list_accounts(safe_name="App_Payroll", limit=50)
    assert page.count == 2
    listing = router.by_method("GET")[0]
    raw = listing.url.raw_path.decode()
    assert "filter=safeName%20eq%20App_Payroll" in raw
    assert "+" not in raw.split("?", 1)[1]
    client.change_credentials_now("22_1")
    change = json.loads(router.calls[-1].content)
    assert change == {"ChangeEntireGroup": False}
    assert "not-a-real" not in repr(created)
    client.close()


def test_retrieve_requires_reason_and_parses_string() -> None:
    router = Router()
    _logon(router)
    router.add(
        "POST",
        "/PasswordVault/API/Accounts/22_1/Password/Retrieve/",
        json="not-a-real-secret",
    )
    client = _client(router)
    client.logon("svc", "not-a-real-password")
    with pytest.raises(UsageError):
        client.retrieve_password("22_1", reason="  ")
    secret = client.retrieve_password(
        "22_1",
        reason="INC0012345",
        ticket_id="INC0012345",
        ticketing_system="lab",
        action_type="show",
    )
    assert secret == "not-a-real-secret"
    body = json.loads(router.calls[-1].content)
    assert body["reason"] == "INC0012345"
    assert body["ActionType"] == "show"
    assert body["TicketId"] == "INC0012345"
    assert body["TicketingSystemName"] == "lab"
    client.close()


def test_unauthenticated_call_fails_before_http() -> None:
    router = Router()
    client = _client(router)
    with pytest.raises(UsageError):
        client.get_account("22_1")
    assert router.calls == []
    client.close()


def test_safe_membership_grant_and_remove() -> None:
    expires = datetime.now(UTC) + timedelta(hours=4)
    member = {
        "safeUrlId": "Unix_BreakGlass",
        "safeName": "Unix_BreakGlass",
        "safeNumber": 12,
        "memberId": "84",
        "memberName": "Ops-Tier1",
        "memberType": "User",
        "membershipExpirationDate": int(expires.timestamp()),
        "isExpiredMembershipEnable": False,
        "permissions": {"useAccounts": True, "retrieveAccounts": False},
    }
    router = Router()
    router.add("POST", "/PasswordVault/API/auth/LDAP/Logon/", json="fake-session-token")
    router.add("POST", "/PasswordVault/API/Safes/Unix_BreakGlass/Members/", json=member)
    router.add(
        "PUT",
        "/PasswordVault/API/Safes/Unix_BreakGlass/Members/Ops-Tier1/",
        json=member,
    )
    router.add("DELETE", "/PasswordVault/API/Safes/Unix_BreakGlass/Members/Ops-Tier1/", status=204)
    router.add(
        "GET",
        "/PasswordVault/API/Safes/",
        json={
            "value": [
                {"safeUrlId": "Unix_BreakGlass", "safeName": "Unix_BreakGlass", "safeNumber": 12}
            ]
        },
    )
    client = _client(router)
    client.logon("svc", "not-a-real-password", method="LDAP")
    granted = client.grant_timeboxed_membership(
        "Unix_BreakGlass",
        "Ops-Tier1",
        expires_at=expires,
    )
    body = json.loads(router.by_method("POST")[1].content)
    assert body["memberType"] == "User"
    assert body["membershipExpirationDate"] == int(expires.timestamp())
    assert body["permissions"]["useAccounts"] is True
    assert body["permissions"]["retrieveAccounts"] is False
    assert body["permissions"]["accessWithoutConfirmation"] is False
    assert body["permissions"]["manageSafeMembers"] is False
    assert set(body["permissions"]) == set(PERMISSION_KEYS)
    assert granted.member_name == "Ops-Tier1"
    client.update_member("Unix_BreakGlass", "Ops-Tier1", preset="auditor")
    update = json.loads(router.by_method("PUT")[0].content)
    assert update["permissions"]["viewAuditLog"] is True
    assert update["permissions"]["retrieveAccounts"] is False
    assert "membershipExpirationDate" not in update
    client.remove_member("Unix_BreakGlass", "Ops-Tier1")
    assert router.calls[-1].method == "DELETE"
    safes = client.list_safes()
    assert safes[0].safe_url_id == "Unix_BreakGlass"
    client.close()
    # LDAP uses its own logon segment. The password session was opened with LDAP,
    # so the first call must not have been the Cyberark route. Re-check via a fresh client.
    assert router.calls[0].url.path == "/PasswordVault/API/auth/LDAP/Logon/"


def test_member_at_sign_is_encoded_and_forbidden_chars_rejected() -> None:
    router = Router()
    _logon(router)
    router.add(
        "POST",
        "/PasswordVault/API/Safes/App_Payroll/Members/",
        json={
            "safeUrlId": "App_Payroll",
            "safeName": "App_Payroll",
            "memberName": "app@hosts.example",
        },
    )
    router.add(
        "DELETE",
        "/PasswordVault/API/Safes/App_Payroll/Members/app%40hosts.example/",
        status=204,
    )
    client = _client(router)
    client.logon("svc", "not-a-real-password")
    client.add_member("App_Payroll", "app@hosts.example", preset="auditor")
    assert json.loads(router.calls[-1].content)["memberName"] == "app@hosts.example"
    client.remove_member("App_Payroll", "app@hosts.example")
    raw = router.calls[-1].url.raw_path.decode()
    assert raw.endswith("/Members/app%40hosts.example/")
    with pytest.raises(UsageError):
        client.add_member("App_Payroll", "bad/name", preset="auditor")
    with pytest.raises(UsageError):
        client.list_accounts(safe_name="App Payroll")
    client.close()


def test_presets_never_grant_safe_admin() -> None:
    for name, overrides in PRESETS.items():
        assert overrides.get("manageSafe") is not True, name
        assert overrides.get("manageSafeMembers") is not True, name
        assert overrides.get("accessWithoutConfirmation") is not True, name


def test_past_expiration_is_rejected() -> None:
    router = Router()
    _logon(router)
    client = _client(router)
    client.logon("svc", "not-a-real-password")
    with pytest.raises(UsageError):
        client.grant_timeboxed_membership(
            "Unix_BreakGlass",
            "Ops-Tier1",
            expires_at=datetime.now(UTC) - timedelta(minutes=1),
        )
    client.close()


def test_pages_until_short_page() -> None:
    router = Router()
    _logon(router)
    first = {"value": [{**ACCOUNT, "id": "22_1"}], "count": 2}
    second = {"value": [{**ACCOUNT, "id": "22_2"}], "count": 2}
    # Both pages share a path; the router returns one body. Drive pagination
    # by swapping the route after the first read inside a custom transport.
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path.endswith("/Logon/"):
            return httpx.Response(200, json="fake-session-token")
        if request.url.path.endswith("/Logoff/"):
            return httpx.Response(200, json={})
        offset = request.url.params.get("offset")
        body = first if offset == "0" else second
        return httpx.Response(200, json=body)

    client = PvwaClient(ORIGIN, transport=httpx.MockTransport(handler))
    client.logon("svc", "not-a-real-password")
    accounts = client.iter_accounts(safe_name="App_Payroll", limit=1)
    assert [account.id for account in accounts] == ["22_1", "22_2"]
    client.close()
