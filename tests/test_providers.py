"""CCP and Conjur clients against mocked HTTP."""

from __future__ import annotations

from urllib.parse import parse_qs

import pytest

from pam_patterns.ccp import CcpClient
from pam_patterns.conjur import ConjurClient
from pam_patterns.errors import ApiError, SecretUnavailable, UsageError
from pam_patterns.providers import CcpPasswordProvider, ConjurVariableProvider
from tests.router import Router


def test_ccp_post_is_default_and_masks_repr() -> None:
    router = Router()
    router.add(
        "POST",
        "/AIMWebService/api/Accounts",
        json={
            "Content": "not-a-real-secret",
            "UserName": "payroll_svc",
            "Address": "db-payroll.lab.example",
            "PasswordChangeInProcess": False,
        },
    )
    client = CcpClient("https://ccp.lab.example", transport=router.transport())
    secret = client.get_password(
        app_id="payroll-batch",
        safe="App_Payroll",
        object_name="payroll-db",
        reason="payroll batch",
    )
    assert secret.content == "not-a-real-secret"
    assert "not-a-real-secret" not in repr(secret)
    body = router.calls[0].content
    assert b"not-a-real-secret" not in body
    assert b"AppID" in body
    assert b"?" not in router.calls[0].url.raw_path
    client.close()


def test_ccp_requires_a_second_criterion_and_honors_rotation_flag() -> None:
    client = CcpClient("https://ccp.lab.example", transport=Router().transport())
    with pytest.raises(UsageError):
        client.get_password(app_id="payroll-batch")
    router = Router()
    router.add(
        "GET",
        "/AIMWebService/api/Accounts",
        json={"Content": "not-a-real-secret", "PasswordChangeInProcess": True},
    )
    client = CcpClient("https://ccp.lab.example/AIMWebService", transport=router.transport())
    with pytest.raises(SecretUnavailable):
        client.get_password(app_id="payroll-batch", safe="App_Payroll", method="GET")
    raw = router.calls[0].url.raw_path.decode()
    assert raw.startswith("/AIMWebService/api/Accounts?")
    assert "AppID=payroll-batch" in raw
    assert "+" not in raw
    client.close()


def test_ccp_provider_returns_content_only() -> None:
    router = Router()
    router.add(
        "POST",
        "/AIMWebService/api/Accounts",
        json={"Content": "not-a-real-secret", "PasswordChangeInProcess": False},
    )
    client = CcpClient("https://ccp.lab.example", transport=router.transport())
    provider = CcpPasswordProvider(
        client, app_id="payroll-batch", safe="App_Payroll", reason="payroll"
    )
    assert provider.get("payroll-db") == "not-a-real-secret"
    provider.close()


def test_conjur_api_key_and_variable_encoding() -> None:
    router = Router()
    router.add("POST", "/authn/demo-account/host%2Fpayroll/authenticate", text="fake-conjur-token")
    router.add(
        "GET", "/secrets/demo-account/variable/prod%2Fdb%2Fpassword", text="not-a-real-secret"
    )
    client = ConjurClient("https://conjur.lab.example", transport=router.transport())
    token = client.authenticate(
        account="demo-account", login="host/payroll", api_key="not-a-real-api-key"
    )
    assert token == "fake-conjur-token"
    assert router.calls[0].headers["accept-encoding"] == "base64"
    assert router.calls[0].content == b"not-a-real-api-key"
    secret = client.get_secret(account="demo-account", identifier="prod/db/password")
    assert secret == "not-a-real-secret"
    assert router.calls[1].headers["authorization"] == 'Token token="fake-conjur-token"'
    assert "%2F" in router.calls[1].url.raw_path.decode()
    client.close()


def test_conjur_error_does_not_echo_api_key() -> None:
    router = Router()
    router.add(
        "POST",
        "/authn/demo-account/host%2Fpayroll/authenticate",
        status=401,
        text="unauthorized",
    )
    client = ConjurClient("https://conjur.lab.example", transport=router.transport())
    with pytest.raises(ApiError) as caught:
        client.authenticate(
            account="demo-account", login="host/payroll", api_key="super-secret-api-key"
        )
    assert "super-secret-api-key" not in str(caught.value)
    client.close()


def test_conjur_jwt_form_body() -> None:
    router = Router()
    router.add(
        "POST",
        "/api/authn-jwt/github/demo-account/authenticate",
        text="fake-conjur-token",
    )
    router.add("GET", "/api/secrets/demo-account/variable/payroll-db", text="not-a-real-secret")
    client = ConjurClient(
        "https://tenant.secretsmgr.cyberark.cloud/api",
        api_prefix="api",
        transport=router.transport(),
    )
    client.authenticate_jwt(account="demo-account", service_id="github", jwt="eyJ.header.sig")
    body = parse_qs(router.calls[0].content.decode())
    assert body["jwt"] == ["eyJ.header.sig"]
    assert router.calls[0].headers["content-type"].startswith("application/x-www-form-urlencoded")
    provider = ConjurVariableProvider(client, account="demo-account")
    assert provider.get("payroll-db") == "not-a-real-secret"
    provider.close()
