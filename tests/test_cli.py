"""CLI behavior. HTTP is mocked. Secrets stay out of stdout unless --reveal is set."""

from __future__ import annotations

import json
import time

from pam_patterns.ccp import CcpClient
from pam_patterns.cli import main
from pam_patterns.conjur import ConjurClient
from pam_patterns.pvwa import PvwaClient
from tests.router import Router

ORIGIN = "https://pvwa.lab.example"


def _silence_auth(monkeypatch) -> None:
    for name in (
        "PVWA_OAUTH_TOKEN",
        "PVWA_PASSWORD",
        "PVWA_USERNAME",
        "PVWA_AUTH_METHOD",
        "CONJUR_API_KEY",
        "CONJUR_JWT",
    ):
        monkeypatch.delenv(name, raising=False)


def test_dry_run_prints_plan_without_a_session(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    code = main(["accounts", "onboard", "--csv", "examples/accounts.csv", "--dry-run"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dryRun"] is True
    assert payload["plan"][0]["secret"] == "omitted"
    assert payload["plan"][0]["address"].endswith(".example")


def test_retrieve_masks_unless_reveal(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    monkeypatch.setenv("PVWA_USERNAME", "svc-pam-automation")
    monkeypatch.setenv("PVWA_PASSWORD", "not-a-real-password")

    def run(reveal: bool) -> str:
        router = Router()
        router.add("POST", "/PasswordVault/API/auth/Cyberark/Logon/", json="fake-session-token")
        router.add(
            "POST",
            "/PasswordVault/API/Accounts/22_1/Password/Retrieve/",
            json="not-a-real-secret",
        )
        router.add("POST", "/PasswordVault/API/Auth/Logoff/", json={})

        def factory() -> PvwaClient:
            return PvwaClient(ORIGIN, transport=router.transport())

        argv = ["accounts", "retrieve", "--id", "22_1", "--reason", "INC0012345"]
        if reveal:
            argv.append("--reveal")
        assert main(argv, pvwa_factory=factory) == 0
        return capsys.readouterr().out

    masked = json.loads(run(False))
    assert masked["revealed"] is False
    assert "secret" not in masked
    revealed = json.loads(run(True))
    assert revealed["secret"] == "not-a-real-secret"


def test_missing_password_does_not_call_pvwa(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    monkeypatch.setenv("PVWA_USERNAME", "svc-pam-automation")
    router = Router()

    def factory() -> PvwaClient:
        return PvwaClient(ORIGIN, transport=router.transport())

    code = main(["accounts", "list", "--safe", "App_Payroll"], pvwa_factory=factory)
    assert code == 2
    assert router.calls == []
    assert "password" in capsys.readouterr().err.lower()


def test_password_flag_is_rejected(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    code = main(["accounts", "list", "--password", "not-a-real-password"])
    assert code == 2
    assert "not-a-real-password" not in capsys.readouterr().out


def test_grant_is_timeboxed_and_cannot_retrieve(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    monkeypatch.setenv("PVWA_USERNAME", "svc-pam-automation")
    monkeypatch.setenv("PVWA_PASSWORD", "not-a-real-password")
    router = Router()
    router.add("POST", "/PasswordVault/API/auth/Cyberark/Logon/", json="fake-session-token")
    router.add(
        "POST",
        "/PasswordVault/API/Safes/Unix_BreakGlass/Members/",
        json={
            "safeUrlId": "Unix_BreakGlass",
            "safeName": "Unix_BreakGlass",
            "memberName": "Ops-Tier1",
            "memberType": "User",
            "permissions": {"useAccounts": True},
        },
    )
    router.add("POST", "/PasswordVault/API/Auth/Logoff/", json={})

    def factory() -> PvwaClient:
        return PvwaClient(ORIGIN, transport=router.transport())

    code = main(
        [
            "safes",
            "members",
            "grant",
            "--safe",
            "Unix_BreakGlass",
            "--member",
            "Ops-Tier1",
            "--hours",
            "4",
        ],
        pvwa_factory=factory,
    )
    assert code == 0
    body = json.loads(router.by_method("POST")[1].content)
    assert body["permissions"]["retrieveAccounts"] is False
    assert body["permissions"]["useAccounts"] is True
    remaining = body["membershipExpirationDate"] - time.time()
    assert 4 * 3600 - 30 <= remaining <= 4 * 3600 + 30
    assert "not-a-real-password" not in capsys.readouterr().out


def test_ccp_and_conjur_cli_mask_secrets(monkeypatch, capsys) -> None:
    _silence_auth(monkeypatch)
    ccp_router = Router()
    ccp_router.add(
        "POST",
        "/AIMWebService/api/Accounts",
        json={
            "Content": "not-a-real-secret",
            "UserName": "payroll_svc",
            "PasswordChangeInProcess": False,
        },
    )

    def ccp_factory() -> CcpClient:
        return CcpClient("https://ccp.lab.example", transport=ccp_router.transport())

    assert (
        main(
            [
                "ccp",
                "get",
                "--app-id",
                "payroll-batch",
                "--safe",
                "App_Payroll",
                "--object",
                "payroll-db",
            ],
            ccp_factory=ccp_factory,
        )
        == 0
    )
    ccp_out = json.loads(capsys.readouterr().out)
    assert ccp_out["revealed"] is False
    assert "secret" not in ccp_out

    conjur_router = Router()
    conjur_router.add(
        "POST", "/authn-jwt/github/demo-account/authenticate", text="fake-conjur-token"
    )
    conjur_router.add("GET", "/secrets/demo-account/variable/payroll-db", text="not-a-real-secret")
    monkeypatch.setenv("CONJUR_ACCOUNT", "demo-account")
    monkeypatch.setenv("CONJUR_SERVICE_ID", "github")
    monkeypatch.setenv("CONJUR_JWT", "eyJ.header.sig")

    def conjur_factory() -> ConjurClient:
        return ConjurClient("https://conjur.lab.example", transport=conjur_router.transport())

    assert main(["conjur", "get", "--variable", "payroll-db"], conjur_factory=conjur_factory) == 0
    conjur_out = json.loads(capsys.readouterr().out)
    assert conjur_out["revealed"] is False
    assert "not-a-real-secret" not in json.dumps(conjur_out)
    assert "eyJ.header.sig" not in json.dumps(conjur_out)
