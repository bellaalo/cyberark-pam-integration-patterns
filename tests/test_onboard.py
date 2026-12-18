"""CSV onboarding."""

from __future__ import annotations

import json

import httpx
import pytest

from pam_patterns.errors import UsageError
from pam_patterns.onboard import load_account_requests, onboard_accounts, plan_onboard
from pam_patterns.pvwa import PvwaClient

ORIGIN = "https://pvwa.lab.example"


def test_sample_csv_has_no_secrets_and_uses_example_hosts() -> None:
    rows = load_account_requests("examples/accounts.csv")
    assert len(rows) == 3
    for row in rows:
        assert row.secret is None
        assert row.address.endswith(".example")
        assert "not-a-real-secret" not in repr(row)


def test_csv_rejects_missing_columns(tmp_path) -> None:
    path = tmp_path / "bad.csv"
    path.write_text("name,address\nx,host.example\n", encoding="utf-8")
    with pytest.raises(UsageError, match="missing columns"):
        load_account_requests(path)


def test_manual_management_requires_a_reason(tmp_path) -> None:
    path = tmp_path / "manual.csv"
    path.write_text(
        "address,userName,platformId,safeName,automaticManagementEnabled\n"
        "db-payroll.lab.example,payroll_svc,UnixSSH,App_Payroll,false\n",
        encoding="utf-8",
    )
    with pytest.raises(UsageError, match="manualManagementReason"):
        load_account_requests(path)


def test_onboard_flow(tmp_path) -> None:
    csv_path = tmp_path / "accounts.csv"
    csv_path.write_text(
        "\n".join(
            [
                "address,userName,platformId,safeName,secret",
                "db-payroll.lab.example,payroll_svc,UnixSSH,App_Payroll,",
                "unix-payroll-01.lab.example,root,UnixSSH,Unix_BreakGlass,not-a-real-secret",
                "win-batch-01.lab.example,svc_scheduler,WinServerLocal,Windows_Schedulers,",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rows = load_account_requests(csv_path)
    plan = plan_onboard(rows, rotate=True)
    rendered = json.dumps(plan)
    assert "not-a-real-secret" not in rendered
    assert plan[1]["secret"] == "provided"
    assert any(row.secret for row in rows)

    adds = {"n": 0}

    def handler(request):
        import httpx

        if request.url.path.endswith("/Logon/"):
            return httpx.Response(200, json="fake-session-token")
        if request.url.path.endswith("/Logoff/"):
            return httpx.Response(200, json={})
        if request.url.path.endswith("/Change/"):
            return httpx.Response(200, json={})
        if request.url.path.endswith("/Accounts"):
            adds["n"] += 1
            if adds["n"] == 2:
                return httpx.Response(
                    409,
                    json={"ErrorCode": "CAWS00001E", "ErrorMessage": "Account already exists"},
                )
            return httpx.Response(
                201,
                json={
                    "id": f"22_{adds['n']}",
                    "safeName": "App_Payroll",
                    "platformId": "UnixSSH",
                    "userName": "payroll_svc",
                    "address": "db-payroll.lab.example",
                },
            )
        return httpx.Response(404, json={"ErrorCode": "TEST404", "ErrorMessage": request.url.path})

    client = PvwaClient(ORIGIN, transport=httpx.MockTransport(handler))
    client.logon("svc", "not-a-real-password")
    report = onboard_accounts(client, rows, rotate=True)
    client.close()
    assert report.succeeded == 2
    assert report.failed == 1
    assert report.rows[1].account_id is None
    assert "CAWS00001E" in (report.rows[1].error or "")
    assert report.rows[0].rotated is True
    assert report.rows[2].rotated is True
    assert report.warnings
    assert "not-a-real-secret" not in repr(report)
    assert "not-a-real-secret" not in json.dumps(report.to_public_dict())
