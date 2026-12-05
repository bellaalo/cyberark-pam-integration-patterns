"""Bulk onboarding from a CSV of fictional privileged accounts.

The CSV is an inventory of accounts to create with Add account. It is not the
PVWA "Create bulk upload" API. Each row is one ``POST /PasswordVault/API/Accounts``.
A failure on one row does not stop the rest.

Leave ``secret`` empty. The client then omits it and, when automatic management
is on, calls Change credentials immediately so the CPM generates the value.
Putting a live password in a CSV is the pattern this demo is here to retire.
"""

from __future__ import annotations

import csv
from pathlib import Path

from pam_patterns.errors import ApiError, UsageError
from pam_patterns.models import AccountRequest, OnboardReport, OnboardRowResult
from pam_patterns.pvwa import PvwaClient

REQUIRED_COLUMNS = ("address", "userName", "platformId", "safeName")
OPTIONAL_COLUMNS = (
    "name",
    "secretType",
    "secret",
    "automaticManagementEnabled",
    "manualManagementReason",
)

_TRUE = {"1", "true", "yes", "y"}
_FALSE = {"0", "false", "no", "n"}


def _bool_cell(value: str, *, line_number: int) -> bool:
    lowered = value.strip().lower()
    if lowered == "":
        return True
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise UsageError(f"Line {line_number}: automaticManagementEnabled must be true or false")


def _secret_type(value: str, *, line_number: int) -> str:
    lowered = value.strip().lower()
    if lowered in {"", "password"}:
        return "Password"
    if lowered == "key":
        return "key"
    raise UsageError(
        f"Line {line_number}: secretType must be Password or key (documented valid values)"
    )


def load_account_requests(path: str | Path) -> list[AccountRequest]:
    """Parse a CSV into account requests. Raises :class:`UsageError` for a bad header or row."""

    csv_path = Path(path)
    try:
        text = csv_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"Could not read {csv_path}") from exc
    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None:
        raise UsageError("CSV has no header row")
    fields = [name.strip() for name in reader.fieldnames]
    missing = [name for name in REQUIRED_COLUMNS if name not in fields]
    if missing:
        raise UsageError("CSV is missing columns: " + ", ".join(missing))
    unknown = [name for name in fields if name and name not in REQUIRED_COLUMNS + OPTIONAL_COLUMNS]
    if unknown:
        raise UsageError("CSV has unsupported columns: " + ", ".join(unknown))
    requests: list[AccountRequest] = []
    for index, row in enumerate(reader, start=2):
        normalized = {(key or "").strip(): (value or "").strip() for key, value in row.items()}
        if not any(normalized.values()):
            continue
        address = normalized.get("address", "")
        user_name = normalized.get("userName", "")
        platform_id = normalized.get("platformId", "")
        safe_name = normalized.get("safeName", "")
        if not all((address, user_name, platform_id, safe_name)):
            raise UsageError(
                f"Line {index}: address, userName, platformId, and safeName are required"
            )
        automatic = _bool_cell(normalized.get("automaticManagementEnabled", ""), line_number=index)
        reason = normalized.get("manualManagementReason") or None
        if not automatic and not reason:
            raise UsageError(
                f"Line {index}: manualManagementReason is required "
                "when automatic management is false"
            )
        secret = normalized.get("secret") or None
        requests.append(
            AccountRequest(
                line_number=index,
                address=address,
                user_name=user_name,
                platform_id=platform_id,
                safe_name=safe_name,
                secret_type=_secret_type(normalized.get("secretType", ""), line_number=index),
                name=normalized.get("name") or None,
                secret=secret,
                automatic_management_enabled=automatic,
                manual_management_reason=reason,
            )
        )
    if not requests:
        raise UsageError("CSV does not contain any account rows")
    return requests


def plan_onboard(rows: list[AccountRequest], *, rotate: bool) -> list[dict[str, object]]:
    """Describe the calls a real onboard would make, without secrets and without HTTP."""

    plan: list[dict[str, object]] = []
    for row in rows:
        plan.append(
            {
                "line": row.line_number,
                "action": "add_account",
                "safeName": row.safe_name,
                "userName": row.user_name,
                "address": row.address,
                "platformId": row.platform_id,
                "secretType": row.secret_type,
                "secret": "provided" if row.secret else "omitted",
                "rotateAfterAdd": rotate and row.automatic_management_enabled,
            }
        )
    return plan


def onboard_accounts(
    client: PvwaClient,
    rows: list[AccountRequest],
    *,
    rotate: bool = True,
) -> OnboardReport:
    """Create each account. Continue after a row fails. Optionally mark it for CPM rotation."""

    warnings: list[str] = []
    if any(row.secret for row in rows):
        warnings.append(
            "One or more rows included a secret. "
            "Prefer omitting secret so the CPM generates the first value."
        )
    results: list[OnboardRowResult] = []
    for row in rows:
        account_id: str | None = None
        try:
            account = client.add_account(row)
            account_id = account.id
        except ApiError as exc:
            results.append(
                OnboardRowResult(
                    line_number=row.line_number,
                    safe_name=row.safe_name,
                    user_name=row.user_name,
                    address=row.address,
                    account_id=None,
                    rotated=False,
                    error=str(exc),
                )
            )
            continue
        rotated = False
        error: str | None = None
        if rotate and row.automatic_management_enabled:
            try:
                client.change_credentials_now(account_id)
                rotated = True
            except ApiError as exc:
                error = f"added but rotation was not accepted: {exc}"
        results.append(
            OnboardRowResult(
                line_number=row.line_number,
                safe_name=row.safe_name,
                user_name=row.user_name,
                address=row.address,
                account_id=account_id,
                rotated=rotated,
                error=error,
            )
        )
    return OnboardReport(rows=tuple(results), warnings=tuple(warnings))
