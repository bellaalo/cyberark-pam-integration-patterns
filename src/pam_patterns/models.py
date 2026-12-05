"""Value objects returned by the reference client.

Account and member objects never carry a secret. Secret types mask themselves
in ``repr`` so a traceback or a log of a return value does not print the credential.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    return str(value)


def _opt_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


@dataclass(frozen=True)
class Account:
    """A privileged account record. The secret itself is not part of this object."""

    id: str
    safe_name: str
    platform_id: str
    user_name: str | None = None
    address: str | None = None
    name: str | None = None
    secret_type: str | None = None
    automatic_management_enabled: bool | None = None
    status: str | None = None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Account:
        management = data.get("secretManagement") or {}
        if not isinstance(management, dict):
            management = {}
        return cls(
            id=str(data["id"]),
            safe_name=str(data.get("safeName") or ""),
            platform_id=str(data.get("platformId") or ""),
            user_name=_opt_str(data, "userName"),
            address=_opt_str(data, "address"),
            name=_opt_str(data, "name"),
            secret_type=_opt_str(data, "secretType"),
            automatic_management_enabled=_opt_bool(management.get("automaticManagementEnabled")),
            status=_opt_str(management, "status"),
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "address": self.address,
            "userName": self.user_name,
            "platformId": self.platform_id,
            "safeName": self.safe_name,
            "secretType": self.secret_type,
            "automaticManagementEnabled": self.automatic_management_enabled,
            "status": self.status,
        }


@dataclass(frozen=True)
class AccountPage:
    accounts: tuple[Account, ...]
    count: int


@dataclass(frozen=True)
class Safe:
    safe_url_id: str
    safe_name: str
    safe_number: int | None = None
    description: str | None = None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Safe:
        number = data.get("safeNumber")
        return cls(
            safe_url_id=str(data.get("safeUrlId") or data.get("safeName")),
            safe_name=str(data.get("safeName") or data.get("safeUrlId")),
            safe_number=number if isinstance(number, int) else None,
            description=_opt_str(data, "description"),
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "safeUrlId": self.safe_url_id,
            "safeName": self.safe_name,
            "safeNumber": self.safe_number,
            "description": self.description,
        }


@dataclass(frozen=True)
class SafeMember:
    safe_url_id: str
    safe_name: str
    member_name: str
    member_type: str | None = None
    member_id: str | None = None
    membership_expiration_date: int | None = None
    is_expired: bool | None = None
    permissions: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> SafeMember:
        raw_permissions = data.get("permissions") or {}
        permissions = (
            {str(key): value for key, value in raw_permissions.items() if isinstance(value, bool)}
            if isinstance(raw_permissions, dict)
            else {}
        )
        expiration = data.get("membershipExpirationDate")
        return cls(
            safe_url_id=str(data.get("safeUrlId") or ""),
            safe_name=str(data.get("safeName") or ""),
            member_name=str(data.get("memberName") or ""),
            member_type=_opt_str(data, "memberType"),
            member_id=_opt_str(data, "memberId"),
            membership_expiration_date=expiration if isinstance(expiration, int) else None,
            is_expired=_opt_bool(data.get("isExpiredMembershipEnable")),
            permissions=permissions,
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "safeUrlId": self.safe_url_id,
            "safeName": self.safe_name,
            "memberName": self.member_name,
            "memberType": self.member_type,
            "memberId": self.member_id,
            "membershipExpirationDate": self.membership_expiration_date,
            "isExpiredMembershipEnable": self.is_expired,
            "permissions": self.permissions,
        }


@dataclass(frozen=True)
class CcpSecret:
    """CCP GetPassword result. ``content`` is the secret; ``repr`` masks it."""

    content: str
    user_name: str | None = None
    address: str | None = None
    database: str | None = None
    password_change_in_process: bool | None = None

    def __repr__(self) -> str:
        return (
            "CcpSecret(content='***', "
            f"length={len(self.content)}, user_name={self.user_name!r}, "
            f"address={self.address!r}, "
            f"password_change_in_process={self.password_change_in_process!r})"
        )


@dataclass
class AccountRequest:
    """One fictional account to onboard. ``repr`` never includes ``secret``."""

    line_number: int
    address: str
    user_name: str
    platform_id: str
    safe_name: str
    secret_type: str = "Password"
    name: str | None = None
    secret: str | None = None
    automatic_management_enabled: bool = True
    manual_management_reason: str | None = None

    def __repr__(self) -> str:
        state = "provided" if self.secret else "omitted"
        return (
            f"AccountRequest(line={self.line_number}, safe={self.safe_name!r}, "
            f"user={self.user_name!r}, secret={state})"
        )

    def to_api_body(self) -> dict[str, Any]:
        management: dict[str, Any] = {
            "automaticManagementEnabled": self.automatic_management_enabled,
        }
        if not self.automatic_management_enabled:
            management["manualManagementReason"] = self.manual_management_reason or ""
        body: dict[str, Any] = {
            "address": self.address,
            "userName": self.user_name,
            "platformId": self.platform_id,
            "safeName": self.safe_name,
            "secretType": self.secret_type,
            "secretManagement": management,
        }
        if self.name:
            body["name"] = self.name
        if self.secret is not None:
            body["secret"] = self.secret
        return body


@dataclass(frozen=True)
class OnboardRowResult:
    line_number: int
    safe_name: str
    user_name: str
    address: str
    account_id: str | None
    rotated: bool
    error: str | None

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "line": self.line_number,
            "safeName": self.safe_name,
            "userName": self.user_name,
            "address": self.address,
            "accountId": self.account_id,
            "rotated": self.rotated,
            "ok": self.ok,
            "error": self.error,
        }


@dataclass(frozen=True)
class OnboardReport:
    rows: tuple[OnboardRowResult, ...]
    warnings: tuple[str, ...] = ()

    @property
    def failed(self) -> int:
        return sum(1 for row in self.rows if not row.ok)

    @property
    def succeeded(self) -> int:
        return sum(1 for row in self.rows if row.ok)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "succeeded": self.succeeded,
            "failed": self.failed,
            "warnings": list(self.warnings),
            "rows": [row.to_public_dict() for row in self.rows],
        }
