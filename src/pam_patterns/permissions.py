"""Safe-member permission presets.

These are reference presets for least privilege. They are not a copy of a
PVWA factory template. Every key documented on Add Safe member is present so
an omitted permission is an explicit ``false``, not a server default.

``accessWithoutConfirmation`` stays false in every preset. If the Master Policy
requires dual control, a member can still be forced through confirmation.
"""

from __future__ import annotations

from collections.abc import Mapping

from pam_patterns.errors import UsageError

PERMISSION_KEYS: tuple[str, ...] = (
    "useAccounts",
    "retrieveAccounts",
    "listAccounts",
    "addAccounts",
    "updateAccountContent",
    "updateAccountProperties",
    "initiateCPMAccountManagementOperations",
    "specifyNextAccountContent",
    "renameAccounts",
    "deleteAccounts",
    "unlockAccounts",
    "manageSafe",
    "manageSafeMembers",
    "backupSafe",
    "viewAuditLog",
    "viewSafeMembers",
    "accessWithoutConfirmation",
    "createFolders",
    "deleteFolders",
    "moveAccountsAndFolders",
    "requestsAuthorizationLevel1",
    "requestsAuthorizationLevel2",
)

# Operator connects through PSM (use) and can see that the account exists,
# but cannot display the secret and cannot administer the Safe.
_OPERATOR_USE = {
    "useAccounts": True,
    "listAccounts": True,
    "viewSafeMembers": True,
}

PRESETS: dict[str, dict[str, bool]] = {
    "operator-use": dict(_OPERATOR_USE),
    "break-glass-retrieve": {**_OPERATOR_USE, "retrieveAccounts": True},
    "approver": {
        "listAccounts": True,
        "viewAuditLog": True,
        "viewSafeMembers": True,
        "requestsAuthorizationLevel1": True,
    },
    "auditor": {
        "listAccounts": True,
        "viewAuditLog": True,
        "viewSafeMembers": True,
    },
}


def resolve_permissions(
    *,
    preset: str | None = None,
    permissions: Mapping[str, bool] | None = None,
) -> dict[str, bool]:
    """Return a full permission map. Exactly one of ``preset`` or ``permissions`` is required."""

    if (preset is None) == (permissions is None):
        raise UsageError("Pass exactly one of preset or permissions")
    base = dict.fromkeys(PERMISSION_KEYS, False)
    if preset is not None:
        try:
            overrides = PRESETS[preset]
        except KeyError as exc:
            known = ", ".join(sorted(PRESETS))
            raise UsageError(
                f"Unknown permission preset {preset!r}. Known presets: {known}"
            ) from exc
        base.update(overrides)
        return base
    assert permissions is not None
    unknown = sorted(set(permissions) - set(PERMISSION_KEYS))
    if unknown:
        raise UsageError(f"Unknown Safe permission keys: {', '.join(unknown)}")
    for key, value in permissions.items():
        if not isinstance(value, bool):
            raise UsageError(f"Permission {key} must be a boolean")
        base[key] = value
    return base
