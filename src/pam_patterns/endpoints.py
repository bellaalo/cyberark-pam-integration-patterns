"""PVWA, CCP, and Conjur paths checked against CyberArk documentation.

The path strings are what this client calls. Narrative, version floors, and
the date of the doc check live in ``docs/api-assumptions.md``. Tests assert
that document quotes every entry below.

This module is part of a reference demo. It does not connect to a tenant.
"""

from __future__ import annotations

# (operation, http method, path template, documentation URL)
VERIFIED_ENDPOINTS: tuple[tuple[str, str, str, str], ...] = (
    (
        "logon-cyberark",
        "POST",
        "/PasswordVault/API/auth/Cyberark/Logon/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm",
    ),
    (
        "logon-ldap",
        "POST",
        "/PasswordVault/API/auth/LDAP/Logon/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm",
    ),
    (
        "logon-radius",
        "POST",
        "/PasswordVault/API/auth/RADIUS/Logon/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm",
    ),
    (
        "logoff",
        "POST",
        "/PasswordVault/API/Auth/Logoff/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logoff_v10.htm",
    ),
    (
        "add-account",
        "POST",
        "/PasswordVault/API/Accounts",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/add%20account%20v10.htm",
    ),
    (
        "get-accounts",
        "GET",
        "/PasswordVault/API/Accounts",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/getaccounts.htm",
    ),
    (
        "get-account",
        "GET",
        "/PasswordVault/API/Accounts/{id}/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/get%20account%20details.htm",
    ),
    (
        "retrieve-password",
        "POST",
        "/PasswordVault/API/Accounts/{id}/Password/Retrieve/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/getpasswordvaluev10.htm",
    ),
    (
        "change-credentials",
        "POST",
        "/PasswordVault/API/Accounts/{id}/Change/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/change-credentials-immediately.htm",
    ),
    (
        "list-safes",
        "GET",
        "/PasswordVault/API/Safes/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/safes%20web%20services%20-%20list%20safes.htm",
    ),
    (
        "list-safe-members",
        "GET",
        "/PasswordVault/API/Safes/{safeUrlId}/Members/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/safe%20members%20ws%20-%20list%20safe%20members.htm",
    ),
    (
        "add-safe-member",
        "POST",
        "/PasswordVault/API/Safes/{safeUrlId}/Members/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/add%20safe%20member.htm",
    ),
    (
        "update-safe-member",
        "PUT",
        "/PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/",
        "https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/update%20safe%20member.htm",
    ),
    (
        "delete-safe-member",
        "DELETE",
        "/PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/",
        "https://docs.cyberark.com/privilege-cloud-standard/latest/en/webservices/delete%20safe%20member/",
    ),
    (
        "ccp-get-password",
        "POST",
        "/AIMWebService/api/Accounts",
        "https://docs.cyberark.com/credential-providers/latest/en/content/ccp/calling-the-web-service-using-rest_post.htm",
    ),
    (
        "conjur-api-key-auth",
        "POST",
        "/authn/{account}/{login}/authenticate",
        "https://docs.cyberark.com/secrets-manager-sh/13.5/en/content/developer/conjur_api_api-key-authn.htm",
    ),
    (
        "conjur-jwt-auth",
        "POST",
        "/authn-jwt/{service-id}/{account}/authenticate",
        "https://docs.cyberark.com/conjur-open-source/latest/en/content/operations/services/cjr-authn-jwt.htm",
    ),
    (
        "conjur-retrieve-secret",
        "GET",
        "/secrets/{account}/variable/{identifier}",
        "https://docs.cyberark.com/conjur-open-source/latest/en/content/developer/conjur_api_retrieve_secret.htm",
    ),
)

# Documented, deliberately not called. Windows logon expects the IIS Windows
# identity rather than a JSON password body.
WINDOWS_LOGON_PATH = "/PasswordVault/API/auth/Windows/Logon/"
WINDOWS_LOGON_DOC = (
    "https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/"
    "cyberark%20authentication%20-%20logon_v10.htm"
)

OAUTH_DOC = "https://docs.cyberark.com/pam-self-hosted/latest/en/content/pas%20inst/oauth2-authentication.htm"
CCP_GET_DOC = (
    "https://docs.cyberark.com/credential-providers/latest/en/content/ccp/"
    "calling-the-web-service-using-rest.htm"
)

LOGON_METHODS = {
    "cyberark": "Cyberark",
    "ldap": "LDAP",
    "radius": "RADIUS",
}
