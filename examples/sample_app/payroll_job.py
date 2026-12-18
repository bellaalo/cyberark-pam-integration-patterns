"""Fictional payroll job.

The database password is resolved from Central Credential Provider or Conjur
when the process starts. This file does not contain a password, a connection
string with a secret, or a tenant hostname.

A real job would pass the returned secret to a database driver and then drop
it. This demo stops before any network call to a database and reports only
whether a secret arrived.
"""

from __future__ import annotations

import json
import os
import sys

from pam_patterns import CcpClient, ConjurClient
from pam_patterns.providers import CcpPasswordProvider, ConjurVariableProvider, SecretProvider


def run(
    provider: SecretProvider,
    *,
    user: str,
    host: str,
    database: str,
    secret_name: str,
) -> dict[str, object]:
    password = provider.get(secret_name)
    usable = bool(password) and "\x00" not in password
    # Drop the secret before building the result so it cannot be serialized.
    del password
    return {
        "status": "ready" if usable else "rejected",
        "provider": provider.name,
        "publicDsn": f"postgresql://{user}@{host}/{database}",
        "secretPresent": usable,
        "passwordEmbeddedInSource": False,
    }


def _provider_from_env() -> SecretProvider:
    kind = os.environ.get("SECRET_PROVIDER", "ccp").strip().lower()
    if kind == "ccp":
        client = CcpClient(os.environ["CCP_BASE_URL"])
        return CcpPasswordProvider(
            client,
            app_id=os.environ["CCP_APP_ID"],
            safe=os.environ["CCP_SAFE"],
            reason=os.environ.get("CCP_REASON", "payroll batch"),
        )
    if kind == "conjur":
        prefix = os.environ.get("CONJUR_API_PREFIX", "")
        client = ConjurClient(os.environ["CONJUR_APPLIANCE_URL"], api_prefix=prefix)
        account = os.environ["CONJUR_ACCOUNT"]
        jwt = os.environ.get("CONJUR_JWT")
        if jwt:
            client.authenticate_jwt(
                account=account,
                service_id=os.environ["CONJUR_SERVICE_ID"],
                jwt=jwt,
            )
        else:
            client.authenticate(
                account=account,
                login=os.environ["CONJUR_LOGIN"],
                api_key=os.environ["CONJUR_API_KEY"],
            )
        return ConjurVariableProvider(client, account=account)
    raise SystemExit(f"SECRET_PROVIDER must be ccp or conjur, not {kind!r}")


def main() -> int:
    provider = _provider_from_env()
    try:
        result = run(
            provider,
            user=os.environ.get("PAYROLL_DB_USER", "payroll_svc"),
            host=os.environ.get("PAYROLL_DB_HOST", "db-payroll.lab.example"),
            database=os.environ.get("PAYROLL_DB_NAME", "payroll"),
            secret_name=os.environ.get("PAYROLL_SECRET_NAME", "payroll-db"),
        )
    finally:
        close = getattr(provider, "close", None)
        if callable(close):
            close()
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if result["status"] == "ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
