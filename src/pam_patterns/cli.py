"""Command line for the reference PAM client.

Each PVWA invocation logs on, does one piece of work, and logs off. The session
token is not printed. Passwords and API keys are read from the environment,
never from argv, so they stay out of shell history and process listings.

``accounts retrieve`` and the provider ``get`` commands mask the secret unless
``--reveal`` is set. Revealing writes the secret to stdout; do that only where
the output is masked by the caller (for example GitHub Actions ``::add-mask::``).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta

from pam_patterns import __version__
from pam_patterns.ccp import CcpClient
from pam_patterns.conjur import ConjurClient
from pam_patterns.errors import ApiError, ConfigError, PamError, SecretUnavailable, UsageError
from pam_patterns.onboard import load_account_requests, onboard_accounts, plan_onboard
from pam_patterns.permissions import PRESETS
from pam_patterns.pvwa import PvwaClient

DISCLAIMER = "Reference demo only. Not a CyberArk product and not tied to any real environment."


def _print(payload: object) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _require_env(name: str) -> str:
    value = _env(name)
    if value is None:
        raise UsageError(f"Set {name}")
    return value


def _tls_verify(ca_var: str, insecure_var: str) -> bool | str:
    ca = _env(ca_var)
    raw = _env(insecure_var)
    insecure = raw is not None and raw.lower() in {"0", "false", "no"}
    if ca and insecure:
        raise ConfigError(f"Set {ca_var} or {insecure_var}=false, not both")
    if insecure:
        return False
    if ca:
        return ca
    return True


def build_pvwa_from_env() -> PvwaClient:
    return PvwaClient(
        _require_env("PVWA_BASE_URL"), verify=_tls_verify("PVWA_CA_BUNDLE", "PVWA_TLS_VERIFY")
    )


def build_ccp_from_env() -> CcpClient:
    cert: str | tuple[str, str] | None = None
    cert_path = _env("CCP_CLIENT_CERT")
    key_path = _env("CCP_CLIENT_KEY")
    if cert_path and key_path:
        cert = (cert_path, key_path)
    elif cert_path:
        cert = cert_path
    elif key_path:
        raise ConfigError("CCP_CLIENT_KEY requires CCP_CLIENT_CERT")
    return CcpClient(
        _require_env("CCP_BASE_URL"),
        verify=_tls_verify("CCP_CA_BUNDLE", "CCP_TLS_VERIFY"),
        cert=cert,
    )


def build_conjur_from_env() -> ConjurClient:
    prefix = _env("CONJUR_API_PREFIX") or ""
    return ConjurClient(
        _require_env("CONJUR_APPLIANCE_URL"),
        api_prefix=prefix,
        verify=_tls_verify("CONJUR_CA_BUNDLE", "CONJUR_TLS_VERIFY"),
    )


def _with_pvwa(factory: Callable[[], PvwaClient], work: Callable[[PvwaClient], int]) -> int:
    client = factory()
    try:
        method = _env("PVWA_AUTH_METHOD") or "Cyberark"
        if _env("PVWA_OAUTH_TOKEN"):
            client.use_oauth_token(_require_env("PVWA_OAUTH_TOKEN"))
        else:
            client.logon(
                _require_env("PVWA_USERNAME"),
                _require_env("PVWA_PASSWORD"),
                method=method,
            )
        return work(client)
    finally:
        client.close()


def _secret_payload(*, revealed: bool, secret: str, **fields: object) -> dict[str, object]:
    payload: dict[str, object] = {"revealed": revealed, "length": len(secret), **fields}
    if revealed:
        payload["secret"] = secret
    return payload


def _cmd_onboard(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    rows = load_account_requests(args.csv)
    if args.dry_run:
        _print({"dryRun": True, "plan": plan_onboard(rows, rotate=not args.no_rotate)})
        return 0

    def work(client: PvwaClient) -> int:
        report = onboard_accounts(client, rows, rotate=not args.no_rotate)
        _print(report.to_public_dict())
        return 4 if report.failed else 0

    return _with_pvwa(factory, work)


def _cmd_accounts_list(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        if args.safe and args.filter:
            raise UsageError("Pass --safe or --filter, not both")
        if args.all and args.filter:
            raise UsageError("Do not combine --all with --filter")
        if args.all:
            accounts = client.iter_accounts(
                safe_name=args.safe, search=args.search, limit=args.limit
            )
            _print({"accounts": [account.to_public_dict() for account in accounts]})
        else:
            page = client.list_accounts(
                safe_name=args.safe,
                search=args.search,
                filter_expression=args.filter,
                offset=args.offset,
                limit=args.limit,
            )
            _print(
                {
                    "count": page.count,
                    "accounts": [account.to_public_dict() for account in page.accounts],
                }
            )
        return 0

    return _with_pvwa(factory, work)


def _cmd_accounts_get(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        _print(client.get_account(args.id).to_public_dict())
        return 0

    return _with_pvwa(factory, work)


def _cmd_rotate(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        client.change_credentials_now(args.id, change_entire_group=args.entire_group)
        _print(
            {
                "accountId": args.id,
                "changeAccepted": True,
                "changeEntireGroup": args.entire_group,
                "note": "PVWA accepted the change. CPM rotates asynchronously.",
            }
        )
        return 0

    return _with_pvwa(factory, work)


def _cmd_retrieve(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        secret = client.retrieve_password(
            args.id,
            reason=args.reason,
            ticket_id=args.ticket_id,
            ticketing_system=args.ticketing_system,
            action_type=args.action,
        )
        _print(_secret_payload(revealed=args.reveal, secret=secret, accountId=args.id))
        return 0

    return _with_pvwa(factory, work)


def _cmd_safes_list(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        safes = client.list_safes(search=args.search, offset=args.offset, limit=args.limit)
        _print({"safes": [safe.to_public_dict() for safe in safes]})
        return 0

    return _with_pvwa(factory, work)


def _cmd_members_list(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        members = client.list_members(args.safe, offset=args.offset, limit=args.limit)
        _print({"members": [member.to_public_dict() for member in members]})
        return 0

    return _with_pvwa(factory, work)


def _expires_at(args: argparse.Namespace) -> datetime:
    if (args.hours is None) == (args.minutes is None):
        raise UsageError("Pass exactly one of --hours or --minutes")
    if args.hours is not None:
        if not 1 <= args.hours <= 24:
            raise UsageError("--hours must be from 1 to 24")
        delta = timedelta(hours=args.hours)
    else:
        if not 1 <= args.minutes <= 24 * 60:
            raise UsageError("--minutes must be from 1 to 1440")
        delta = timedelta(minutes=args.minutes)
    return datetime.now(UTC) + delta


def _cmd_grant(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        member = client.grant_timeboxed_membership(
            args.safe,
            args.member,
            expires_at=_expires_at(args),
            member_type=args.member_type,
            preset=args.preset,
        )
        _print(member.to_public_dict())
        return 0

    return _with_pvwa(factory, work)


def _cmd_remove_member(args: argparse.Namespace, factory: Callable[[], PvwaClient]) -> int:
    def work(client: PvwaClient) -> int:
        client.remove_member(args.safe, args.member)
        _print({"safeUrlId": args.safe, "memberName": args.member, "removed": True})
        return 0

    return _with_pvwa(factory, work)


def _cmd_ccp_get(args: argparse.Namespace, factory: Callable[[], CcpClient]) -> int:
    client = factory()
    try:
        secret = client.get_password(
            app_id=args.app_id,
            safe=args.safe,
            object_name=args.object,
            username=args.username,
            address=args.address,
            reason=args.reason,
            method=args.http_method,
        )
    finally:
        client.close()
    _print(
        _secret_payload(
            revealed=args.reveal,
            secret=secret.content,
            provider="ccp",
            userName=secret.user_name,
            address=secret.address,
            passwordChangeInProcess=secret.password_change_in_process,
        )
    )
    return 0


def _cmd_conjur_get(args: argparse.Namespace, factory: Callable[[], ConjurClient]) -> int:
    client = factory()
    try:
        account = _require_env("CONJUR_ACCOUNT")
        jwt = _env("CONJUR_JWT")
        api_key = _env("CONJUR_API_KEY")
        if jwt and api_key:
            raise UsageError("Set CONJUR_JWT or CONJUR_API_KEY, not both")
        if jwt:
            client.authenticate_jwt(
                account=account,
                service_id=_require_env("CONJUR_SERVICE_ID"),
                jwt=jwt,
                host_id=_env("CONJUR_HOST_ID"),
            )
        elif api_key:
            client.authenticate(
                account=account,
                login=_require_env("CONJUR_LOGIN"),
                api_key=api_key,
            )
        else:
            raise UsageError("Set CONJUR_JWT (preferred for CI) or CONJUR_LOGIN and CONJUR_API_KEY")
        secret = client.get_secret(account=account, identifier=args.variable)
    finally:
        client.close()
    _print(
        _secret_payload(
            revealed=args.reveal, secret=secret, provider="conjur", variable=args.variable
        )
    )
    return 0


def _add_pvwa_auth_note(parser: argparse.ArgumentParser) -> None:
    parser.epilog = (
        "Password auth: PVWA_BASE_URL, PVWA_USERNAME, PVWA_PASSWORD, optional PVWA_AUTH_METHOD "
        "(Cyberark, LDAP, RADIUS). OAuth: PVWA_BASE_URL and PVWA_OAUTH_TOKEN. "
        "The password is not accepted as a flag."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pam-patterns",
        description=DISCLAIMER,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__} — {DISCLAIMER}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    accounts = sub.add_parser("accounts", help="Onboard, list, rotate, or retrieve accounts")
    account_sub = accounts.add_subparsers(dest="accounts_command", required=True)

    onboard = account_sub.add_parser("onboard", help="Create accounts from a CSV of fictional rows")
    onboard.add_argument("--csv", required=True, help="Path to the CSV")
    onboard.add_argument(
        "--dry-run", action="store_true", help="Print the plan and do not call PVWA"
    )
    onboard.add_argument(
        "--no-rotate",
        action="store_true",
        help="Do not mark new accounts for an immediate CPM change",
    )
    onboard.set_defaults(handler=_cmd_onboard)
    _add_pvwa_auth_note(onboard)

    listing = account_sub.add_parser("list", help="List accounts in a Safe or by search")
    listing.add_argument("--safe", help="Safe name. Sent as filter safeName eq <name>")
    listing.add_argument("--search")
    listing.add_argument("--filter", help="Raw PVWA filter. Do not combine with --safe")
    listing.add_argument("--offset", type=int, default=0)
    listing.add_argument("--limit", type=int, default=50)
    listing.add_argument("--all", action="store_true", help="Follow offset/limit pages")
    listing.set_defaults(handler=_cmd_accounts_list)

    get_account = account_sub.add_parser("get", help="Get one account by id")
    get_account.add_argument("--id", required=True)
    get_account.set_defaults(handler=_cmd_accounts_get)

    rotate = account_sub.add_parser("rotate", help="Ask the CPM to change credentials now")
    rotate.add_argument("--id", required=True)
    rotate.add_argument("--entire-group", action="store_true")
    rotate.set_defaults(handler=_cmd_rotate)

    retrieve = account_sub.add_parser(
        "retrieve",
        help="Human retrieve. Applications should use ccp or conjur instead",
    )
    retrieve.add_argument("--id", required=True)
    retrieve.add_argument("--reason", required=True)
    retrieve.add_argument("--ticket-id")
    retrieve.add_argument("--ticketing-system")
    retrieve.add_argument("--action", default="show", choices=("show", "copy", "connect"))
    retrieve.add_argument("--reveal", action="store_true", help="Write the secret to stdout")
    retrieve.set_defaults(handler=_cmd_retrieve)

    safes = sub.add_parser("safes", help="List safes or manage members")
    safe_sub = safes.add_subparsers(dest="safes_command", required=True)
    safe_list = safe_sub.add_parser("list", help="List safes the caller can see")
    safe_list.add_argument("--search")
    safe_list.add_argument("--offset", type=int, default=0)
    safe_list.add_argument("--limit", type=int, default=50)
    safe_list.set_defaults(handler=_cmd_safes_list)

    members = safe_sub.add_parser("members", help="Safe membership")
    member_sub = members.add_subparsers(dest="members_command", required=True)
    member_list = member_sub.add_parser("list", help="List members of a Safe")
    member_list.add_argument("--safe", required=True, help="safeUrlId")
    member_list.add_argument("--offset", type=int, default=0)
    member_list.add_argument("--limit", type=int, default=50)
    member_list.set_defaults(handler=_cmd_members_list)

    grant = member_sub.add_parser("grant", help="Time-box a member (just-in-time Safe membership)")
    grant.add_argument("--safe", required=True, help="safeUrlId")
    grant.add_argument("--member", required=True)
    grant.add_argument("--hours", type=int)
    grant.add_argument("--minutes", type=int)
    grant.add_argument("--preset", default="operator-use", choices=tuple(sorted(PRESETS)))
    grant.add_argument("--member-type", default="User", choices=("User", "Group"))
    grant.set_defaults(handler=_cmd_grant)

    remove = member_sub.add_parser("remove", help="Remove a Safe member")
    remove.add_argument("--safe", required=True)
    remove.add_argument("--member", required=True)
    remove.set_defaults(handler=_cmd_remove_member)

    ccp = sub.add_parser("ccp", help="Central Credential Provider GetPassword")
    ccp_sub = ccp.add_subparsers(dest="ccp_command", required=True)
    ccp_get = ccp_sub.add_parser("get", help="Retrieve one application secret")
    ccp_get.add_argument("--app-id", required=True)
    ccp_get.add_argument("--safe")
    ccp_get.add_argument("--object", dest="object")
    ccp_get.add_argument("--username")
    ccp_get.add_argument("--address")
    ccp_get.add_argument("--reason")
    ccp_get.add_argument("--http-method", default="POST", choices=("POST", "GET"))
    ccp_get.add_argument("--reveal", action="store_true")
    ccp_get.set_defaults(handler=_cmd_ccp_get)

    conjur = sub.add_parser("conjur", help="Conjur API-key or JWT authentication, then a variable")
    conjur_sub = conjur.add_subparsers(dest="conjur_command", required=True)
    conjur_get = conjur_sub.add_parser("get", help="Retrieve one variable")
    conjur_get.add_argument("--variable", required=True, help="Variable id, for example payroll-db")
    conjur_get.add_argument("--reveal", action="store_true")
    conjur_get.set_defaults(handler=_cmd_conjur_get)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    pvwa_factory: Callable[[], PvwaClient] | None = None,
    ccp_factory: Callable[[], CcpClient] | None = None,
    conjur_factory: Callable[[], ConjurClient] | None = None,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2
    pvwa_factory = pvwa_factory or build_pvwa_from_env
    ccp_factory = ccp_factory or build_ccp_from_env
    conjur_factory = conjur_factory or build_conjur_from_env
    try:
        handler: Callable[..., int] = args.handler
        if handler is _cmd_ccp_get:
            return handler(args, ccp_factory)
        if handler is _cmd_conjur_get:
            return handler(args, conjur_factory)
        return handler(args, pvwa_factory)
    except (UsageError, ConfigError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except SecretUnavailable as exc:
        print(str(exc), file=sys.stderr)
        return 5
    except ApiError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except PamError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
