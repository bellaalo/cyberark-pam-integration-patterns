# API assumptions

Checked against the public CyberArk documentation set on **5 December 2026**.
Nothing in this repository was executed against a live Vault, Privilege Cloud tenant, Central Credential Provider, or Conjur server. Tests use mocked HTTP.

This is a reference demo. It is not a CyberArk product and it is not tied to any real environment.

## What the client targets

| Topic | Assumption |
| --- | --- |
| Product | PAM Self-Hosted PVWA, 2nd generation REST under `/PasswordVault/API`. Privilege Cloud exposes the same shape; it was not called. |
| Practical minimum | PVWA **12.1**. That release added the 2nd gen Add Safe member API. `concurrentSession` on Logon needs Vault and PVWA **11.3** or newer. |
| Not called | 1st generation routes under `/PasswordVault/WebServices/PIMServices.svc` and `CyberArkAuthenticationService.svc`. |
| Swagger | A running PVWA publishes `/PasswordVault/swagger/docs/v1`. Compare that document with this file before using a lab, because a site can be behind `latest`. |
| Session length | Logon documents a default session of about 20 minutes. Log off when the work is done. Reuse one session inside a process; do not log on per request. |
| TLS | `https` only. Redirects are not followed. `HTTP_PROXY` is ignored unless you pass `proxy=`. |

## Authentication header

Logon returns a JSON string. That string **is** the session token. Later calls send it in `Authorization` with no `Bearer` prefix and without base64-encoding it again. The PVWA pages describe the header as "the token that identifies the session, encoded in BASE 64". That describes the token Logon already returned.

OAuth is different and optional. The [OAuth 2.0 authentication](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pas%20inst/oauth2-authentication.htm) example skips Logon and sends:

```http
Authorization: Bearer <access-token>
X-CA-Authentication-Type: OAuth
```

`use_oauth_token` follows that example. It does not call Logoff.

## Logon path casing

The Logon page publishes lowercase `auth` and `Cyberark`:

- `POST /PasswordVault/API/auth/Cyberark/Logon/`
- `POST /PasswordVault/API/auth/LDAP/Logon/`
- `POST /PasswordVault/API/auth/RADIUS/Logon/`
- `POST /PasswordVault/API/auth/Windows/Logon/` (documented, **not implemented**)

The Logoff page publishes a capital `Auth`:

- `POST /PasswordVault/API/Auth/Logoff/`

This client uses those strings as published. IIS often treats them as the same path; a case-sensitive proxy will not. Windows logon depends on the IIS Windows identity, so this client refuses `method="Windows"` instead of posting a password body there. RADIUS is sent as the same JSON body. An interactive RADIUS challenge is returned as an API error and is not completed.

The JSON body is `username`, `password`, and `concurrentSession`. This client defaults `concurrentSession` to `true` so an automation logon does not drop another session for the same user. The API default is `false`. `newPassword` is not sent.

## Accounts, rotation, and human retrieve

| Behavior | What the docs say | What this client does |
| --- | --- | --- |
| Add account | `POST /PasswordVault/API/Accounts`. `platformId` and `safeName` are mandatory. `platformId` is case-sensitive. `secretType` is `Password` or `key`. | Same. `secret` is omitted when the CSV cell is empty. |
| Get accounts | `GET /PasswordVault/API/Accounts` with `offset` (default 0) and `limit` (default 50, maximum 1000). One documented filter example is `safename = mySafe`. | `--safe` sends `filter=safeName eq <name>`, the same `eq` style as the Safe member filters. A raw filter is passed through. Pages use `offset` and `limit` only. `nextLink` is ignored so a response cannot send the client to another host. |
| Get account | `GET /PasswordVault/API/Accounts/{id}/` | Same, with the id URL-encoded. |
| Retrieve | `POST /PasswordVault/API/Accounts/{id}/Password/Retrieve/`. The response is a JSON string. Official text says this method is for **human** use. Applications should use Credential Providers. | Same path. A reason is required by this client even when Master Policy does not require one. `ActionType` is `show`, `copy`, or `connect`. |
| Change now | `POST /PasswordVault/API/Accounts/{id}/Change/` with body `{"ChangeEntireGroup": true}`. The documented default of that flag is true. The call asks the CPM to change the credential; it does not return the new value. | Same path and JSON key. This client sends `false` unless asked, so a group is not rotated by accident. |

Permissions the docs attach to these calls: Add account needs Add account plus Update password or Update password properties; list and get need List accounts; change needs Initiate CPM password management operations.

## Safes and members

`safeUrlId` is the id used in Safe URLs. For a simple name it matches `safeName`. When the name has characters that are encoded, list safes and use the returned `safeUrlId`.

`membershipExpirationDate` is sent as a Unix timestamp in seconds. That matches the integer in the Add Safe member and Update Safe member examples (`1667472534`, `1234567`). The parameter type is documented as DateTime. Confirm the field on your swagger if a lab rejects the integer.

The Add Safe member parameter table names the field `memberType`. The sample body on that page uses `MemberType`. This client sends `memberType`.

Member names cannot contain `\ / : * < > " | ? % & +`, which is the set in the Update Safe member page. `+`, `&`, and `%` are also excluded from URL values generally. This client rejects them instead of encoding them. `@` is allowed and is encoded as `%40`, with a trailing slash, which is the pattern the docs show for `user@cyber.com`.

Delete Safe member was read from the Privilege Cloud page `DELETE /PasswordVault/API/Safes/{SafeUrlId}/Members/{MemberName}/`. Self-hosted 12.2 release notes list a Delete Safe member API on the same 2nd gen resource. The self-hosted HTML page did not return a body during this check, so confirm the verb on your PVWA swagger before using `remove` against a lab.

Safe member calls need Manage Safe members, except list, which needs View Safe members.

## Query encoding

CyberArk says `+`, `&`, and `%` are not supported in URL values. `httpx` would encode a space in a query as `+`. This client encodes query strings with `%20` so a filter such as `safeName eq App_Payroll` stays free of `+`.

## Central Credential Provider

`POST /AIMWebService/api/Accounts` is the default. The POST page describes it as the more secure GetPassword call because the criteria are not placed in the URL. GET is available with `--http-method GET` and is documented on the GET page.

The body or query must include `AppID` and at least one other criterion (`Safe`, `Object`, `UserName`, `Address`, `Database`, `Folder`, or `Query`). The response field `Content` is the secret. `UserName`, `Address`, `Database`, and `PasswordChangeInProcess` are read when present. This client fails closed when `PasswordChangeInProcess` is JSON `true`.

CCP authentication is an IIS concern (client certificate or an OS user). Pass a certificate path with `cert=` or `CCP_CLIENT_CERT`. Integrated Windows authentication is not implemented.

The spaced parameter names on the CCP page (`Connection Timeout`, `FailRequest OnPassword Change`) are not sent.

## Conjur-style retrieval

| Call | Path | Notes |
| --- | --- | --- |
| API key | `POST /authn/{account}/{login}/authenticate` | Header `Accept-Encoding: base64`. The body is the raw API key. A host login `host/payroll` is one encoded segment, `host%2Fpayroll`. |
| JWT | `POST /authn-jwt/{service-id}/{account}/authenticate` | Header `Content-Type: application/x-www-form-urlencoded` and `Accept-Encoding: base64`. Body `jwt=<token>`. Optional host id is an extra encoded segment. This is the GitHub Actions OIDC shape. |
| Read | `GET /secrets/{account}/variable/{identifier}` | Header `Authorization: Token token="<access token>"`. The identifier is one encoded segment, so `prod/db/password` is `prod%2Fdb%2Fpassword`. |

Access tokens expire after 8 minutes. Secrets Manager SaaS puts these routes under `/api`; pass `api_prefix="api"` (or `CONJUR_API_PREFIX=api`). Self-hosted and Conjur Open Source use no prefix.

## Endpoint index

Paths below are the strings in `pam_patterns.endpoints.VERIFIED_ENDPOINTS`.

| Operation | Method | Path | Documentation |
| --- | --- | --- | --- |
| logon-cyberark | POST | `/PasswordVault/API/auth/Cyberark/Logon/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm |
| logon-ldap | POST | `/PasswordVault/API/auth/LDAP/Logon/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm |
| logon-radius | POST | `/PasswordVault/API/auth/RADIUS/Logon/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logon_v10.htm |
| logoff | POST | `/PasswordVault/API/Auth/Logoff/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/cyberark%20authentication%20-%20logoff_v10.htm |
| add-account | POST | `/PasswordVault/API/Accounts` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/add%20account%20v10.htm |
| get-accounts | GET | `/PasswordVault/API/Accounts` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/getaccounts.htm |
| get-account | GET | `/PasswordVault/API/Accounts/{id}/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/get%20account%20details.htm |
| retrieve-password | POST | `/PasswordVault/API/Accounts/{id}/Password/Retrieve/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/getpasswordvaluev10.htm |
| change-credentials | POST | `/PasswordVault/API/Accounts/{id}/Change/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/change-credentials-immediately.htm |
| list-safes | GET | `/PasswordVault/API/Safes/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/safes%20web%20services%20-%20list%20safes.htm |
| list-safe-members | GET | `/PasswordVault/API/Safes/{safeUrlId}/Members/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/sdk/safe%20members%20ws%20-%20list%20safe%20members.htm |
| add-safe-member | POST | `/PasswordVault/API/Safes/{safeUrlId}/Members/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/add%20safe%20member.htm |
| update-safe-member | PUT | `/PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/` | https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/update%20safe%20member.htm |
| delete-safe-member | DELETE | `/PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/` | https://docs.cyberark.com/privilege-cloud-standard/latest/en/webservices/delete%20safe%20member/ |
| ccp-get-password | POST | `/AIMWebService/api/Accounts` | https://docs.cyberark.com/credential-providers/latest/en/content/ccp/calling-the-web-service-using-rest_post.htm |
| conjur-api-key-auth | POST | `/authn/{account}/{login}/authenticate` | https://docs.cyberark.com/secrets-manager-sh/13.5/en/content/developer/conjur_api_api-key-authn.htm |
| conjur-jwt-auth | POST | `/authn-jwt/{service-id}/{account}/authenticate` | https://docs.cyberark.com/conjur-open-source/latest/en/content/operations/services/cjr-authn-jwt.htm |
| conjur-retrieve-secret | GET | `/secrets/{account}/variable/{identifier}` | https://docs.cyberark.com/conjur-open-source/latest/en/content/developer/conjur_api_retrieve_secret.htm |

Also documented and not used as a password logon: `/PasswordVault/API/auth/Windows/Logon/`.

CCP GET is documented at https://docs.cyberark.com/credential-providers/latest/en/content/ccp/calling-the-web-service-using-rest.htm.

The REST overview, including the authorization header rule and the swagger path, is https://docs.cyberark.com/pam-self-hosted/latest/en/content/webservices/implementing%20privileged%20account%20security%20web%20services%20.htm.
