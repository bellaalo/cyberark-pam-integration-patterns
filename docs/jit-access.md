# Just-in-time privileged access

This is a design note for the reference client. It describes a pattern you can implement with documented PVWA Safe membership, not a claim that a particular tenant is configured this way. No real environment is attached to this repository.

## The problem

A standing Safe membership with `retrieveAccounts` is a standing credential. The person, or anyone who later uses that identity, can read the secret whenever they want. That fails least privilege (AC-6) and makes temporary or emergency access (AC-2(2)) look the same as permanent access.

Just-in-time access in this design means three things at once:

1. The Vault identity is not a member of the Safe before the window, or the membership is already expired.
2. The membership that gets added can **use** the account through PSM and cannot **show** the secret, unless a named break-glass preset is chosen.
3. The membership has `membershipExpirationDate` in the future, and the CPM is asked to rotate the credential when the operation is done.

The PVWA field that makes the window enforceable is `membershipExpirationDate` on Add Safe member. The UI documents the same idea: membership expiration is off until an administrator sets a date.

## What the client does

`PvwaClient.grant_timeboxed_membership` calls:

```http
POST /PasswordVault/API/Safes/{safeUrlId}/Members/
```

with:

- `memberType` of `User` or `Group`
- `searchIn` defaulting to `Vault`
- `membershipExpirationDate` as a Unix timestamp
- a full permission map, so every undocumented omission is an explicit `false`

The CLI caps the window at 24 hours (`--hours` 1–24 or `--minutes` 1–1440). The library accepts any timezone-aware instant in the future so a test can pin the timestamp. The default preset is `operator-use`:

| Permission | operator-use | break-glass-retrieve | approver | auditor |
| --- | --- | --- | --- | --- |
| useAccounts | yes | yes | no | no |
| retrieveAccounts | no | yes | no | no |
| listAccounts | yes | yes | yes | yes |
| viewSafeMembers | yes | yes | yes | yes |
| viewAuditLog | no | no | yes | yes |
| requestsAuthorizationLevel1 | no | no | yes | no |
| manageSafe, manageSafeMembers, accessWithoutConfirmation | no | no | no | no |

`accessWithoutConfirmation` stays false in every preset. If Master Policy requires dual control, the Safe can still demand an approval even after the membership exists. This client does **not** call the incoming-request confirm APIs. Those workflows stay in PVWA. Confirm the request resource names on the swagger for your version before automating approvals; they are intentionally out of this demo.

`break-glass-retrieve` is the exception that can show the secret. Pair it with a reason, a ticket id, and `change_credentials_now` so the value that was shown is not the value that remains.

These presets are not a copy of a PVWA factory template. A real Safe also has CPM and PVWAAppUsers as members. Do not remove those when you remove a person's expired membership.

## Sequence

```mermaid
sequenceDiagram
    participant Op as Operator
    participant CLI as pam-patterns
    participant PVWA as PVWA
    participant PSM as PSM
    participant CPM as CPM

    Op->>CLI: grant Ops-Tier1 on Unix_BreakGlass for 4h
    CLI->>PVWA: POST /API/auth/Cyberark/Logon/
    PVWA-->>CLI: session token
    CLI->>PVWA: POST /API/Safes/Unix_BreakGlass/Members/ (operator-use, expiration)
    PVWA-->>CLI: member
    CLI->>PVWA: POST /API/Auth/Logoff/
    Op->>PSM: connect, within the window
    Note over Op,PSM: useAccounts only. The secret is not shown.
    PSM-->>Op: session on the target
    Op->>CLI: rotate the account
    CLI->>PVWA: POST /API/Accounts/{id}/Change/
    PVWA->>CPM: change to a new random value
```

Removal is explicit as well as timed. `DELETE /PasswordVault/API/Safes/{safeUrlId}/Members/{memberName}/` drops the member before the timestamp if the work finished early. That is the AC-2(3) side of the same pattern: access ends when the purpose ends, not only when a clock fires.

## Patterns that belong next to this one

**PSM without retrieve.** `useAccounts` without `retrieveAccounts` is the ordinary privileged session. The person operates the target and never handles the secret. Prefer this over retrieve.

**One-time password.** Master Policy can require one-time access so a retrieve checks the credential out and the CPM changes it afterward. `accounts retrieve` is still the human API. CyberArk's own page says applications should not use it. Follow a human retrieve with `accounts rotate` when the policy does not already change it.

**Target-side JIT.** PAM can provision a local privileged account for a PSM session and remove it on the target when the session ends. That is platform and PSM configuration. This client has no method for it, because it is not a single accounts or safes call.

**Application access is a different flow.** A workload does not get a time-boxed human membership and then call retrieve. It authenticates as its own AppID (CCP) or host (Conjur JWT) and reads one object. See the sample payroll job and `examples/ci/github-actions-conjur-jwt.yml`. The CI example is not registered as a workflow in this repository.

## Failure modes

| What you see | What it usually means |
| --- | --- |
| Logon HTTP 401 | The automation user, or the second factor, was rejected. A RADIUS challenge is not completed by this client. |
| HTTP 403 on Add Safe member | The caller lacks Manage Safe members, or it is trying to grant a permission it does not itself hold. PVWA only lets a member grant permissions it has. |
| Membership already exists | Add fails. Update the expiration with `update_member`, or remove and add. Update is in the library; the CLI exposes grant and remove. |
| Change returns 403 | The caller lacks Initiate CPM password management operations, or the platform has no CPM. |
| Change returns 200 and the target password is unchanged | Expected for a while. The REST call marks the account. The CPM changes it out of band. |
| Session calls start failing near 20 minutes | The Vault session expired. Log on again. Do not cache the token in a file. |
| CCP `PasswordChangeInProcess: true` | This client raises `SecretUnavailable` so a job does not read a secret mid-rotation. |

## What not to do

- Do not put a break-glass password in a ticket, a wiki, or a CI variable "temporarily".
- Do not grant `retrieveAccounts` and `manageSafeMembers` to the same standing group.
- Do not use the Vault admin that onboards accounts as the identity that applications use to read them.
- Do not treat `membershipExpirationDate: null` as JIT. Null is standing access. The grant helper refuses a timestamp that is not in the future.
