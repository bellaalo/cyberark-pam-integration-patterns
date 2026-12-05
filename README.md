# pam-patterns

**Reference demo for IAM engineers.** A Python client and CLI for CyberArk Privileged Access Manager integration patterns: PVWA logon, bulk onboarding into Safes, time-boxed Safe membership, CPM rotation, human retrieve, and application retrieve through Central Credential Provider or Conjur.

This repository is a reference demo. It is not a CyberArk product, it is not affiliated with CyberArk, and it is not tied to any real environment or tenant. It does not ship live credentials. Tests mock HTTP. Hostnames in the samples use the reserved `.example` domain.

Point it at a lab only after you have read [docs/api-assumptions.md](docs/api-assumptions.md) and compared the paths with that PVWA's swagger (`/PasswordVault/swagger/docs/v1`).

## What it covers

| Pattern | Where |
| --- | --- |
| PVWA session: Logon, reuse, Logoff | `PvwaClient` |
| Onboard fictional accounts from a CSV, then ask the CPM to set the secret | `examples/accounts.csv`, `accounts onboard` |
| Safe membership, including a 24-hour just-in-time grant | `safes members grant`, [docs/jit-access.md](docs/jit-access.md) |
| Mark an account for immediate credential rotation | `accounts rotate` |
| Human retrieve with a reason (not for applications) | `accounts retrieve` |
| Application retrieve without a hardcoded password | CCP and Conjur clients, [examples/sample_app/payroll_job.py](examples/sample_app/payroll_job.py) |
| CI shape: GitHub OIDC JWT in, no long-lived API key | [examples/ci/github-actions-conjur-jwt.yml](examples/ci/github-actions-conjur-jwt.yml) (not a workflow that runs here) |
| Control crosswalk | [docs/nist-sp-800-53.md](docs/nist-sp-800-53.md) |

Version floor, path casing, and the doc pages those paths came from are in [docs/api-assumptions.md](docs/api-assumptions.md). Checked 5 December 2026 against the public "latest" pages. Practical minimum is PAM Self-Hosted PVWA 12.1 for 2nd gen Safe members, and 11.3 if you rely on `concurrentSession`.

## Install

```bash
python -m pip install -e ".[dev]"
pytest -q
```

Python 3.11 or 3.12. Runtime dependency is `httpx`. GitHub Actions runs ruff and pytest on 3.11 and 3.12 (`.github/workflows/ci.yml`). That workflow does not call CyberArk.

## CLI

Passwords and API keys are environment variables. There is no `--password` flag, so the secret does not land in shell history.

```bash
export PVWA_BASE_URL=https://pvwa.lab.example
export PVWA_USERNAME=svc-pam-automation
export PVWA_PASSWORD            # set in the shell or a secret store, not in git
export PVWA_AUTH_METHOD=Cyberark   # or LDAP or RADIUS

pam-patterns accounts onboard --csv examples/accounts.csv --dry-run
pam-patterns accounts list --safe App_Payroll
pam-patterns safes members grant --safe Unix_BreakGlass --member Ops-Tier1 --hours 4
pam-patterns accounts rotate --id 22_1
pam-patterns accounts retrieve --id 22_1 --reason "INC0012345 payroll host" 
```

`retrieve` prints the length, not the secret, unless you pass `--reveal`. Revealing writes the secret to stdout. Prefer not to.

OAuth, when the PVWA is configured as a resource server, replaces Logon:

```bash
export PVWA_OAUTH_TOKEN="$ACCESS_TOKEN"   # sent as Authorization: Bearer, plus X-CA-Authentication-Type: OAuth
```

Each command logs on, does the work, and logs off. The session token is not printed.

### Application secrets

CCP (POST, so the criteria are not in the URL):

```bash
export CCP_BASE_URL=https://ccp.lab.example
pam-patterns ccp get --app-id payroll-batch --safe App_Payroll --object payroll-db \
  --reason "payroll batch"
```

Conjur with a short-lived JWT (the CI pattern) or with a host API key:

```bash
export CONJUR_APPLIANCE_URL=https://conjur.lab.example
export CONJUR_ACCOUNT=demo-account
export CONJUR_SERVICE_ID=github
export CONJUR_JWT="$OIDC_TOKEN"
pam-patterns conjur get --variable payroll-db
```

Secrets Manager SaaS prefixes routes with `/api`. Set `CONJUR_API_PREFIX=api` for that deployment.

The sample job resolves the same secret and prints a public DSN only:

```bash
export SECRET_PROVIDER=ccp
export CCP_BASE_URL=https://ccp.lab.example
export CCP_APP_ID=payroll-batch
export CCP_SAFE=App_Payroll
python examples/sample_app/payroll_job.py
```

## Library

```python
from pam_patterns import PvwaClient

with PvwaClient("https://pvwa.lab.example") as pvwa:
    pvwa.logon("svc-pam-automation", password, method="Cyberark")
    page = pvwa.list_accounts(safe_name="App_Payroll")
    pvwa.change_credentials_now(page.accounts[0].id)
```

`with` logs off and closes the connection. One client, one thread, one session. The Logon token is sent back as `Authorization` unchanged; it is not base64-encoded a second time.

CSV rows become `AccountRequest` values. Leave `secret` empty so Add account omits it and Change credentials immediately asks the CPM to generate the first value. `platformId` is case-sensitive and must already exist on the PVWA. `WinServerLocal` is the id used in the Add account documentation. `UnixSSH` in the sample file is a placeholder for whatever id your platform catalog actually uses.

## Just-in-time access

Grant is a Safe membership with an expiration and without permission to view the secret. The operator connects with PSM (`useAccounts`) and the secret stays in the Vault. Details, the permission presets, and the sequence diagram are in [docs/jit-access.md](docs/jit-access.md).

```mermaid
sequenceDiagram
    participant Op as Operator
    participant CLI as pam-patterns
    participant PVWA as PVWA
    Op->>CLI: grant Ops-Tier1 for 4 hours, operator-use
    CLI->>PVWA: POST /PasswordVault/API/auth/Cyberark/Logon/
    CLI->>PVWA: POST /PasswordVault/API/Safes/{safeUrlId}/Members/
    Note over PVWA: membershipExpirationDate set, retrieveAccounts false
    CLI->>PVWA: POST /PasswordVault/API/Auth/Logoff/
```

## How the pieces fit

```mermaid
flowchart LR
    CLI[CLI and sample job] --> Lib[pam_patterns]
    Lib --> PVWA[PVWA REST]
    Lib --> CCP[Central Credential Provider]
    Lib --> Conjur[Conjur authn and secrets]
    PVWA --> CPM[CPM rotates out of band]
```

More diagrams are in [docs/architecture.md](docs/architecture.md).

## Controls

[docs/nist-sp-800-53.md](docs/nist-sp-800-53.md) maps these patterns to NIST SP 800-53 Revision 5 AC-2, AC-6, IA-5, and the related controls they actually touch (AC-3, AC-5, AU-2, AU-3, AU-12, SC-8, SC-28, IA-2). The page says what this demo does and what a real tenant would still have to show. It is not an assessment.

## Safety properties worth reading in the code

- `https` only. Credentials in the URL are rejected.
- Redirects are not followed, so a 302 cannot replay `Authorization` to another host.
- `HTTP_PROXY` is ignored unless `proxy=` is passed.
- Query spaces are encoded as `%20`. CyberArk documents `+` as unsupported in URL values, and the default encoder would have used `+`.
- API errors copy `ErrorCode` and `ErrorMessage` only. Request bodies are never put on the exception.
- `repr` of a CCP result masks `Content`.

## Layout

```
src/pam_patterns/     client, CLI, CSV onboarding
examples/accounts.csv fictional inventory, no secrets
examples/sample_app/  payroll job that fetches at runtime
examples/ci/          reference GitHub Actions file, not enabled
docs/                 API assumptions, JIT design, NIST crosswalk, diagrams
tests/                mocked HTTP only
```

## License

[MIT](LICENSE).
