# Architecture

Reference layout for this repository. The boxes are processes and documented HTTP APIs. They are not a network diagram of a real deployment, and no tenant is wired up.

```mermaid
flowchart LR
    subgraph callers [Callers]
        CLI[pam-patterns CLI]
        App[sample payroll job]
        CI[CI example, not enabled]
    end

    subgraph lib [pam_patterns]
        PVWA[PvwaClient]
        CCP[CcpClient]
        Conjur[ConjurClient]
    end

    subgraph documented [Documented APIs, not contacted by tests]
        P[PVWA /PasswordVault/API]
        C[CCP /AIMWebService/api/Accounts]
        J[Conjur authn and secrets]
        CPM[CPM, asynchronous]
    end

    CLI --> PVWA
    CLI --> CCP
    CLI --> Conjur
    App --> CCP
    App --> Conjur
    CI --> Conjur
    PVWA --> P
    CCP --> C
    Conjur --> J
    P --> CPM
```

Human and workload paths stay apart. A person logs on to PVWA. A workload presents an AppID or a short-lived JWT and never receives the PVWA session token.

```mermaid
sequenceDiagram
    participant Job as payroll job
    participant Lib as CcpClient or ConjurClient
    participant Provider as CCP or Conjur

    Job->>Lib: get("payroll-db")
    alt CCP
        Lib->>Provider: POST /AIMWebService/api/Accounts
        Note over Lib,Provider: AppID, Safe, Object, Reason
    else Conjur JWT
        Lib->>Provider: POST /authn-jwt/{service}/{account}/authenticate
        Provider-->>Lib: access token, about 8 minutes
        Lib->>Provider: GET /secrets/{account}/variable/payroll-db
    end
    Provider-->>Lib: secret
    Lib-->>Job: secret, held in memory
    Note over Job: Result JSON has length and a public DSN only
```

Bulk onboarding is one session and one Add account per CSV row. Rows are fictional and, in the sample file, have no secret. The CPM is asked to generate the first value.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant CLI as pam-patterns
    participant PVWA as PVWA
    participant CPM as CPM

    Op->>CLI: accounts onboard examples/accounts.csv
    CLI->>PVWA: POST /API/auth/Cyberark/Logon/
    loop each fictional row
        CLI->>PVWA: POST /API/Accounts
        CLI->>PVWA: POST /API/Accounts/{id}/Change/
        PVWA->>CPM: mark for random change
    end
    CLI->>PVWA: POST /API/Auth/Logoff/
```

A row that PVWA rejects is recorded and the next row still runs. The CSV is not the PVWA bulk-upload API. It is a readable inventory an engineer can review in git, with secrets kept out of the file.
