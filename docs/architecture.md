# Architecture

Reference layout for this repository. The boxes are processes and documented HTTP APIs. They are not a network diagram of a real deployment, and no tenant is wired up.

![Reference layout of callers, pam_patterns clients, and documented APIs](diagrams/architecture-layout.png)

[Editable draw.io source](diagrams/architecture-layout.drawio)

Human and workload paths stay apart. A person logs on to PVWA. A workload presents an AppID or a short-lived JWT and never receives the PVWA session token.

![Workload secret retrieval through CCP or Conjur](diagrams/workload-secret-retrieval.png)

[Editable draw.io source](diagrams/workload-secret-retrieval.drawio)

The sample job holds the secret in memory only long enough to confirm it arrived. Its result document reports status, provider, a public DSN, and whether a secret was present. It does not print the password.

Bulk onboarding is one session and one Add account per CSV row. Rows are fictional and, in the sample file, have no secret. The CPM is asked to generate the first value.

![Bulk onboarding from a fictional CSV](diagrams/bulk-onboarding.png)

[Editable draw.io source](diagrams/bulk-onboarding.drawio)

A row that PVWA rejects is recorded and the next row still runs. The CSV is not the PVWA bulk-upload API. It is a readable inventory an engineer can review in git, with secrets kept out of the file.
