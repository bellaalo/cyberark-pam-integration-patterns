# NIST SP 800-53 Revision 5 crosswalk

This table maps the **patterns in this reference demo** to control objectives in NIST SP 800-53 Revision 5. It is an engineering crosswalk for a portfolio project. It is not an authorization package, a System Security Plan, or evidence that any real system meets a control.

A real assessment still has to examine the tenant: Master Policy, platforms, Safe ACLs, CPM reachability, dual control, audit shipping, and who can log on to PVWA. This repository has none of those.

| Control | Title | Where this reference touches it | What a real tenant still has to show |
| --- | --- | --- | --- |
| AC-2 | Account Management | CSV onboarding creates privileged accounts in a named Safe. List and get support an inventory. Safe member add and remove are the join and leave path. | The system of record for joiners, movers, and leavers, and that every privileged account is in a Safe an owner reviews. |
| AC-2(1) | Automated System Account Management | One Logon, then many Add account calls, then Logoff. The CLI refuses to take the password on argv. | The automation identity's own Safe permissions, and that onboarding is not a personal admin account. |
| AC-2(2) | Automated Temporary and Emergency Account Management | `membershipExpirationDate` on grant. The CLI caps the window at 24 hours. Break-glass retrieve is a separate preset. | The timer is enforced by the Vault, the request path for emergency access, and the notice to the owner. |
| AC-2(3) | Disable Accounts | `remove_member` deletes the Safe membership. Expired membership is the timed form of the same idea. | Disabling the Vault user, the target account, and the directory account. This client does not call a "disable account" API. |
| AC-2(7) | Privileged User Accounts | Accounts live in Safes (`App_Payroll`, `Unix_BreakGlass`) instead of in source or in a personal password store. | The definition of which accounts are privileged, and that they are all on a managed platform. |
| AC-2(9) | Restrictions on Use of Shared and Group Accounts | The sample app uses an AppID or a Conjur host, not a shared human. The JIT grant names one member. | A rule that forbids shared break-glass passwords, and monitoring that detects them. |
| AC-3 | Access Enforcement | Every PVWA call after Logon is authorized by Safe permissions. The client does not cache a token to disk or follow a redirect that could replay it. | PVWA, the Vault, and PSM are the enforcement points. This library is only a caller. |
| AC-5 | Separation of Duties | Presets split operator use, approver, auditor, and (by omission) Safe manager and CPM. The onboarding user is not the workload identity. | That no one person holds both request and approve on the same Safe, enforced in the Vault rather than in this table. |
| AC-6 | Least Privilege | Default grant is `operator-use`: use and list, not retrieve, not manage. | Safe ACLs on the tenant match that intent, including the built-in CPM and PVWA users. |
| AC-6(1) | Authorize Access to Security Functions | `manageSafe` and `manageSafeMembers` are false in every built-in preset. Granting them requires an explicit permission map in the library, not a CLI flag. | Who is allowed to change Safe permissions, and the review of that group. |
| AC-6(2) | Non-privileged Access for Nonsecurity Functions | The payroll job reads one object through CCP or Conjur. It does not log on to PVWA as a Vault admin. | The AppID or Conjur host is allowed that object and nothing broader. |
| AC-6(5) | Privileged Accounts | Rotation is a CPM operation triggered by Change credentials immediately. The new secret is not returned to the caller. | Platform policy: complexity, age, exclusive access, and reconcile. This client does not define password rules. |
| AC-6(7) | Review of User Privileges | List members returns the permission map, including the expiration. | A periodic review process. Listing members is not the review. |
| AC-6(9) | Log Use of Privileged Functions | Human retrieve requires a reason and can carry a ticket id. CCP sends `Reason` when one is provided. Those fields are what PAM writes to its audit. | Audit is shipped, retained, and reviewed (AU-2, AU-6). This client does not read the audit log. |
| AC-6(10) | Prohibit Non-privileged Users from Executing Privileged Functions | Without `useAccounts` or `retrieveAccounts`, PVWA rejects the call. The sample app never receives a Vault admin token. | PSM and the target host also refuse the person who is outside the window. |
| IA-2 | Identification and Authentication (Organizational Users) | Password Logon identifies the Vault user before any other call. The token is held in memory for one client. | Directory source, account lockout, and session idle timeout on the Vault. |
| IA-2(1) | Multi-factor Authentication to Privileged Accounts | `RADIUS` is a supported Logon method and is the usual PVWA MFA hook. | The RADIUS challenge is not completed here. MFA only counts if the tenant actually challenges and the automation path is a deliberate exception. |
| IA-5 | Authenticator Management | Change credentials immediately hands the authenticator to the CPM, which replaces it with a random value. | CPM connectivity, reconcile accounts, and the verification that the target accepted the change. |
| IA-5(1) | Password-based Authentication | The client stores `secretType` `Password` or `key` and does not invent composition rules. | The platform's password policy and one-time password settings. |
| IA-5(6) | Protection of Authenticators | TLS is required. Secrets are masked in `repr` and in CLI output unless `--reveal` is set. Error text does not include the request body. | Vault encryption, HSM or server key, and disk encryption on the Vault. Those are outside this process. |
| IA-5(7) | No Embedded Unencrypted Static Authenticators | The payroll job and the CI example resolve the secret at runtime. The sample CSV has no secret column values. Tests fail if the example inventory grows a secret. | Scans of real repositories and images. A demo that omits a secret is not a scanner. |
| AU-2 | Event Logging | Reason, ticket, AppID, and Conjur host are the identifiers PAM can log for the calls this client makes. | The audit policy is enabled and the events exist. This client does not query them. |
| AU-3 | Content of Audit Records | The client sends the reason and the ticket id the retrieve and CCP pages define, which is the content those events can carry. | That the shipped record includes who, what, when, and the outcome. |
| AU-12 | Audit Record Generation | Calling the official APIs is what causes PVWA, CCP, or Conjur to generate the event. | Clocks, retention, and protection of the log. |
| SC-8 | Transmission Confidentiality and Integrity | `https` is required. Non-success statuses include redirects, and redirects are not followed. Proxy environment variables are ignored unless `proxy` is set. | Certificate validation against a real CA, and TLS configuration on PVWA and CCP. |
| SC-28 | Protection of Information at Rest | The client does not write secrets to disk. The sample job drops the password before it builds its result document. | Vault storage encryption. This process never sees the Vault's at-rest format. |

## Controls this demo does not implement

- Reading or shipping audit records.
- Confirming or rejecting a dual-control request.
- Opening a PSM connection.
- Provisioning a JIT account on the target operating system.
- Disabling a Vault user or rotating that user's PVWA password (`newPassword` is not sent).
- Defining Master Policy.

Those belong in the product configuration and in the operational process, not in a sample client.
