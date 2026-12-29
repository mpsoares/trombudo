# License Auditor and AppSec Auditor Roles (`AUTH-03`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: decisions `AUDITOR-SPLIT` and `FOUR-EYES`; `AUTH-01`, `GOV-02`, `GOV-10`, `CRA-04` (all built)
Locks: `openapi-client`
Contract impact: none. Pipelines keep the `Pipeline` role, and no surface in `contracts/README.md` changes.

**Baseline (2026-12-28, `main` at `0dece2f`):** three user roles, `Dev`, `Auditor` and `Admin` (`UserRole` in `UserEntities.cs`, `AuthRoles` in `AuthConstants.cs`). A user has one role, stored as text of at most 16 characters. Policy `RequireAuditor` (`AuthExtensions.cs`) guards all decisions on licenses, suppressions, SLA and CRA. `ReportWorkspaceEndpoints` and `NotificationEndpoints` check the role in code. The frontend has one flag, `isAuditor` (`auth-context.tsx`).

## 1. Objective

License decisions are a legal judgment, and suppressing a vulnerability is a security judgment. Today one role does both. After this task a company can give them to different people: a `LicenseAuditor` decides on licenses, an `AppSecAuditor` on vulnerabilities. `Auditor` stays as the role for a person who does both. Also, an auditor can no longer approve their own suppression.

### Approaches considered

| Approach | Trade-off |
| :--- | :--- |
| **Two more fixed roles (recommended)** | Each user keeps one role, and no migration is needed. A later third area would need another role. |
| Several roles per user | Combines freely, but needs a migration and changes to sessions and user management. `Auditor` already covers the only combination that exists. |
| Configurable permissions | Most flexible, but needs a permission editor and makes access harder to check. No need for it today. |

## 2. Scope

* **Allowed:** `backend/src/TrombaPortal.Api/Auth/**`, `AuthConstants.cs`, `UserEntities.cs`, the endpoint files named in section 5, their tests, the matching frontend pages and tours, and the docs in section 9.
* **Forbidden:** `cli/**`, `operator/**`, and what the decisions themselves do (matching of rules, SLA calculation, the license gate).
* **Non-goals:** access per project or team, several roles per user, a second person for license policies and package decisions, sign-in with Entra ID (`B6`).

## 3. Rules

### 3.1 Areas

1. There are two areas, **license** and **appsec**.

   | Role | License | AppSec | Administration |
   | :--- | :---: | :---: | :---: |
   | `Dev` | – | – | – |
   | `LicenseAuditor` | yes | – | – |
   | `AppSecAuditor` | – | yes | – |
   | `Auditor` | yes | yes | – |
   | `Admin` | yes | yes | yes |

2. Every role has the baseline `RequireDev` permissions. AI triage and retained AI content have a separate policy that excludes `LicenseAuditor` alone (see [AI-06](ai-pr-security-review.md)).
3. A principal with several role claims, which Entra ID can send, has the areas of all of them.
4. The API decides. The frontend only hides what would be refused.

### 3.2 Suppressions

1. The target type decides which area is needed to create, edit, approve, reject or delete a suppression:

   | `TargetType` | Needed |
   | :--- | :--- |
   | `Cve` | appsec |
   | `License` | license |
   | `Package` | both, because the rule hides vulnerability **and** license findings of the package |

2. For an existing suppression the stored `TargetType` counts.
3. A bulk review stays all or nothing. One suppression outside the caller's area gives `403` and nothing changes.
4. Every signed-in user can still read all suppressions and request one of any type.

### 3.3 Nobody approves their own suppression

1. A caller who is not `Admin` cannot approve a suppression that they requested. This holds for a single review and a bulk review.
2. The same holds for `PUT`: a caller who is not `Admin` cannot save a suppression that they requested when its status would be `Approved` afterwards. Otherwise `PUT` would be a way around rule 1, and a way to extend one's own approval.
3. `POST /api/v1/suppressions` creates a rule that is approved at once, by its own author. It becomes `Admin` only. Auditors use `POST /api/v1/suppressions/request`, and a second person approves.
4. `Admin` is exempt, so that a company with one reviewer can still work. The audit entry then contains `selfApproved: true`.
5. Rejecting, or deleting, one's own suppression is allowed.
6. "Requested by the caller" means: `RequestedFromBranch` is null and `RequestedBy` equals `AuditLogger.GetActor(user)`, ignoring case. For local accounts this is the e-mail address, which is unique.
7. **Known limit:** a request from a rule file carries an unverified name (`RequestedFromBranch` is set), so rule 1 cannot apply to it. The queue already marks such names as unverified.

### 3.4 Audit log

1. All three auditor roles and `Admin` can read the audit log.
2. Without the appsec area, entries with entity type `CraCase` or `ExploitationSignal` are left out, of the rows and of `totalCount`. They describe holes that are being exploited, and the caller cannot open the pages they belong to. No message says that entries were left out; the docs do.

### 3.5 Reports

| Report | Who |
| :--- | :--- |
| `technical` and `sbom`, one project | every user, as today |
| `technical` and `sbom`, several projects or global | license or appsec |
| `executive` | license or appsec |
| `license-compliance` | license |
| Decision register | license |
| Product evidence (`cra.md`) | appsec |

1. The same rule applies to export, request, list, details and download of an artifact. The list leaves out what the caller cannot open.
2. A report always has its full content. Nothing inside it depends on the role of the reader.

### 3.6 Notifications

1. `SuppressionRequested` is returned only to users who may decide on that `TargetType` (3.2). The count of an entry covers only those requests.
2. Exploitation signals that concern only releases, and CRA deadlines, are returned only with the appsec area.
3. Everything else stays as it is.

### 3.7 E-mail to reviewers (`NTF-03`)

1. A reviewer gets mail only about what they may decide: suppression requests by `TargetType` (3.2), undecided licenses with the license area. Both numbers in the mail count only those. The role is read again when the mail is sent.
2. A request that nobody can be told about, because no reviewer for it wants mail, stays unmarked. It is mailed once that changes.
3. The limits of one mail in an hour and one in 24 hours stay for all reviewers together.
4. `allReviewersOptedOut` is true when, for some `TargetType` that the caller may decide, there are reviewers and none of them wants mail.

## 4. Data Model

No migration. `users.Role` stores text of at most 16 characters; `LicenseAuditor` has 14 and `AppSecAuditor` 13. Add to `UserRole`: `LicenseAuditor = 3`, `AppSecAuditor = 4`. Existing users keep their role.

## 5. API

### 5.1 Policies

`RequireAuditor` is removed, so that every endpoint has to name its area.

| Policy | Roles |
| :--- | :--- |
| `RequireLicenseAuditor` | `LicenseAuditor`, `Auditor`, `Admin` |
| `RequireAppSecAuditor` | `AppSecAuditor`, `Auditor`, `Admin` |
| `RequireAnyAuditor` | `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin` |

All three keep `PasswordChangeCompletedRequirement`. `RequireSession`, `RequireDev` and `RequirePolicyRead` accept the two new roles as well. `RequireAdmin` and `RequirePipeline` do not change.

One helper next to `AuthRoles` answers `CanDecideLicenses(user)`, `CanDecideAppSec(user)` and `CanDecide(user, SuppressionTargetType)`. All checks in code use it.

### 5.2 Endpoints that required `RequireAuditor`

| Endpoints | New policy |
| :--- | :--- |
| `license-policies`: simulate, create, update, delete | `RequireLicenseAuditor` |
| License identification rules: preview, create, delete | `RequireLicenseAuditor` |
| `package-approvals/review`; `package-decisions`: preview, create, revoke | `RequireLicenseAuditor` |
| `GET /api/v1/reports/decisions/register` | `RequireLicenseAuditor` |
| `cra-cases`, `products` (read), `releases` (read), `products/{id}/evidence` | `RequireAppSecAuditor` |
| `GET /api/v1/exploitation-signals`, `GET /api/v1/email/status` | `RequireAppSecAuditor` |
| `PATCH /api/v1/system-advisories/{id}` (watchlist) | `RequireAppSecAuditor` |
| `PUT /api/v1/sla-policies` | `RequireAppSecAuditor` |
| `PUT /api/v1/projects/{id}/components/classification` | `RequireAppSecAuditor`, because it moves findings out of the SLA |
| `upgrade-campaigns`: create, update, close, reopen | `RequireAppSecAuditor` |
| `GET /api/v1/audit-logs` | `RequireAnyAuditor`, filtered (3.4) |
| `suppressions`: review, bulk review, update, delete | `RequireAnyAuditor`, then 3.2 and 3.3 |
| `POST /api/v1/suppressions` | `RequireAdmin` (3.3) |

Endpoints that already required `RequireAdmin` stay that way, also inside these groups.

### 5.3 Errors

A refusal under 3.2 or 3.3 is a `403` with `ProblemDetails`:

| `title` | `detail` |
| :--- | :--- |
| `Not your area` | Names each refused target and the roles that can decide on it, and says that nothing was changed |
| `Own request` | Names each refused target, says that another person has to approve it, and that nothing was changed |

Order of checks: `404`, then area, then own request, then the existing `409` and `400`.

`X-Dev-Role` accepts the new roles. The messages in `DevAuthHandler` and `AdminUserEndpoints` build their list of roles from the code instead of repeating it.

## 6. Background Jobs

None.

## 7. UI

`auth-context.tsx` replaces `isAuditor` with `canDecideLicenses`, `canDecideAppSec` and `isAnyAuditor`. As `isAuditor` disappears, the type check finds each place that must choose.

| Place | Shown or enabled for |
| :--- | :--- |
| `/licenses`: policies, package approvals, identification rules | `canDecideLicenses` |
| `/compliance` and its navigation entry | `canDecideAppSec` |
| `/settings/sla`, watchlist, upgrade campaigns, component type | `canDecideAppSec` |
| `/audit` and its navigation entry | `isAnyAuditor` |
| `/reports` | per tab, as in 3.5 |
| `KnownExploited` notification opens `/compliance` | `canDecideAppSec`, otherwise the finding |

* **Role names:** `/admin` (users) and the role switch for development show "License Auditor" and "AppSec Auditor". The user form has one line for each role that says what it can do.
* **Badge in the navigation:** it says "Auditor" today. It becomes "AppSec" for Compliance and stays "Auditor" for Audit Logs.
* **Approvals queue on `/suppressions`:** shown to `isAnyAuditor`. A specialist sees only the target type they can decide on, with the existing `targetType` filter of `GET /api/v1/suppressions`. The text names that type. `Package` requests appear for `Auditor` and `Admin`.
* **Own requests in the queue:** marked "Your request". For everyone but `Admin`, **Approve** is disabled with the reason "Another person has to approve this", and the row cannot be selected for a bulk approval. **Reject** stays.
* **List of suppressions:** edit and delete appear only on rows that the user may decide on. Editing one's own suppression shows the `403` text of the server.
* **New Suppression:** an `Admin` creates an approved rule, as today. For the other auditors the button says **Request suppression**, and the same form sends `POST /api/v1/suppressions/request`. It offers every target type, and says who will review it.
* **Texts:** messages that say "an Auditor" (`RequestSuppressionModal`, `FindingSuppression`, page tours) name the role that decides, for example "an AppSec Auditor or Auditor". Tour texts stay true for every role (`page-tours.md`).

Loading, empty and error states do not change.

## 8. Audit, Security & Observability

* No new audit actions. `Suppression.Created`, `Suppression.Approved` and `Suppression.Updated` get `selfApproved: true` when an `Admin` approved their own request (3.3). `Suppression.Created` always has it, because the author approves.
* The change of a user's role is already audited. It applies on the user's next request, because the session reads the role again each time.
* No new secrets, metrics or log fields.
* **Not a secrecy boundary:** `GET /api/v1/reports/executive` and all findings are readable by every `Dev` today. The limits in 3.5 separate duties; they do not hide vulnerabilities from a `LicenseAuditor`. CRA cases and signals are confidential. AI review content follows the separate retention and access rules in [AI-06](ai-pr-security-review.md).

### 8.1 Decisions

Approved by the owner on 2026-12-28 and recorded in `plan/DECISIONS.md`:

| ID | Decision |
| :--- | :--- |
| `AUDITOR-SPLIT` | License and security decisions are separate roles, `LicenseAuditor` and `AppSecAuditor`; `Auditor` has both. A suppression of a whole package needs both. Extends `CRA` (an `AppSecAuditor` also sees cases) and `MONO-COMP-SLA` (an `AppSecAuditor` also reclassifies components). |
| `FOUR-EYES` | Nobody but an Admin approves their own suppression. Only an Admin creates an approved suppression directly. |

## 9. Docs to Update

* `docs/local-auth.md` (table of roles), `docs/admin-console.md`, `docs/suppression-review.md`, `docs/suppression-taxonomy.md`
* `docs/license-compliance.md`, `docs/license-policy-preview.md`, `docs/reporting.md`, `docs/cra.md`, `docs/email.md`, `docs/dashboard.md`
* `docs/sla-engine.md`, `docs/upgrade-campaigns.md`, `docs/watchlist.md`, `docs/monorepo-components.md`
* Pages that list all roles: `docs/projects.md`, `docs/scan-upload.md`, `docs/war-room.md`, `docs/background-jobs.md`, `docs/package-health.md`, `docs/sbom-import.md`
* `plan/ARCHITECTURE.md` section 4, and the line about policies in `plan/specs/_TEMPLATE.md`

## 10. Acceptance Criteria

Backend, new class `AuditorRoleTests` unless another is named:

1. For each row of table 5.2, a test calls the endpoint as `Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor` and `Admin`, and gets `403` exactly where the table says so.
2. A local account with each new role signs in, reads a `RequireDev` endpoint and `GET /api/v1/policy`, and gets `403` on a `RequireAdmin` endpoint. (`LocalAuthTests`)
3. Review, `PUT` and `DELETE` of a suppression are tested for each target type with both new roles and `Auditor`, as in 3.2.
4. A bulk review by an `AppSecAuditor` with a `Cve` and a `License` request gives `403`. Both stay `Pending`, and there is no new audit entry.
5. An `Auditor` who requested a suppression gets `403` when approving it by review, by bulk review and by `PUT`, and when extending it by `PUT` after another person approved it. Rejecting it works.
6. `POST /api/v1/suppressions` gives `403` for all three auditor roles. For an `Admin` it gives `201`, and the audit entry has `selfApproved: true`. An `Admin` who approves their own request gets the same mark.
7. An `Auditor` can approve a request from a rule file that carries their own name (3.3 rule 7).
8. With a `CraCase` and an `ExploitationSignal` entry in the audit log, a `LicenseAuditor` gets neither, also when filtering for them, and `totalCount` leaves them out. An `AppSecAuditor` gets both.
9. Table 3.5 holds for export, request, list, details and download.
10. With one pending request of each target type in the same project on the same day, `SuppressionRequested` has the count 1 for each specialist, 3 for `Auditor`, and is missing for `Dev`. CRA deadlines are missing for a `LicenseAuditor`.
11. A principal with the role claims `LicenseAuditor` and `AppSecAuditor` may decide on a `Package` suppression.
12. `RequireAuditor` and `isAuditor` no longer exist in `backend/src` and `frontend/src`.

Existing tests that create a suppression as `Auditor`, for example `SuppressionRuleStatusTests`, change to `Admin`.

Frontend:

13. `npm run typecheck`, `npm test` and `npm run build` pass, and `schema.d.ts` is regenerated.
14. Tests cover the three flags for each role, the target type of the queue for each specialist, and a disabled **Approve** on one's own request.
15. In the UAT stack, each new role sees the pages and buttons of section 7.

## 11. Out of Scope / Follow-ups

* A second person for license policies and package decisions. They have a reason and an audit entry (`REGISTER-WHY`), but one person decides.
* Limiting `GET /api/v1/reports/executive`, which every `Dev` can read although the `executive` artifact is limited. This exists today and is not changed here.
* Mapping of Entra ID groups to roles (`B6`).

## 12. As Built

As described, with these additions:

* `PUT /api/v1/suppressions/{id}` locks the row before it checks area and requester. Otherwise a request approved in the meantime could still be changed by the person who made it.
* The e-mails of `NTF-03` were built at the same time and follow the areas too (3.7). Their limits of one mail in an hour and one in 24 hours still count for all reviewers together, so a license request can delay the mail about a vulnerability request by up to an hour.
* `GET /api/v1/email/status` needs the appsec area (5.2). A `LicenseAuditor` therefore does not see the note on `/suppressions` that no reviewer wants e-mail.
