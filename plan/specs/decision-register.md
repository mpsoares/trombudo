# Register of License and Package Decisions (`GOV-10`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: `REGISTER-WHY`, `B3-APP` (built)
Locks: `migrations`, `openapi-client`, `route:/reports`, `route:/licenses`
Contract impact: none. `GET /api/v1/policy` does not change and does not contain the new reason.

**Baseline (2026-12-27, `main` at `f031ee8`):**

| Decision | What the table keeps | What is lost from the table |
| :--- | :--- | :--- |
| Package decision (`package_decisions`) | Who, when, notes, evidence, licenses at review, revoked by and at | Everything, when its project is deleted |
| License policy (`license_policies`) | Who and when, for the last change only. **No reason** | Earlier decisions, and everything on deletion |
| Identification rule (`license_identification_rules`) | Who, when, reason, reference | Everything on deletion |

`audit_logs` has an entry with the details for every creation, change, revocation and deletion of these three (`LicensePolicyEndpoints`, `LicenseIdentificationEndpoints` and `PackageApprovalEndpoints` are the only writers). When a project is deleted there is only `Project.Deleted`. `GET /api/v1/reports/suppressions/register` exports suppressions the same way, as CSV and HTML.

## 1. Objective

An Auditor can hand over one file that shows every decision on packages and licenses: what was decided, by whom, when and why, and until when it applied. From now on, a license policy has a reason too.

## 2. Scope

* **Allowed:** the license policy endpoints and their dialog, `ComplianceReportEndpoints` and its builder, the License & Compliance tab in `/reports`.
* **Forbidden:** how permissions are computed, the policy sync, the suppression register.
* **Non-goals:** suppressions (they have their own register), PDF, saved snapshots, editing or importing decisions.

## 3. Rules

### 3.1 A reason for license policies

1. Creating, changing and deleting a license policy needs a reason of 3 to 1,000 characters after trimming.
2. The policy keeps the reason of its last change. The audit entry of each action has the reason as well, which is the only place where the reason for a deletion survives.
3. Policies from before this change have no reason, and nothing makes one up. They read "Not recorded" until the next change.

### 3.2 What a row is

1. A row is one decision and the time it applied: from when it was made until it was changed, replaced, revoked or deleted, or until its project was deleted. Changing a license policy ends one row and starts the next.
2. A decision in force comes from its table. One that has ended comes from `package_decisions` or, if it is gone there, from `audit_logs`. A decision appears once, also when both have it.
3. A row whose project no longer exists keeps the slug the project had, taken from the audit log.
4. `Replaced` and `Revoked` look the same in `package_decisions`. A decision was replaced if a later audit entry names its ID in `replaces`, and revoked if there is a `PackageDecision.Revoked` entry for it.
5. A value that was never stored reads "Not recorded". It is never left empty and never guessed. This also applies to package decisions without notes, and to the reason why a package decision or identification rule ended, which nobody is asked for.
6. An audit entry that cannot be read as a decision appears as a row with its ID, time and actor and the text "Details could not be read". It is not skipped.

### 3.3 Completeness

1. The file has every row that matches the filters. There is no limit and no paging.
2. CSV, HTML and JSON have the same rows and the same fields. Long text is not shortened.
3. The file says which filters were used, when it was made and by whom, and how many rows it has. In CSV this is in the file name and in the response headers instead, so that the first line stays the column names.
4. All rows are read in one `REPEATABLE READ` transaction, so that a decision made during the export is either in the file completely or not at all.

## 4. Data Model (claim `migrations`)

EF migration `AddLicensePolicyReason`: `license_policies.Reason varchar(1000) null`. Null only for policies from before the migration.

## 5. Endpoints

* `POST /api/v1/license-policies` and `PUT /api/v1/license-policies/{id}` (`RequireAuditor`, as today): new field `reason`. `400` without it.
* `DELETE /api/v1/license-policies/{id}`: now needs the body `{ "reason": "..." }`. `400` without it. It is not in the address, because addresses end up in access logs.
* `LicensePolicyResponse` gets `reason` (null if not recorded).
* `GET /api/v1/reports/decisions/register` (**`RequireAuditor`**, set on the endpoint, because its group only asks for `RequireDev`):

| Parameter | Values | Default |
| :--- | :--- | :--- |
| `format` | `html`, `csv`, `json` | `html` |
| `type` | `PackageDecision`, `LicensePolicy`, `IdentificationRule`; can be repeated | all |
| `state` | `InForce`, `Ended`, `All` | `All` |
| `projectId` | A project: its own decisions and the global ones, which apply to it too | everything |
| `from`, `to` | UTC dates, inclusive: decisions that applied at any time in this period | no limit |

`200` with the file, `400` for an unknown value or `from` after `to`, `404` for an unknown project.

Fields: `Type`, `Id`, `Scope` (`Global` or the slug), `Subject` (a license ID, or `ecosystem:pattern@version`), `Decision` (`Approved`, `ReviewRequired`, `Denied`, or `Identified as <license>`), `DecidedBy`, `DecidedAt`, `Reason`, `Evidence` (evidence of a package decision, reference of a rule), `LicensesAtReview`, `State`, `EndedAt`, `EndedBy`, `EndedHow` (`Changed`, `Replaced`, `Revoked`, `Deleted`, `ProjectDeleted`), `EndReason`. Order: type, subject, scope, `DecidedAt`.

## 6. Background Jobs

None.

## 7. UI

* **License policies** (`/licenses`): the preview dialog has a required **Reason** for adding, changing and removing. The list shows the reason, or "Not recorded".
* **Reports, License & Compliance:** a card **Decision register** next to the risk-acceptance register, with the filters above and buttons for HTML, CSV and JSON. Only Auditors and Admins see it.
* The text of the card says that suppressions are in the other register.
* HTML can be printed and uses the header of the other reports.

## 8. Audit, Security & Observability

* `LicensePolicy.Created|Updated|Deleted` get `reason` in their details.
* The export writes `Report.Exported` with the type `decision-register`, the filters, the format and the number of rows.
* CSV cells go through `CsvText.Cell`, and HTML is encoded: names, notes and reasons are free text.
* The register shows history from the audit log, which only Auditors and Admins can read, so the register has the same limit. Devs still see the decisions in force, with their reasons, in `/licenses`.

## 9. Docs to Update

`docs/license-compliance.md` (the reason, the register), `docs/license-policy-preview.md` (the dialog), `docs/reporting.md` (endpoint and role table). In `package-license-approvals-spec.md`, remove "Export of the audit register" from section 11 and "Left out" from section 12.

## 10. Acceptance Criteria

`DecisionRegisterTests`:

1. Creating, changing or deleting a license policy without a reason is `400` and changes nothing.
2. A policy that was created as `ReviewRequired`, changed to `Denied` and deleted gives two rows, with the right people, times and reasons, and the reason for the deletion on the second.
3. A package decision that was replaced and one that was revoked are both listed, with how they ended.
4. A deleted identification rule is listed with its original reason.
5. After a project is deleted, its decisions are listed with its slug, ended by `ProjectDeleted`.
6. A policy from before the migration reads "Not recorded" in every format.
7. 1,200 decisions give 1,200 rows in CSV, HTML and JSON, with the same values.
8. `state`, `type`, `projectId`, `from` and `to` each narrow the rows. A project filter keeps global decisions.
9. A Dev gets `403`. The export is in the audit log.
10. A reason that starts with `=` cannot run as a formula, and one with `<script>` is shown as text.
11. Every row in force matches a row in the tables, and the other way around, after a random series of decisions.
12. The answer of `GET /api/v1/policy` does not contain the reason.

## 11. Out of Scope / Follow-ups

* Requiring notes for package decisions, and a reason for revoking one or deleting an identification rule.
* The register as a saved snapshot in **History & Snapshots**.

## 12. As Built

Built on `feat/gov-10-decision-register`:

* **Data model (`migrations`):** EF migration `AddLicensePolicyReason` adds nullable `Reason varchar(1000)` to `license_policies`. Existing rows stay `null` and read `"Not recorded"` everywhere until changed.
* **License policy reason enforcement:** `POST /api/v1/license-policies`, `PUT /api/v1/license-policies/{id}`, and `DELETE /api/v1/license-policies/{id}` require a trimmed `reason` of 3 to 1,000 characters in the JSON request body (`DeleteLicensePolicyRequest` for `DELETE`, never in the URL) and return `400 ValidationProblem` without modifying data otherwise. `LicensePolicyResponse` returns `reason`; `LicensePolicy.Created|Updated|Deleted` audit logs include `reason`. `GET /api/v1/policy` is unchanged and never includes `reason`.
* **Register builder and endpoint:** `DecisionRegisterBuilder` reads live tables (`license_policies`, `package_decisions`, `license_identification_rules`, `projects`) and `audit_logs` in a single `REPEATABLE READ` transaction with no limit or paging, reconstructing full lifecycle rows (`Changed`, `Replaced`, `Revoked`, `Deleted`, `ProjectDeleted` with preserved project slugs), filling missing values with `"Not recorded"`, and emitting `"Details could not be read"` rows for unreadable audit entries. `GET /api/v1/reports/decisions/register` enforces `RequireAuditor`, validates `format` (`html`/`csv`/`json`), repeatable `type`, `state`, `projectId` (+ Global), and inclusive UTC `from`/`to` dates (`400` on invalid values or `from > to`, `404` on unknown project), neutralizes CSV cells via `CsvText.Cell`, HTML-encodes values, adds CSV metadata headers (`X-Report-Generated-At`, `X-Report-Generated-By`, `X-Report-Row-Count`, `X-Report-Filters`), and writes `Report.Exported` (`decision-register`) to `AuditLogs`.
* **UI and OpenAPI client:** Regenerated `frontend/src/api/schema.d.ts`; added required **Reason** input (3–1,000 chars) in `PolicyPreviewDialog.tsx`, **Reason** column (`"Not recorded"` fallback) in `LicensePoliciesPage.tsx`, and the Auditor/Admin-only **Decision register** card (with type/state/project/UTC date filters and HTML/CSV/JSON export buttons, noting suppressions stay in the Risk-Acceptance Register) in `ReportsCenterPage.tsx` (+ matching tour step in `reports.tour.ts`).
* **Tests:** `DecisionRegisterTests` covers all 12 acceptance criteria plus unreadable audit rows and CSV metadata headers.
* **Left out (per §11):** requiring notes on package decisions, requiring a reason when revoking a package decision or deleting an identification rule, and saved snapshots in **History & Snapshots**.
