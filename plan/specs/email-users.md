# E-mail to Reviewers and Requesters (`NTF-03`, `NTF-04`)

Status: partial
Scope: `[backend]` `[frontend]`
Depends on: decision `EMAIL-USES`; `NTF-02`, `AUTH-02`, `B3-APP`, `REP-01` (all built)
Locks: `migrations`, `openapi-client` (each task claims them when it starts)
Contract impact: none. The endpoints are used by the portal UI only.

**Baseline (2026-12-28, `main` at `0dece2f`):**

* A suppression request waits in the queue in `/suppressions`, and Auditors and Admins see it in `/notifications`. No mail tells them. A rule in a repository also creates such a request, and its `RequestedBy` is then only what the file says (`RequestedFromBranch` is set).
* A package whose license no rule approves or denies has the permission `Pending`, shown as **Undecided** in `/licenses`, **Package approvals** (`PackageApprovalEndpoints.LoadAsync`). It does not fail a build. Nothing tells a reviewer, not even `/notifications`.
* The audit status `Pending` ("Waiting") is something else: every package starts with it, also one with an approved license. It is no reason for a mail.
* The requester learns of a decision, or that a report is ready, only by looking. `ReportArtifact` has `RequestedByUserId`. `Suppression` has only a name.
* `EmailReminders` writes to `email_contacts`, who need no account. `PasswordLinkService` writes to one user (`AccountEmail`).

## 1. Objective

A request that nobody sees blocks a developer, and an undecided license stays undecided. Auditors and Admins therefore get an e-mail when something waits for them. The person who asked for a suppression or a report gets one when there is a result.

### Tasks

| Task | Content | Needs |
| :--- | :--- | :--- |
| `NTF-03` | E-mail to Auditors and Admins about waiting requests and undecided licenses (3.1 to 3.3), with the settings for it (3.5) | none |
| `NTF-04` | E-mail to the requester about a decision or a report (3.4), with the settings for it (3.5) | `NTF-03` |

Each is a pull request of its own.

## 2. Scope

* **Allowed:** `backend/src/Modules/Integrations/**`, `backend/src/Modules/Governance/**` (only the query for undecided packages and who made a request), `backend/src/TrombaPortal.Api/**` (job, own settings), the entities and migrations, `frontend/src/features/auth/**`, `frontend/src/features/licenses/**` (filters in the address), `frontend/src/features/suppressions/**` (the text of the queue), `docs/**`.
* **Forbidden:** who may decide, the rules for a decision, and what fails a build.
* **Non-goals:** deciding by a link in the mail, attachments, HTML mail, mail to `email_contacts` about reviews, a new entry in `/notifications`.

## 3. Rules

### 3.1 Who gets mail

1. Reviewers are the active auditors and Admins. Each gets mail only about what their role may decide (`auditor-roles.md`, 3.7). The people in `email_contacts` get no such mail: they need no account and could not decide.
2. Address, role, being active and the setting of 3.5 are read when the mail is sent, not when it is queued.
3. A mail never goes to a name or an address from a rule file. Anyone who can edit the repository can write any name there.
4. In `AUTH_MODE=Dev` nobody signs in with an account, so normally nobody gets these mails. Accounts from an earlier `Local` mode still do.

### 3.2 Waiting suppression requests

1. A request counts while its status is `Pending` and it has not expired. Requests from the portal and from rule files count alike.
2. When there are requests that no mail has covered yet, every reviewer gets **one** mail about all of them. There is at most one such mail in an hour. The first request after a quiet time is mailed within 5 minutes.
3. A reviewer whose own requests are the only new ones gets no mail about them.
4. The mail gives the number of new requests and the number of all that wait. Both are taken when it is sent. If all new ones were decided by then, nothing is sent.
5. There is no reminder. A request that still waits is in the total of the next mail.

### 3.3 Undecided licenses

1. A license counts when a package in use has it and its permission is `Pending`, by the same query as the page with **All projects**. So the page always shows what the mail counts.
2. Counted are licenses and not packages: 40 new packages under one new license are one decision. A package without a known license counts by its name, because each needs a look of its own.
3. When there are undecided licenses that no mail has covered yet, every reviewer gets one mail, at most one in 24 hours. Undecided licenses fail no build, so a day is soon enough.
4. A license that was decided and becomes undecided again counts as new.
5. A denied license is not in this mail. It is already decided.

### 3.4 Results for the requester

1. **A decision on a suppression request:** the user who made it in the portal gets a mail that says how many of their requests were approved and how many rejected since the last one. Decisions made together therefore lead to one mail. There is at most one in 15 minutes. Nobody gets a mail about a request they decided themselves.
2. A request from a rule file has no user (3.1, rule 3), so its decision is not mailed. `tromba sync` shows it.
3. **A report:** the user who requested it gets a mail when it has failed, or when it is ready and took more than 2 minutes since the request. A report that is ready sooner is on the page that the person is still looking at.
4. The mail has a link to `/reports` and never the report (`EMAIL-USES`). It names no title, because a title can contain the name of a project.

### 3.5 Settings

1. Every user can switch off each kind for themselves: *Requests and licenses to review* (only Auditors and Admins see it), *Decisions on my requests*, *My reports*. All are on by default.
2. Mails about the account (`AUTH-02`) cannot be switched off.
3. If every reviewer has switched off *Requests and licenses to review*, the queue in `/suppressions` says that nobody is told by e-mail.

### 3.6 Sending

1. What a mail covers is marked in the transaction that queues the mails. So nothing is mailed twice and nothing is lost.
2. While e-mail is not `Ready` or there is no recipient, nothing is marked. It is mailed when that changes, if it still applies.
3. The upgrade marks decided requests and finished reports, so nobody hears about old results. It does not mark what still waits, so the first mails to reviewers cover the whole backlog.
4. The outbox holds IDs only. Retries, dead letters and the note *No longer needed* work as for `AccountEmail`.

### 3.7 Content

Rule 3.3 of `email.md` stays: plain English text without CVE, package, license, project, or anything that a person typed, which includes the justification and the comment of a decision. The link needs `Portal:PublicUrl`. Without it the mail says to open the portal. `http` is enough, because these links hold no secret.

> **Tromba Portal: suppression requests to review**
> New since the last e-mail: `<number>`. Waiting in total: `<number>`.
> Until a request is approved, its finding stays open and can fail builds.
> Open the queue: `<link to /suppressions>`

> **Tromba Portal: licenses to review**
> New since the last e-mail, without a rule that approves or denies them: Licenses: `<number>`. Packages without a known license: `<number>`.
> Builds go on, but nobody has decided whether you may use them.
> Open the list: `<link to /licenses?view=approvals&permission=Pending>`

> **Tromba Portal: your suppression requests were decided**
> Approved: `<number>`. Rejected: `<number>`.
> Open the portal to see the reasons: `<link to /findings>`

> **Tromba Portal: your report is ready** (or: **your report failed**)
> A report that you requested on `<date and time>` UTC is ready. (or: could not be created.)
> Open your reports: `<link to /reports>`

Each ends with: *This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.*

## 4. Data Model (claim `migrations`)

* **`NTF-03`:** EF migration. `users`: `EmailReviews` boolean, default `true`. `suppressions`: `ReviewMailId` uuid null. Table `license_review_mails`: `Key` text primary key (the license in upper case, or ecosystem and name of a package without one), `MailId` uuid. Its row is deleted when the license is no longer undecided. `suppressions`: `RequestedByUserId` uuid null, foreign key to `users` (set null), written only for requests made in the portal, because 3.2, rule 3 needs it. `BackgroundJobs.sql`: the new event type `UserEmail` goes to `Email`.
* **`NTF-04`:** EF migration. `users`: `EmailDecisions`, `EmailReports` boolean, default `true`. `suppressions`: `DecisionMailId` uuid null. `report_artifacts`: `MailId` uuid null.
* The time of the last mail comes from the `UserEmail` rows of the outbox, as for the limits of `AUTH-02`.

## 5. Endpoints

* `GET /api/v1/auth/email-settings` (`RequireDev`): the settings of the signed-in user. `404` for a caller without an account, such as in `Dev` mode.
* `PUT /api/v1/auth/email-settings` (`RequireDev`): replaces them. `204`, `400`, `404`. A user can change only their own.
* `GET /api/v1/email/status` gets `allReviewersOptedOut` (boolean) for 3.5, rule 3.

## 6. Background Jobs

`UserEmails`: `BackgroundJobs:UserEmails` with `Enabled` (`true`) and `IntervalMinutes` (`5`), advisory lock key `728391056`, manual run: yes. `job_runs` gets the number of queued mails. It works out the undecided licenses at most once an hour, because that reads the whole inventory, and on every manual run. It does so also on days that already had a mail, or it would miss a license that was decided and became undecided again.

## 7. UI

* **`/email-settings`**, at the top next to **Password:** a switch for each kind. It says when e-mail is not set up. Hidden for a caller without an account, and for a Dev until `NTF-04`.
* **`/licenses`:** the tab and the filter **Permission** are read from the address. With `permission=Pending`, the audit status starts as *Any*, because a package can be audited and still be undecided.
* **`/suppressions`:** the notice of 3.5, rule 3, for Auditors and Admins.

## 8. Audit, Security & Observability

* Audit: `User.EmailSettingsChanged` with the old and new values.
* The status in **Admin Console**, **E-mail contacts**, keeps counting only mails to contacts. A `UserEmail` that cannot be sent is a dead letter in Operations.
* An address of a user is never in the outbox, in `job_runs` or in a log.

## 9. Docs to Update

`docs/email.md`, `docs/suppression-review.md`, `docs/license-compliance.md`, `docs/reporting.md`, `docs/dashboard.md`, `docs/background-jobs.md`, `docs/admin-console.md`, `docs/local-auth.md`, `plan/ARCHITECTURE.md`, and the lock keys in `plan/specs/background-jobs.md`.

## 10. Acceptance Criteria

`NTF-03`, `ReviewMailTests` with the SMTP server of `EmailTests`:

1. Three new requests, one of them from a rule file, lead to one mail to each active Auditor and Admin, and none to a Dev, a disabled user or a contact. The test compares the whole text. A second run sends nothing.
2. A request 10 minutes after a mail waits until the hour is over, and is then mailed with the right total.
3. Requests that were decided or expired before sending lead to no mail. A reviewer whose own request is the only new one gets none, and the others do.
4. Two packages under one undecided license and one without a license count as one license and one package. A package with an approved license whose audit status is `Pending` counts not at all.
5. The page with the filters of the link lists exactly the packages that the mail counts.
6. A license that is decided and becomes undecided again is mailed again. A second new license on the same day waits until the next.
7. A reviewer who switched the mails off, or lost the role after queuing, gets none.
8. Requests made while e-mail is off are mailed once it is on. The first mail after the upgrade covers what already waited.
9. A database from before this task starts and routes `UserEmail` to `Email`.

`NTF-04`, `RequesterMailTests`:

10. Two approvals and one rejection made together lead to one mail to the requester, with the numbers 2 and 1 and without the comment.
11. A decision on a request from a rule file leads to no mail, also when the name in the file is the address of a user.
12. Nobody gets a mail about a request they decided themselves, or about results from before the upgrade.
13. A failed report and one that took 3 minutes are mailed to the requester. One that took 10 seconds is not. The mail has no attachment and no title.
14. Each setting switches off only its kind. Nobody can read or change the settings of another user.

## 11. Out of Scope / Follow-ups

Agreed as later steps (`EMAIL-USES`), each with a spec of its own:

* The weekly digest, and errors for Admins such as feeds or scans that keep failing.
* Scheduled reports, sent as a link.

## 12. As Built

`NTF-03` is built (`ReviewEmails`, `UndecidedLicenses`, `ReviewMailTests`). `NTF-04` is not, and `docs/reporting.md` changes with it.
