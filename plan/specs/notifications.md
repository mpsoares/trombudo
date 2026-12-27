# In-App Notifications (`NTF-01`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: decision `A6` (Teams is not extended)
Locks: `openapi-client`
Contract impact: none. The endpoint is read by the portal UI only.

**Baseline (2026-12-23, `main` at `c5c53d1`):** `SlaAlerts`, `ActiveScanCoordinator`, `ScanIngestionService`, the suppression endpoints and `ExecutiveDigestService` write events to `outbox_messages`. The dispatcher marks those routed to `Portal` as sent without showing them to anyone. The digest card says "Send Digest Now" and "Last sent", although nothing is sent.

## 1. Objective

Show the events the portal already records to the people who can act on them, and stop describing a stored digest as sent.

## 2. Scope

* **Allowed:** `backend/src/Modules/Integrations/**`, the app shell, a `/notifications` page, the digest card's labels.
* **Forbidden:** event producers, outbox routing and delivery.
* **Non-goals:** e-mail (see `plan/specs/email.md`, `NTF-02`), chat or push delivery; per-user subscriptions.

## 3. Rules

1. The list covers the last 30 days and at most 100 entries, newest first.
2. Events of one kind, project and UTC day form one entry with the number of distinct findings or suppressions.
3. `SlaAlerts` and the expiry check repeat an event every day while the state lasts. Only the first day of such a run counts.
4. Events are listed whatever their destination and delivery status. A project with an Azure DevOps route gets the same entries as one without.
5. `SuppressionRequested` is returned only to Auditors and Admins, and only while the request can still be reviewed. `SuppressionExpiringSoon` is returned only while the approval is in effect and was not extended since.
6. Events of archived projects are left out. Events without a project (digest, global suppressions) are kept.
7. `IncidentTicket` is not a notification: the person who approved it already sees the outcome.
8. `CraDeadlineNear` and `CraDeadlinePassed` (`cra.md`) are returned only to Auditors and Admins, one for each case and step, and only while that deadline still counts. `subject` holds the number of the case and the step.
9. `SystemAdvisoryMatched` (`watchlist.md`) is returned to every role, one entry per rule and UTC day with the number of matched advisories (`subject` holds the rule keyword), and links to `/watchlist`.
10. The response never carries the stored payload, which can hold routing data and justification text.

## 4. Data Model

No change. Entries are derived from `outbox_messages` on each request.

## 5. Endpoints

`GET /api/v1/notifications` (`RequireDev`): `200` with `NotificationItem[]` (`id`, `kind`, `occurredAt`, `projectId`, `projectName`, `count`, `findingId`, `subject`, `digest`, `caseId`). `findingId` and `subject` are set when the entry is about one finding or suppression. `digest` is set for `WeeklyExecutiveDigest` only.

## 6. Background Jobs

None.

## 7. UI

A bell in the header, for every role and also on small screens, shows the number of unread entries and opens `/notifications`. Opening the page marks what it lists as read. The time of the newest entry seen is kept in the browser's local storage per user name, so another browser starts unread.

## 8. Audit, Security & Observability

Read-only. Nothing is audited.

## 9. Docs to Update

`docs/dashboard.md`, `docs/sla-engine.md`, `docs/suppression-review.md`, `docs/admin-console.md`.

## 10. Acceptance Criteria

`NotificationsTests`:

1. Overdue findings of one project become one entry with a count, and a second day of the same state adds none.
2. A critical finding routed to Azure DevOps is listed, without its payload.
3. A pending request is listed for an Auditor and not for a Dev, and disappears once it is decided.
4. Events of archived projects, tickets, events older than 30 days and events with an empty payload are left out.
5. A recorded digest is listed with its figures.
6. An expiring suppression is one entry over several days, and disappears once it is extended or withdrawn.

## 11. Out of Scope / Follow-ups

* Only the active scan emits `NewCriticalFinding`. A critical finding first reported by a CI scan creates no entry, unless it is known to be exploited (`KnownExploited`, `cra.md` section 3.1). If that event names no finding, it is about releases and is shown to Auditor and Admin only, also for archived projects.
* A repeat is recognised by the event of the day before. After a full UTC day without the job, overdue findings are listed again.
* The requester gets no entry when a suppression is approved or rejected.

## 12. As Built

As specified.
