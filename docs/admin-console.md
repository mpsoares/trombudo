# Admin Console

The Admin Console (`/admin`) brings portal administration into one workspace restricted to the **`Admin`** role.

## Access and URLs

- **Role requirement:** Only users with the `Admin` role see **Admin Console** in the navigation bar or can open `/admin` routes. All other [roles](local-auth.md#roles) receive an access-denied screen in the UI and `403 Forbidden` on `/api/v1/admin/*` API endpoints.
- **Section URLs:**
  - `/admin` and `/admin/access` — **Access & Identity**
  - `/admin/company` — **Company**
  - `/admin/projects` — **Repositories & Projects**
  - `/admin/feeds` — **Data Sources & Feeds**
  - `/admin/operations` — **Operations**
  - `/admin/integrations` — **Integrations & System**
  - `/admin/ai-review` — **AI Review**
- **Compatibility URLs:** `/admin/users` opens **Access & Identity** and `/integrations` opens **Integrations & System** so existing bookmarks continue to work.

## Sections

### 1. Company

Who the company is: name, contact e-mail and website. The name and at least one of the other two are required.

- A new product under **Compliance** gets the name as its manufacturer. Existing products do not change.
- [CycloneDX and SPDX 3 exports](reporting.md#what-cyclonedx-and-spdx-3-files-say) name the company as the creator of the SBOM. They use the e-mail, or the website when there is no e-mail. Customers who receive the file can see it, so use a shared mailbox.
- Every signed-in user can read the details (`GET /api/v1/company-profile`). Only an Admin can change them (`PUT`). Each change is in the audit log as `CompanyProfile.Updated`, with the old and new values.

### 2. Access & Identity

- **Development auth warning:** When `AUTH_MODE=Dev`, a banner warns that header-based role switching is active and must remain loopback-only (`127.0.0.1` in Development).
- **User accounts:** Manage portal-owned local accounts (create user, assign a [role](local-auth.md#roles), disable/enable, reset password). A new or reset user gets a link by e-mail, or a temporary password that is shown once. See [local-auth.md](local-auth.md).
- **Pipeline API keys:** View all global and project-scoped `X-Api-Key` credentials with their prefix, scope, status (`Active`, `Revoked`, `Expired`), last-used timestamp, expiration, and creator. Create new global or project-scoped keys (the form asks for a project and proposes 90 days; a global scope or no expiry must be chosen), rotate active or expired keys in place with a new lifetime (replacing the previous secret immediately), and revoke active keys. Raw API key secrets are hashed at rest and shown only once at creation or rotation.

### 3. Repositories & Projects

- [Create the project](project-creation.md) before wiring CI, then issue a project-scoped key — or attach an optional **Initial SBOM** (CycloneDX/SPDX JSON) in the create-project modal to seed its inventory immediately ([sbom-import.md](sbom-import.md)).
- Quick actions to create a project, manage product groups, or jump to the full `/projects` directory.
- Overview of active and archived repositories, criticality tiers, product groups, owner teams, default branches, and configured protected branches, linking directly to each project workspace for metadata, CI onboarding, and lifecycle controls.
- **README badges:** Select any project to enable, inspect, rotate, or disable its SVG badge token. See [project-badges.md](project-badges.md).

### 4. Data Sources & Feeds

- **FeedSync status:** Shows schedule status, cadence, last run time, duration, and last error for `FeedSync` (OSV / GitHub Security Advisories, CISA KEV, FIRST EPSS), with a **Run FeedSync now** trigger and link to run history.
- **Advisory feed credentials:** Shows whether GitHub advisory lookups use a saved token, `GITHUB_TOKEN`, or anonymous access. Save or clear a write-only GitHub token and run a live connection test. The same for the optional NVD API key (`NVD_API_KEY` on the server). See [advisory-feeds.md](advisory-feeds.md).
- **Package Scoring (`PackageScoreSync`):** Switch scoring or one of its public sources off, see the last run, or run it now. See [package-scoring.md](package-scoring.md).
- **Watchlist rules (`WatchlistSync`):** Add, edit, enable/disable, or delete product keyword rules (up to 50 enabled), inspect per-source sync times and errors (`NVD`, `EUVD`, `CISA KEV`, `ENISA KEV`), configure automatic global Azure DevOps work item creation, and trigger `WatchlistSync` manually. See [watchlist.md](watchlist.md).

### 5. Operations

See [background jobs and Azure DevOps](background-jobs.md) for schedule defaults, delivery rules and recovery steps.

- **Summary counters:** Enabled background jobs, pending outbox messages, and dead-letter count.
- **Background jobs:** Lists registered host jobs (`FeedSync`, `ActiveScan`, `ReportsDigest`, `OutboxDispatcher`, `SlaAlerts`, `CraDeadlines`, `UserEmails`, `ReportGenerator`, `ReportCleanup`, `PackageHealthSync`, `PackageScoreSync`, `LicenseEvaluation`, `WatchlistSync`) with schedule cadence, last status, last run time, duration, and last error.
  - **Run now** queues an immediate manual run (`POST /api/v1/admin/jobs/{jobName}/run`) for `FeedSync`, `ActiveScan`, `ReportsDigest`, `CraDeadlines`, `UserEmails`, `ReportGenerator`, `ReportCleanup`, `PackageHealthSync`, `PackageScoreSync`, `LicenseEvaluation`, and `WatchlistSync`.
  - Jobs that do not support manual triggering (`OutboxDispatcher`, `SlaAlerts`) show a disabled button with an explanation.
- **Job run history:** Filter recent executions by job name and limit, showing trigger (`Scheduled`, `Manual`, `PostFeedSync`), status, duration, items processed, and error summary.
- **Outbox dead letters:** Paginated view of delivery messages that exhausted retries, showing event type, destination, attempt count, sanitized last error, and idempotency key. **Retry** (`POST /api/v1/admin/outbox/{id}/retry`) resets the attempt count and requeues the message for the next dispatcher cycle.

### 6. Integrations & System

- **System Health & Observability:** Displays live `/healthz` and `/readyz` probe status, service name and portal version, OTLP exporter status and trace sampling ratio, outbox pending/dead-letter counts, and optional deep links to external Logs, Traces, and Dashboards (`GET /api/v1/admin/diagnostics`). See [monitoring.md](monitoring.md).
- **Tickets and pull request comments:** Select the provider for the whole company (none, Azure DevOps or GitHub), with a preview of what changes.
- **GitHub** and **GitHub repositories of projects:** Connect a GitHub App, choose a central repository, bind projects to repositories, and allow public repositories. See [GitHub](github.md).
- **Azure DevOps:** Configure global defaults or per-project overrides for work item creation (organization URL, Azure project, work item type, area/iteration paths, and auto-creation thresholds for severity, EPSS, and CISA KEV). Organization URLs must use HTTPS. Personal Access Tokens are write-only, encrypted at rest, and never returned on `GET`.
- **E-mail contacts:** Who gets e-mails about new exploited vulnerabilities and legal deadlines, with a test e-mail. The mail server is a setting of the installation. See [e-mail reminders](email.md).
- **Weekly Executive Digest:** Save digest preferences and trigger a snapshot via **Record snapshot**. The host job runs on its own interval. See [executive digest scheduling](dashboard.md).
- **Audit Logs:** Direct link to `/audit` to inspect the append-only audit trail.

### 7. AI Review

Configure the provider, test a connection without sending code, set retention and token limits, and check usage by project. [AI-assisted pull request review](ai-pr-review.md) explains what leaves the repository and how to enable reviews for a project. Purging stored code, fixes and explanations affects every project.

## Audit trail and secret handling

Mutations performed through the Admin Console record entries in `AuditLogs`, including:

- `User.Created`, `User.Updated`, `User.Enabled`, `User.Disabled`, `User.PasswordReset`, `User.LinkSent`, `User.EmailSettingsChanged`
- `ApiKey.Created`, `ApiKey.Rotated`, `ApiKey.Revoked`
- `Integration.AzureDevOps.Updated`
- `EmailContact.Created`, `EmailContact.Deleted`, `EmailContact.TestSent` (without the address)
- `ExecutiveDigest.Updated`, `ExecutiveDigest.Triggered`
- `Admin.JobRunRequested` (manual job run requested; records job name and trigger)
- `Admin.OutboxRetried` (dead-letter message requeued; records outbox message ID)
- `WatchlistRule.Created`, `WatchlistRule.Updated`, `WatchlistRule.Deleted` (product watchlist rules)

Write-only secrets (Azure DevOps PATs, GitHub App private keys, GitHub advisory tokens, NVD API keys, user password hashes, and API key hashes) are never returned in `GET` responses, retained in query caches, or written to audit logs.
