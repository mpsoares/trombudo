# Background jobs, the outbox and Azure DevOps

Open **Admin Console → Operations** (`/admin/operations`) as an Admin to see job schedules, recent runs, pending messages and dead letters. A successful scan can precede work item delivery. Check the dispatcher and the individual message when a ticket is missing.

## Check the schedule

If Operations reports a missing `job_runs` table or missing outbox columns after an upgrade, check database initialization. With `Database:AutoMigrate` enabled, startup runs the [background jobs SQL script](../backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql) after EF migrations. Deployments that apply migrations separately also need that script.

The API host runs the jobs. Each job has an `Enabled` setting under `BackgroundJobs:<JobName>`. The table shows the host defaults. For example, set `BackgroundJobs__ActiveScan__IntervalHours=12` in the API environment to change the scan interval. Restart the host after changing settings and verify the cadence in Operations.

| Job | Default schedule and settings | Run now | Purpose |
| --- | --- | --- | --- |
| `FeedSync` | `IntervalHours=6`, `RunOnStartup=true` | Yes | Refresh advisory and risk feeds, then request `ActiveScan` if enabled |
| `ActiveScan` | `IntervalHours=6`, `RunOnStartup=false`, `ProjectBatchSize=20` | Yes | Check stored inventory of active projects, and of [releases](cra.md#vulnerabilities-in-a-release), against current feeds. New vulnerabilities in stored packages raise [alerts](notifications.md#alerts-for-stored-sboms) |
| `OutboxDispatcher` | `PollSeconds=30`, `BatchSize=20`, `MaxAttempts=5` (always 30 for e-mail) | No | Process due messages |
| `ReportsDigest` | Disabled, `IntervalHours=168` | Yes | Record an [executive digest](dashboard.md) |
| `SlaAlerts` | `IntervalMinutes=5` | No | Open findings whose [approved suppression expired](suppression-review.md), then record [SLA events](sla-engine.md) |
| `CraDeadlines` | `IntervalMinutes=15` | Yes | Record [legal deadlines](cra.md#get-reminded) that are near or have passed, and queue the e-mails about them and about new [exploited vulnerabilities](cra.md#get-told) |
| `UserEmails` | `IntervalMinutes=5` | Yes | Queue the e-mails that [tell reviewers](email.md#tell-reviewers) what waits for review and [tell requesters](email.md#tell-requesters) about decisions and reports. Looks for undecided licenses once an hour, and on every manual run |
| `ReportGenerator` | `PollSeconds=15`, also wakes on queueing | Yes | Render [report artifacts](reporting.md) |
| `ReportCleanup` | `IntervalHours=24` | Yes | Remove expired report files and mark artifacts expired |
| `AiReviewCleanup` | `IntervalHours=24` | Yes | Purge expired or disallowed [AI review content](ai-pr-review.md) while preserving metadata and triage |
| `PackageHealthSync` | `IntervalHours=6`, `RunOnStartup=false`, `RefreshHours=24`, `ErrorRetryHours=6`, `MaxNamesPerRun=2000`, `MaxConcurrency=4` | Yes | Refresh public NuGet/npm [package health](package-health.md) metadata and offline typosquat checks |
| `PackageScoreSync` | `IntervalHours=12`, `RunOnStartup=false`, `RefreshHours=48`, `ErrorRetryHours=6`, `MaxPackagesPerRun=1000`, `MaxConcurrency=4` | Yes | Refresh [package scores](package-scoring.md). Also runs after an upload or import with new packages |
| `LicenseEvaluation` | `IntervalHours=6`, `RunOnStartup=false`, `ProjectBatchSize=50` (also queued after SBOM imports and policy/suppression changes) | Yes | Evaluate effective license policies and suppressions for [SBOM-import-fed projects](sbom-import.md) |
| `WatchlistSync` | `IntervalHours=6`, `RunOnStartup=false` (also queued when a rule is added or starts over) | Yes | Fetch NVD API 2.0, ENISA EUVD, CISA KEV and ENISA KEV advisories for [product watchlist](watchlist.md) rules |

All schedules except `ReportsDigest` start enabled. Disabling a schedule leaves other jobs running. Manual runs are available for the jobs marked **Yes**, even if their schedule is disabled.

1. Inspect `GET /api/v1/admin/jobs` for the latest status, duration, error and outbox totals.
2. Select **Run now** or call `POST /api/v1/admin/jobs/{jobName}/run`. A `202` queues the request. An unsupported job returns `404`. If the queue is full (`429`), wait for it to drain.
3. Check `GET /api/v1/admin/jobs/runs?name=ActiveScan&limit=20`. History is newest first (default 50, range 1–200). `hideEmpty=true`, the default in Operations, leaves out successful runs that had nothing to process. Check the trigger (`Manual`, `Scheduled`, `PostFeedSync`, `SbomImport`, `PolicyChange`, or `WatchlistRuleChanged`), items processed and status. PostgreSQL locks prevent overlapping executions across replicas. A busy lock can produce `Skipped`. Check the other run before triggering again. After a run finishes the portal keeps the latest 100 finished runs per job.

### Check feed freshness

`GET /api/v1/scanning/data-status` (any signed-in role) says how old the vulnerability data behind the findings is. The sidebar and the banner on finding pages use it. **API Status** in the sidebar covers only the API and database.

| `status` | Meaning |
| --- | --- |
| `Current` | The last successful `ActiveScan` is recent and no later refresh failed |
| `UpdateFailed` | Data is still recent, but the latest `ActiveScan` failed, or a `FeedSync` failed with no successful scan since |
| `Stale` | The last successful `ActiveScan` is older than two `ActiveScan` intervals (12 hours by default) |
| `NeverChecked` | No successful `ActiveScan` is on record |

`lastCheckedAt` is the start of the last successful `ActiveScan`, because `FeedSync` only downloads data and does not change findings. A scan can reuse feed data cached for up to six hours. Skipped runs and runs cut off by a restart do not count as failures. If `ActiveScan` is disabled, the status turns `Stale` or stays `NeverChecked`. Error details stay in Operations, for Admins.

**Known contention.** All ticket and pull request comment deliveries, and changes of the provider settings, share one database lock. If a ticket operation or a settings change reports another operation in progress, retry after it finishes.

## Configure Azure DevOps

Tickets go to one provider for the whole company. Select **Azure DevOps** under **Tickets and pull request comments** on the same page, or nothing is sent. The settings below can be prepared before that. For the other choice and for changing between them see [GitHub](github.md).

Under **Integrations & System** (`/admin/integrations`), choose a global default or project override. A project entry takes precedence even when disabled. To use the global fallback, remove the override.

1. Enable the integration and enter the HTTPS organization URL without credentials, query or fragment. Supply the Azure project, work item type and optional area and iteration paths.
2. Supply a personal access token (PAT) that can query and create work items. The portal protects the PAT with Data Protection and returns only a presence flag. Preserve the key ring. Leaving the PAT blank retains the saved token for the same organization. Supply a new token when changing the organization URL.
3. Enable automatic creation if needed. Active scans can emit `NewCriticalFinding` for a new Critical or KEV finding, `EpssSpike` for an EPSS increase, and `KnownExploited` when an open finding [becomes known to be exploited](cra.md). For eligible Azure DevOps events, any one condition suffices — minimum severity, KEV when selected, or EPSS at or above the configured threshold (0–1). Lowering a threshold does not enqueue all existing findings.

Admins can `GET` or `PUT` settings at `/api/v1/integrations/azure-devops` and `DELETE /api/v1/integrations/azure-devops/{id}`. For a single finding, every signed-in user can call `POST /api/v1/findings/{findingId}/work-item` directly. A new work item returns `201` and an existing link returns `200`. For `400` check whether the integration is enabled. For `502` check the destination, credentials and work item permissions. To put several findings of one project in one work item, call `POST /api/v1/findings/work-items` with 1 to 100 `findingIds`. It returns `201` with the findings it linked and leaves out those that already have a work item. It returns `400` if the findings belong to different projects or the integration is not enabled, `404` if none exist and `409` if all are already linked. Bulk [incident response](war-room.md) requires Admin approval and uses the outbox.

A work item for a finding holds the package, severity, EPSS score, fixed version, up to ten affected [components](monorepo-components.md) (direct ones first), the [SLA](sla-engine.md) date and a link to the finding. CVE identifiers link to NVD, OSV and a GitHub advisory search; GHSA identifiers link to the GitHub advisory and OSV. A work item for several findings has a section per package with the upgrade that covers its findings, the earliest SLA date, the components and each finding with its links. A [war room](war-room.md) work item states the earliest SLA date of the open findings it covers when created (omitted for inventory-only matches or package-range investigations with no findings). Work items created automatically always cover one finding. The SLA date is the one that applied when the work item was created. The portal does not update the work item afterwards, so follow the link for the current state.

Set `PORTAL_PUBLIC_URL` (`Portal:PublicUrl`) to the address people open the portal at to get the link. Without it, or if it is not an `http` or `https` address, work items are created without a link. An unusable address is logged as a warning.

## Diagnose and retry delivery

Each destination has its own message. The dispatcher claims due rows (`Pending` → `Processing`), releases the database transaction before HTTP, then records `Sent` on success. Portal events stay internal. Azure DevOps delivery looks up a stable marker tag before creating a work item so a retry can recover a ticket after a lost response. Keep that tag on the work item. For a work item shared by several findings the tag stands for that exact set, so after a lost response repeat the request with the same findings; a different selection creates another work item. GitHub deliveries (`GitHubIssue`, `GitHubPrComment`) work differently after a lost response, see [GitHub](github.md#solve-problems).

Failures return to `Pending` with increasing delays starting at one minute, capped at one hour. Exhausted attempts, an unsupported destination or an [e-mail](email.md) that the mail server refuses for good lead to `DeadLetter`.

Mails to owners of accounts (`AccountEmail`) and to reviewers and requesters (`UserEmail`) go the same way. A [password reset](local-auth.md#forgot-password) lapses after an hour, so a later **Retry** sends nothing.

1. Open **Outbox Dead Letters** or `GET /api/v1/admin/outbox/dead-letter?page=1&pageSize=50`. Check the destination, event type, attempts, idempotency key and last error.
2. Check the project's effective configuration, the access of the PAT or GitHub App, and whether the provider is available. `destination_changed` means that the provider or repository changed after the message was queued. A retry cannot send it, so create the ticket again. For incident tickets, check the approved scope and destination before retrying. A changed destination can invalidate the original approval.
3. After correcting the cause, choose **Retry** or `POST /api/v1/admin/outbox/{id}/retry`. A `202` clears the error, resets attempts to zero and makes the row due immediately. A `404` means the ID is absent or no longer a dead letter.
4. Wait for the next poll or use the Admin endpoint `POST /api/v1/integrations/outbox/dispatch` to process a due batch. Verify the ticket ID or check for a new failure. Manual job and retry actions appear as `Admin.JobRunRequested` and `Admin.OutboxRetried` in the [audit log](suppression-review.md).
