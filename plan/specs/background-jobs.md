# Spec: Background Jobs & Continuous Intelligence (`BG-01`)

Status: built

## 1. Objective

Define a lightweight, reliable background execution model in .NET 10 using native `BackgroundService` loops and PostgreSQL advisory locks—avoiding external schedulers or message brokers (no Hangfire, Quartz, or RabbitMQ). This enables continuous intelligence over protected branches (feed sync, active scans, outbox delivery, reports) safely across one or more API replicas.

## 2. Design Principles

* **Built-in & zero extra infra:** Native `BackgroundService` + `PeriodicTimer` hosted inside `TrombaPortal.Api` (extractable to a separate `TrombaPortal.Worker` host later without rewriting job logic).
* **Multi-replica safe:** Each periodic job acquires a dedicated PostgreSQL session-level advisory lock (`pg_try_advisory_lock`) before running. If another instance holds the lock, it skips the tick cleanly.
* **No long DB transactions over HTTP:** Fetch external data (OSV, KEV, EPSS, Azure DevOps) outside database transactions and row locks.
* **No silent failures:** Persist execution status, duration, and errors in `job_runs` and expose dead-lettered `Outbox` messages to Admins.
* **On by default for core intelligence:** Core loops (`FeedSync`, `ActiveScan`, `OutboxDispatcher`) default to `Enabled = true` in standard deployments, with clear per-job config overrides.
* **No Teams webhooks (`A6`):** Microsoft is retiring incoming webhooks; Outbox hardening and alert delivery **ignore Teams** and focus exclusively on retry-safe **Azure DevOps** work items (plus internal portal state/reports).

## 3. Job Topology

| Job Name | Default Interval | Config keys (`BackgroundJobs:<Job>:`) | Manual run | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| `FeedSync` | `6h`, runs on startup | `Enabled`, `IntervalHours`, `RunOnStartup` | yes | Refreshes local/DB caches of **OSV/GHSA**, **CISA KEV**, and **FIRST EPSS**; then runs `ActiveScan` (trigger `PostFeedSync`) when it ran and `ActiveScan` is enabled. |
| `ActiveScan` | `6h` (and after `FeedSync`; also queued after an SBOM import that moved a baseline) | `Enabled`, `IntervalHours`, `RunOnStartup`, `ProjectBatchSize` | yes | Re-evaluates stored protected-branch `ProjectDependencies` against current feeds; updates findings and risk enrichment. |
| `OutboxDispatcher` | `30s` | `Enabled`, `PollSeconds`, `BatchSize`, `MaxAttempts` | no | Delivers pending work-item events to **Azure DevOps** and reminders by **e-mail** (`plan/specs/email.md`) independently (one row per destination, retry-safe, per-batch claim with `SKIP LOCKED`). |
| `ReportsDigest` | `168h` (weekly), **disabled by default** | `Enabled`, `IntervalHours` | yes | Generates scheduled executive digests/reports and persists them for portal access. |
| `SlaAlerts` | `5m` | `Enabled`, `IntervalMinutes` | no | Added by `SLA-03`: records `SlaAtRisk` / `SlaBreached` portal events once per finding, state and UTC day (see `docs/sla-engine.md`). |
| `CraDeadlines` | `15m` | `Enabled`, `IntervalMinutes` | yes | Added by `CRA-03`: records `CraDeadline` events and queues the e-mails about them (`cra.md` section 6). |
| `UserEmails` | `5m` | `Enabled`, `IntervalMinutes` | yes | Added by `NTF-03`: queues e-mails to Auditors and Admins about what waits for review (`email-users.md` section 6). |
| `ReportGenerator` | `15s` poll (also woken when an artifact is queued) | `Enabled`, `PollSeconds` | yes | Added by `REP-01`: renders queued `ReportArtifacts` (`plan/specs/reporting.md`). |
| `ReportCleanup` | `24h` | `Enabled`, `IntervalHours` | yes | Added by `REP-01`: deletes expired artifact files, then marks rows `Expired`. |
| `AiReviewCleanup` | `24h` | `Enabled`, `IntervalHours` | yes | Clears expired and disallowed snippets, explanations and suggested fixes (`AI-01`). |
| `PackageHealthSync` | `6h` | `Enabled`, `IntervalHours`, `RunOnStartup`, `RefreshHours`, `ErrorRetryHours`, `MaxNamesPerRun`, `MaxConcurrency`, `NpmMaxBytes` | yes | Added by `PH-01`: refreshes public nuget.org/npm metadata and offline typosquat checks into `package_health` (`plan/specs/package-health.md`). |
| `PackageScoreSync` | `12h` (also queued after an upload or import that brings unscored packages, triggers `ScanUploaded` and `SbomImport`, in a queue of its own) | `Enabled`, `IntervalHours`, `RunOnStartup`, `RefreshHours`, `ErrorRetryHours`, `MaxPackagesPerRun`, `MaxConcurrency` | yes | Added by `SBOM-14`: scores packages in use from deps.dev, download counts and findings into `package_scores` (`plan/specs/sbom-vex-generation.md` §3.5). |
| `LicenseEvaluation` | `6h` (also queued after baseline-moving SBOM imports and license policy/suppression changes) | `Enabled`, `IntervalHours`, `RunOnStartup`, `ProjectBatchSize` | yes | Added by `SBOM-03`: evaluates effective license policies and suppressions for import-fed (`SbomImport`) projects (`plan/specs/sbom-import.md`). |
| `WatchlistSync` | `6h` (also queued when a rule is added or starts over, trigger `WatchlistRuleChanged`) | `Enabled`, `IntervalHours`, `RunOnStartup` | yes | Added by `P4-10`: syncs product watchlist rules against NVD API 2.0, ENISA EUVD, CISA KEV and ENISA KEV (`plan/specs/watchlist.md`). |

Jobs are scheduled by `PortalJobs` (`backend/src/TrombaPortal.Api/PortalJobs.cs`). The "Manual run" column is the allow-list of `POST /api/v1/admin/jobs/{jobName}/run`; adding a job to it is part of that job's spec.

### 3.1 Advisory Lock Key Registry

Every `pg_try_advisory_lock` key the portal uses. A new job or serialized operation takes the **next free key** and adds its row here in the same PR. Never reuse a key: two holders of one key block each other silently (the second skips its tick or fails its operation).

| Key | Holder | Defined in |
| :--- | :--- | :--- |
| `728391044` | `FeedSync` | `AdvisoryLockKeys.FeedSync` (`PortalJobs.cs`) |
| `728391045` | `ActiveScan` | `AdvisoryLockKeys.ActiveScan` (`ActiveScanCoordinator.AdvisoryLockKey`) |
| `728391046` | `OutboxDispatcher` | `AdvisoryLockKeys.OutboxDispatcher` (`OutboxDispatcherService.AdvisoryLockKey`) |
| `728391047` | `ReportsDigest` | `AdvisoryLockKeys.ReportsDigest` (`PortalJobs.cs`) |
| `728391048` | `SlaAlerts` | `AdvisoryLockKeys.SlaAlerts` (`PortalJobs.cs`) |
| `728391049` | `ReportGenerator` | `AdvisoryLockKeys.ReportGenerator` (`PortalJobs.cs`) |
| `728391050` | `ReportCleanup` | `AdvisoryLockKeys.ReportCleanup` (`PortalJobs.cs`) |
| `728391051` | Every manual or queued ticket and PR comment delivery to Azure DevOps or GitHub, and changes of the provider settings (`WorkItemService.AcquireAsync`) | `AdvisoryLockKeys.AzureDevOpsWorkItem` (`AzureDevOpsConnector.AdvisoryLockKey`) |
| `728391052` | `LicenseEvaluation` (`SBOM-03`, `plan/specs/sbom-import.md`) | `AdvisoryLockKeys.LicenseEvaluation` (`LicenseEvaluationCoordinator.AdvisoryLockKey`) |
| `728391053` | `PackageHealthSync` | `PackageHealthSyncService.AdvisoryLockKey` |
| `728391054` | `CraDeadlines` | `AdvisoryLockKeys.CraDeadlines` (`PortalJobs.cs`) |
| `728391055` | `WatchlistSync` (`P4-10`, `plan/specs/watchlist.md`) | `AdvisoryLockKeys.WatchlistSync` (`WatchlistSyncService.AdvisoryLockKey`) |
| `728391056` | `UserEmails` (`NTF-03`, `plan/specs/email-users.md`) | `AdvisoryLockKeys.UserEmails` (`PortalJobs.cs`) |
| `728391057` | `AiReviewCleanup` (`AI-01`) | `AdvisoryLockKeys.AiReviewCleanup` (`PortalJobs.cs`) |
| `728391058` | `PackageScoreSync` (`SBOM-14`) | `AdvisoryLockKeys.PackageScoreSync` |
| `728391059` | next free | — |

## 4. Configuration (`appsettings.json`)

Defaults as shipped in `backend/src/TrombaPortal.Api/appsettings.json`:

```json
{
  "BackgroundJobs": {
    "FeedSync": { "Enabled": true, "IntervalHours": 6, "RunOnStartup": true },
    "ActiveScan": { "Enabled": true, "IntervalHours": 6, "RunOnStartup": false, "ProjectBatchSize": 20 },
    "OutboxDispatcher": { "Enabled": true, "PollSeconds": 30, "BatchSize": 20, "MaxAttempts": 5 },
    "ReportsDigest": { "Enabled": false, "IntervalHours": 168 },
    "SlaAlerts": { "Enabled": true, "IntervalMinutes": 5 },
    "CraDeadlines": { "Enabled": true, "IntervalMinutes": 15 },
    "UserEmails": { "Enabled": true, "IntervalMinutes": 5 },
    "ReportGenerator": { "Enabled": true, "PollSeconds": 15 },
    "ReportCleanup": { "Enabled": true, "IntervalHours": 24 },
    "AiReviewCleanup": { "Enabled": true, "IntervalHours": 24 },
    "PackageHealthSync": { "Enabled": true, "IntervalHours": 6, "RunOnStartup": false, "RefreshHours": 24, "ErrorRetryHours": 6, "MaxNamesPerRun": 2000, "MaxConcurrency": 4, "NpmMaxBytes": 67108864 },
    "PackageScoreSync": { "Enabled": true, "IntervalHours": 12, "RunOnStartup": false, "RefreshHours": 48, "ErrorRetryHours": 6, "MaxPackagesPerRun": 1000, "MaxConcurrency": 4 },
    "LicenseEvaluation": { "Enabled": true, "IntervalHours": 6, "RunOnStartup": false, "ProjectBatchSize": 50 },
    "WatchlistSync": { "Enabled": true, "IntervalHours": 6, "RunOnStartup": false }
  }
}
```

## 5. Data Model (PostgreSQL)

> **Migration lock:** `job_runs` and the hardened outbox columns are created by the embedded script `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql`, not by EF migrations (the model snapshot does not know them). Changing that script needs the `migrations` lock (`plan/WORKFLOW.md`, section 2).

### 5.1 `job_runs`

Tracks operational visibility without adding external monitoring infrastructure:

* `Id (uuid, PK)`
* `JobName (string, indexed)` — e.g., `FeedSync`, `ActiveScan`, `ReportsDigest`.
* `Status (Running | Succeeded | Failed | Skipped)`
* `Trigger (Scheduled | Manual | PostFeedSync | SbomImport | PolicyChange | ReleaseCreated | WatchlistRuleChanged)`
* `StartedAt (datetime UTC)`
* `FinishedAt (datetime UTC, nullable)`
* `DurationMs (long, nullable)`
* `ItemsProcessed (int, default 0)`
* `ErrorMessage (string, nullable)` — truncated safe summary (never secrets).
* *Index:* `(JobName, StartedAt desc)`.
* *Retention:* Keep latest 100 runs per job (or prune older than 30 days) during job completion.

### 5.2 `OutboxMessages` (Hardened Contract — `A6`)

Ensure strict destination isolation and visible failures:

* **One row per destination:** Add `Destination` so each target integration is tracked independently and retries never cause duplicate side effects.
* `Status (Pending | Processing | Sent | DeadLetter)`
* `AttemptCount (int, default 0)`
* `MaxAttempts (int, default 5)`
* `NextAttemptAt (datetime UTC)`
* `LastError (string, nullable)`
* `IdempotencyKey (string, unique per destination)` — prevents duplicate work items on retries.
* **Claim pattern:** Claim a batch inside a short transaction (`UPDATE ... SET Status = 'Processing' ... FOR UPDATE SKIP LOCKED`), **commit immediately**, execute HTTP calls outside any transaction, then update each row to `Sent`, `Pending` (with exponential backoff), or `DeadLetter`.

### 5.3 Azure DevOps Integration Security (`A7`)

* Encrypt the Azure DevOps PAT at rest using ASP.NET Core Data Protection (same persisted key ring pattern used for advisory feed tokens).
* Never return the PAT in `GET` responses.
* Enforce **HTTPS only** for configured Azure DevOps organization URLs (reject `http://` with `400 ValidationProblem`).

### 5.4 Shared Work Items (`ADO-02`)

* `POST /api/v1/findings/work-items` (`RequireDev`) creates one work item for 1 to 100 findings of one project. The UI sends one request per project, in sequence, because creation is serialized by the advisory lock in section 3.
* Findings that already have a work item are left out. One remaining finding uses the single-finding text and marker.
* The marker tag is a hash of the sorted finding ids, so repeating the same request after a lost response finds the existing work item.
* Automatic (outbox) work items stay one per finding.

## 6. Batching & Memory Guardrails

* **`ActiveScan`:** Process projects in batches (`ProjectBatchSize`, e.g., `20`) using `AsNoTracking()` for read-only inventory loading rather than loading all `ProjectDependencies` across all projects into memory at once.
* **Graceful shutdown:** Respect `CancellationToken` on `BackgroundService.ExecuteAsync` and `PeriodicTimer.WaitForNextTickAsync`.

## 7. Admin Endpoints

All endpoints require `Admin` role (`RequireAdmin`):

* `GET /api/v1/admin/jobs`
  * Returns current status per job: `jobName`, `enabled`, `interval`, `lastRunAt`, `lastStatus`, `lastDurationMs`, `lastError`, `isRunning`, plus summary counts of `Outbox` (`pending`, `deadLetter`).
* `GET /api/v1/admin/jobs/runs?name=&limit=`
  * Run history from `job_runs`, newest first (`limit` 1–200, default 50).
* `POST /api/v1/admin/jobs/{jobName}/run`
  * Triggers an immediate asynchronous execution (`202 Accepted`) for jobs marked as manual in section 3. Uses the same PostgreSQL advisory lock so concurrent manual and scheduled runs never overlap.
* `GET /api/v1/admin/outbox/dead-letter`
  * Lists messages in `DeadLetter` status (paginated) for diagnosis.
* `POST /api/v1/admin/outbox/{id}/retry`
  * Resets a `DeadLetter` message back to `Pending` with `AttemptCount = 0` and `NextAttemptAt = now`.

## 8. Acceptance Criteria

* Running two API instances simultaneously executes `FeedSync` and `ActiveScan` only once per interval (`pg_try_advisory_lock`).
* `OutboxDispatcher` tracks one row per destination, performs no HTTP calls inside an open DB transaction, ignores Teams (`A6`), and moves exhausted messages to `DeadLetter`.
* Azure DevOps PAT is encrypted at rest and organization URLs reject non-HTTPS (`A7`).
* An `Admin` can inspect last run status/errors via `GET /api/v1/admin/jobs`, trigger a run manually via `POST /api/v1/admin/jobs/{jobName}/run`, and retry `DeadLetter` outbox messages.
* Disabling `ActiveScan` in config stops scheduled runs without affecting `OutboxDispatcher` or API serving.
