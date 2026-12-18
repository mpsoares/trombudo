# Spec: Background Jobs & Continuous Intelligence (`BG-01`)

> **Status:** `built`

## 1. Objective

Define a lightweight, reliable background execution model in .NET 10 using native `BackgroundService` loops and PostgreSQL advisory locks—avoiding external schedulers or message brokers (no Hangfire, Quartz, or RabbitMQ). This enables continuous intelligence over protected branches (feed sync, active scans, outbox delivery, reports) safely across one or more API replicas.

## 2. Design Principles

* **Built-in & zero extra infra:** Native `BackgroundService` + `PeriodicTimer` hosted inside `TrombaPortal.Api` (extractable to a separate `TrombaPortal.Worker` host later without rewriting job logic).
* **Multi-replica safe:** Each periodic job acquires a dedicated PostgreSQL session-level advisory lock (`pg_try_advisory_lock`) before running. If another instance holds the lock, it skips the tick cleanly.
* **No long DB transactions over HTTP:** Fetch external data (OSV, KEV, EPSS, Azure DevOps) outside database transactions and row locks.
* **No silent failures:** Persist execution status, duration, and errors in `JobRuns` and expose dead-lettered `Outbox` messages to Admins.
* **On by default for core intelligence:** Core loops (`FeedSync`, `ActiveScan`, `OutboxDispatcher`) default to `Enabled = true` in standard deployments, with clear per-job config overrides.
* **No Teams webhooks (`A6`):** Microsoft is retiring incoming webhooks; Outbox hardening and alert delivery **ignore Teams** and focus exclusively on retry-safe **Azure DevOps** work items (plus internal portal state/reports).

## 3. Job Topology

| Job Name | Default Interval | Lock ID (example) | Responsibility |
| :--- | :--- | :--- | :--- |
| `FeedSync` | `6h` | `1001` | Refreshes local/DB caches of **OSV/GHSA**, **CISA KEV**, and **FIRST EPSS**. |
| `ActiveScan` | `6h` (and after `FeedSync`) | `1002` | Re-evaluates stored protected-branch `ProjectDependencies` against current feeds; updates findings, risk enrichment, and package health when enabled. |
| `OutboxDispatcher` | `30s` | Per-batch claim (`SKIP LOCKED`) | Delivers pending work-item events to **Azure DevOps** independently (one row per destination, retry-safe). |
| `ReportsDigest` | `168h` (weekly, disabled by default) | `1003` | Generates scheduled executive digests/reports and persists them for portal access. |
| `SlaAlerts` | `5m` (`BackgroundJobs:SlaAlerts:IntervalMinutes`) | own advisory lock | Added by `SLA-03`: records `SlaAtRisk` / `SlaBreached` portal events once per finding, state and UTC day (see `docs/sla-engine.md`). Not triggerable via `POST .../run`. |

## 4. Configuration (`appsettings.json`)

```json
{
  "BackgroundJobs": {
    "FeedSync": {
      "Enabled": true,
      "IntervalHours": 6,
      "RunOnStartup": true
    },
    "ActiveScan": {
      "Enabled": true,
      "IntervalHours": 6,
      "RunOnStartup": false,
      "ProjectBatchSize": 20
    },
    "OutboxDispatcher": {
      "Enabled": true,
      "PollSeconds": 30,
      "BatchSize": 20,
      "MaxAttempts": 5
    },
    "ReportsDigest": {
      "Enabled": false,
      "IntervalHours": 168
    }
  }
}
```

## 5. Data Model (PostgreSQL)

> **Migration Lock Note:** Do **not** edit EF Core migrations or `TrombaDbContextModelSnapshot.cs` while `ING-01` holds the `migrations` lock in `plan/TODO.md`. Keep entities/interfaces ready inside `Scanning` / `Integrations` until the lock is released.

### 5.1 `JobRuns`

Tracks operational visibility without adding external monitoring infrastructure:

* `Id (uuid, PK)`
* `JobName (string, indexed)` — e.g., `FeedSync`, `ActiveScan`, `ReportsDigest`.
* `Status (Running | Succeeded | Failed | Skipped)`
* `Trigger (Scheduled | Manual | PostFeedSync)`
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

## 6. Batching & Memory Guardrails

* **`ActiveScan`:** Process projects in batches (`ProjectBatchSize`, e.g., `20`) using `AsNoTracking()` for read-only inventory loading rather than loading all `ProjectDependencies` across all projects into memory at once.
* **Graceful shutdown:** Respect `CancellationToken` on `BackgroundService.ExecuteAsync` and `PeriodicTimer.WaitForNextTickAsync`.

## 7. Admin Endpoints

All endpoints require `Admin` role (`RequireAdmin`):

* `GET /api/v1/admin/jobs`
  * Returns current status per job: `jobName`, `enabled`, `interval`, `lastRunAt`, `lastStatus`, `lastDurationMs`, `lastError`, `isRunning`, plus summary counts of `Outbox` (`pending`, `deadLetter`).
* `GET /api/v1/admin/jobs/runs?name=&limit=`
  * Run history from `JobRuns`, newest first (`limit` 1–200, default 50).
* `POST /api/v1/admin/jobs/{jobName}/run`
  * Triggers an immediate asynchronous execution (non-blocking `202 Accepted`) for `FeedSync`, `ActiveScan`, or `ReportsDigest`. Respects the same PostgreSQL advisory lock so concurrent manual + scheduled runs never overlap.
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