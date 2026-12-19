> **Archived 2026-12-18 — not the current spec.** Earlier planning draft of `BG-01` (`Status: planned`), kept for reference only. The built spec is `plan/specs/background-jobs.md` and matches the code. This draft was never implemented as written; it differs in:
> - `TraceParent` columns on `JobRuns` and `OutboxMessages` → now an `OBS-01` requirement (`monitoring.md`).
> - `ReportGenerator` / `ReportCleanup` jobs → now `REP-01` requirements (`reporting.md`).
> - `GET /api/v1/admin/outbox?status=DeadLetter` → the built route is `GET /api/v1/admin/outbox/dead-letter`.
> - `Attempts` / `*Utc` column names and `Trigger = Schedule` → the built entities use `AttemptCount`, `StartedAt` and `Scheduled`.

# Background Jobs & Outbox Dispatch (`BG-01`)

Status: planned
Owner: backend / worker
Scope: Reliable background execution, `JobRuns` observability, Outbox dispatching, and Azure DevOps integration (aligned with decisions A6 & A7).

## 1. Goals & Non-Goals

### Goals
- Centralize recurring and asynchronous jobs with PostgreSQL advisory-lock coordination (`pg_try_advisory_lock` per job name).
- Track execution history in `JobRuns` for operational visibility and `/admin` (`ADM-01`).
- Guarantee reliable, retry-safe outbound delivery via a transactional **Outbox** (1 row per destination) with an explicit `DeadLetter` state.
- Support **Azure DevOps** work-item creation/updates with encrypted PAT storage and HTTPS-only enforcement (`A7`).

### Non-Goals
- **Teams webhooks:** Explicitly dropped per decision **`A6`**. Do not implement Teams notification handlers or configuration fields.
- External message brokers (RabbitMQ, Kafka, Azure Service Bus) — keep PostgreSQL as the single coordination and outbox store.

## 2. Core Jobs & Cadences

- **`FeedSync`:** Sync vulnerability and enrichment feeds (OSV/GHSA, CISA KEV, FIRST EPSS).
- **`ActiveScan`:** Trigger or process scheduled/queued scans.
- **`OutboxDispatcher`:** Poll pending outbox rows, dispatch to target destination (e.g., Azure DevOps), apply exponential backoff on transient failures, and transition exhausted rows to `DeadLetter`.
- **`ReportsDigest`:** Generate and send scheduled Executive Digest (`P3-09`).
- **`ReportGenerator` / `ReportCleanup`:** See `plan/specs/reporting.md` (`REP-01`) — reuse the same scheduler and `JobRuns` table.

## 3. Data Model (Coordinate `migrations` Lock)

Note: Do **not** modify EF Core migrations or `TrombaDbContextModelSnapshot.cs` while `ING-01` holds the `migrations` lock.

### `JobRuns`
- `Id` (`uuid`, PK)
- `JobName` (`text`, indexed)
- `Trigger` (`text`: `Schedule` | `Manual`)
- `Status` (`text`: `Running` | `Succeeded` | `Failed`)
- `StartedAtUtc` / `FinishedAtUtc` (`timestamptz`)
- `DurationMs` (`int`)
- `ErrorMessage` (`text`, nullable — redacted)
- `TraceParent` (`text`, nullable — W3C correlation per `OBS-01`)

### `OutboxMessages`
- `Id` (`uuid`, PK)
- `Destination` (`text`, e.g., `AzDo`) — **1 row per destination**
- `EventType` (`text`)
- `PayloadJson` (`jsonb`)
- `Status` (`text`: `Pending` | `Processing` | `Sent` | `DeadLetter`)
- `Attempts` (`int`)
- `MaxAttempts` (`int`, default `5`)
- `NextAttemptAtUtc` (`timestamptz`)
- `LastError` (`text`, nullable — redacted)
- `TraceParent` (`text`, nullable)
- `CreatedAtUtc` / `UpdatedAtUtc` (`timestamptz`)

## 4. Security Requirements (`A7`)
- Azure DevOps PAT must be **encrypted at rest** and write-only in API responses (never returned on `GET`).
- Enforce **HTTPS only** for outbound Azure DevOps URLs.
- Never log PATs, authorization headers, or raw secret values in `JobRuns.ErrorMessage` or `OutboxMessages.LastError`.

## 5. Admin Endpoints (Reused by `ADM-01`)
- `GET  /api/v1/admin/jobs` — list jobs, last run status, duration, and recent errors.
- `POST /api/v1/admin/jobs/{name}/run` — trigger manual execution.
- `GET  /api/v1/admin/outbox?status=DeadLetter` — inspect failed/dead-lettered rows.
- `POST /api/v1/admin/outbox/{id}/retry` — reset a `DeadLetter` row back to `Pending`.

## 6. Acceptance Criteria
1. No Teams webhook code or config exists (`A6`).
2. Concurrent worker instances do not double-run the same job name (advisory lock).
3. Transient AzDO failures retry with backoff and exhaust into a visible `DeadLetter` state.
4. Manual retry from admin API transitions `DeadLetter` -> `Pending` and succeeds when target recovers.
5. AzDO PAT is encrypted at rest, HTTPS is enforced, and secrets are redacted from logs/errors.
