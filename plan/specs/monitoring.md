# Monitoring & Observability (`OBS-01`)

Status: built
Owner: backend / frontend / infra
Scope: OpenTelemetry-based structured logs, distributed traces, RED/domain metrics, redaction, and a minimal diagnostics card in `/admin/integrations` (`ADM-01`).

**Baseline (2026-12-18):** the only health endpoint is `GET /health` (database check). There is no OpenTelemetry package, no `/healthz` / `/readyz` split and no `TraceParent` column. Keep `/health` working for Docker and compose health checks when adding `/healthz` and `/readyz`.

**Migration lock:** adding `TraceParent` (`text`, nullable) to `job_runs` and `outbox_messages` changes `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql` (those tables are outside EF), so claim `migrations` first. Do not change the built `BG-01` contract otherwise: the dead-letter route stays `GET /api/v1/admin/outbox/dead-letter`.

## 1. Goals & Non-Goals

### Goals
- Emit clean **logs, traces, and metrics** via OpenTelemetry (OTLP) with correlation across HTTP requests, ingest, and background jobs.
- Provide a minimal operational summary in `/admin` → Integrations & System (`ADM-01`) with healthchecks and deep links to the external observability stack.
- Enforce strict secret redaction (`A7`).

### Non-Goals
- Building a custom Grafana/OpenObserve clone inside the portal UI.
- Storing unbounded raw scan payloads or PII inside traces or logs.

## 2. Logs (Structured + Correlated)
- Format: JSON structured logs with `TraceId`, `SpanId`, `ProjectSlug` (when applicable), `JobName`, `RunId`, and `Outcome`.
- **Mandatory Redaction:** Never log AzDO PATs (`A7`), GitHub tokens, API keys, `Authorization` headers, cookies, or password hashes.
- Configurable log levels and sampling for verbose ingest diagnostics.

## 3. Traces (End-to-End W3C Propagation)
- Propagate W3C `traceparent` across `frontend` → `backend` → PostgreSQL → `OutboxDispatcher` / `job_runs` (there is no Redis in the stack).
- Persist `TraceParent` on `outbox_messages` and `job_runs` so asynchronous background execution links back to the originating HTTP request/scan.
- Configurable head/tail sampling to avoid storage spikes during bulk scans.

## 4. Metrics (RED + Domain)
- **HTTP / API:** request rate, `4xx`/`5xx` error rate, latency histograms (`p50`, `p95`, `p99`).
- **Ingest (`ING-01`):** parse duration, `warnings[]` count, validation/schema failures.
- **Jobs & Outbox (`BG-01`):** `job_runs` count by status, oldest pending outbox item age, `DeadLetter` gauge, AzDO retry counter.
- **Feeds & Auth:** sync failure counters (OSV/GHSA/KEV/EPSS), `401`/`403` auth rejection counters.

## 5. Healthchecks, Alerting & Admin Surface
- Endpoints: `/healthz` (liveness) and `/readyz` (readiness incl. DB connectivity).
- Basic alert recommendations: sustained `5xx` rate, growing outbox backlog, `DeadLetter > 0`, consecutive `FeedSync` failures.
- `/admin` system card displays health status, portal version, OTLP exporter status, and configurable external links for Logs / Traces / Dashboards.

## 6. Settled Decisions (2026-12-19)

- **Packages & Frontend Tracing:**
  - Backend (.NET 10): `OpenTelemetry.Extensions.Hosting` (`1.22.0`), `OpenTelemetry.Exporter.OpenTelemetryProtocol` (`1.22.0`), `OpenTelemetry.Instrumentation.AspNetCore` (`1.22.0`), `OpenTelemetry.Instrumentation.Http` (`1.22.0`), `Npgsql.OpenTelemetry` (`10.0.1`).
  - Frontend: lightweight `openapi-fetch` middleware + fetch helper that generates/forwards W3C `traceparent` (`00-<traceId>-<spanId>-01`) on API requests without bundling a browser OTel JS SDK.
- **Metric Instruments, Units & Bounded Labels (OTLP export only; no `/metrics` scrape endpoint; no project slug or user labels):**
  - HTTP / API RED metrics: standard ASP.NET Core OTel metrics (`http.server.request.duration`, `http.server.active_requests`) via `AddAspNetCoreInstrumentation()`.
  - Custom meter `TrombaPortal`:
    - `tromba.ingest.duration` (Histogram, `ms`, labels: `outcome` = `succeeded|failed|validation_error`)
    - `tromba.ingest.warnings` (Counter, `{warning}`, labels: `source` = `scan|reachability`)
    - `tromba.ingest.failures` (Counter, `{failure}`, labels: `reason` = `validation|project_not_found|schema|unexpected`)
    - `tromba.jobs.runs` (Counter, `{run}`, labels: `job_name`, `status` = `Succeeded|Failed|Skipped`, `trigger` = `Scheduled|Manual|PostFeedSync`)
    - `tromba.outbox.pending_oldest_age` (ObservableGauge, `s`, labels: none)
    - `tromba.outbox.dead_letter` (ObservableGauge, `{message}`, labels: `destination`)
    - `tromba.outbox.azdo_retries` (Counter, `{retry}`, labels: `reason` = `http|network|timeout|credential|other`)
    - `tromba.feeds.failures` (Counter, `{failure}`, labels: `feed` = `osv|kev|epss|ghsa`)
    - `tromba.auth.rejections` (Counter, `{rejection}`, labels: `status_code` = `401|403`, `scheme`)
- **OTLP Exporter & Diagnostics Link Configuration:**
  - `OTEL_EXPORTER_OTLP_ENDPOINT` or `Observability:OtlpEndpoint` (empty by default -> OTLP exporter disabled).
  - `OTEL_SERVICE_NAME` or `Observability:ServiceName` (default `tromba-portal-api`).
  - `Observability:TraceSamplingRatio` (double `0.0..1.0`, default `1.0`).
  - `Observability:Links:LogsUrl`, `Observability:Links:TracesUrl`, `Observability:Links:DashboardsUrl` (optional HTTPS/HTTP deep links shown in `/admin/integrations`).
- **Structured JSON Logging:**
  - Always emit structured JSON on the Console sink (all environments) with `TraceId`, `SpanId`, scopes (`ProjectSlug`, `JobName`, `RunId`, `Outcome`), and mandatory secret redaction; also export via OTLP when `OtlpEndpoint` is configured.

## 7. Acceptance Criteria
1. Logs emitted as structured JSON include `TraceId` and redact all secrets/tokens.
2. Async `OutboxDispatcher` spans link cleanly to originating request traces via `TraceParent`.
3. RED and domain metrics are exported via OTLP without high-cardinality unbounded labels.
4. `/healthz` and `/readyz` accurately reflect service and database readiness.

## 8. As Built (`OBS-01`)

- **Structured JSON logs & redaction:** `RedactingJsonConsoleFormatter` emits single-line JSON on the Console sink in all environments with `traceId`, `spanId`, scopes (`ProjectSlug`, `JobName`, `RunId`, `Outcome`), and `SecretRedactor` scrubbing PATs, GitHub tokens, API keys, Authorization headers, session cookies, Data Protection payloads, and password hashes. `RedactingLogRecordProcessor` applies the same redaction prior to OTLP log export.
- **W3C trace propagation:** Frontend `apiClient` and download helpers attach W3C `traceparent` (`frontend/src/lib/trace.ts`); backend middleware echoes `traceparent` and records bounded `401`/`403` auth rejection metrics. EF Core migration `AddOutboxTraceParent` and `BackgroundJobs.sql` add nullable `"TraceParent"` columns on `outbox_messages` and `job_runs`. `TrombaDbContext` stamps `Activity.Current?.Id` onto new outbox rows; `OutboxDispatcherService` links `outbox.dispatch` consumer spans back to originating request traces via W3C `ActivityLink`; `JobRunner` persists `TraceParent` on `job_runs`.
- **OpenTelemetry packages & bounded metrics:** Wired `OpenTelemetry.*` `1.22.0` (upgraded from `1.12.0` to eliminate `NU1902` moderate advisories) and `Npgsql.OpenTelemetry` `10.0.1`, exporting via OTLP only when `OTEL_EXPORTER_OTLP_ENDPOINT` / `Observability:OtlpEndpoint` is configured. All bounded `TrombaPortal` domain instruments in §6 are implemented without high-cardinality labels.
- **Health probes & Admin diagnostics:** Added `GET /healthz`, `GET /readyz` (retaining `GET /health`), `GET /api/v1/admin/diagnostics` (`RequireAdmin`), and `SystemDiagnosticsCard` in `/admin/integrations`.
- **Docs:** Added `docs/monitoring.md` and updated `docs/README.md`, `docs/admin-console.md`, and `plan/ARCHITECTURE.md`.
