# Monitoring & Observability (`OBS-01`)

Status: planned
Owner: backend / frontend / infra
Scope: OpenTelemetry-based structured logs, distributed traces, RED/domain metrics, redaction, and minimal `/admin/system` diagnostics.

**Baseline (2026-12-18):** the only health endpoint is `GET /health` (database check). There is no OpenTelemetry package, no `/healthz` / `/readyz` split and no `TraceParent` column. Keep `/health` working for Docker and compose health checks when adding `/healthz` and `/readyz`.

**Migration lock:** adding `TraceParent` (`text`, nullable) to `JobRuns` and `OutboxMessages` needs a migration, so claim `migrations` first. Do not change the built `BG-01` contract otherwise: the dead-letter route stays `GET /api/v1/admin/outbox/dead-letter`.

## 1. Goals & Non-Goals

### Goals
- Emit clean **logs, traces, and metrics** via OpenTelemetry (OTLP) with correlation across HTTP requests, ingest, and background jobs.
- Provide a minimal operational summary in `/admin` → Integrations & System (`ADM-01`) with healthchecks and deep links to the external observability stack.
- Enforce strict secret redaction (`A7`).

### Non-Goals
- Building a custom Grafana/OpenObserve clone inside the Trombudo UI.
- Storing unbounded raw scan payloads or PII inside traces or logs.

## 2. Logs (Structured + Correlated)
- Format: JSON structured logs with `TraceId`, `SpanId`, `ProjectSlug` (when applicable), `JobName`, `RunId`, and `Outcome`.
- **Mandatory Redaction:** Never log AzDO PATs (`A7`), GitHub tokens, API keys, `Authorization` headers, cookies, or password hashes.
- Configurable log levels and sampling for verbose ingest diagnostics.

## 3. Traces (End-to-End W3C Propagation)
- Propagate W3C `traceparent` across `frontend` → `backend` → PostgreSQL/Redis → `OutboxDispatcher` / `JobRuns`.
- Persist `TraceParent` on `OutboxMessages` and `JobRuns` so asynchronous background execution links back to the originating HTTP request/scan.
- Configurable head/tail sampling to avoid storage spikes during bulk scans.

## 4. Metrics (RED + Domain)
- **HTTP / API:** request rate, `4xx`/`5xx` error rate, latency histograms (`p50`, `p95`, `p99`).
- **Ingest (`ING-01`):** parse duration, `warnings[]` count, validation/schema failures.
- **Jobs & Outbox (`BG-01`):** `JobRuns` count by status, oldest pending outbox item age, `DeadLetter` gauge, AzDO retry counter.
- **Feeds & Auth:** sync failure counters (OSV/GHSA/KEV/EPSS), `401`/`403` auth rejection counters.

## 5. Healthchecks, Alerting & Admin Surface
- Endpoints: `/healthz` (liveness) and `/readyz` (readiness incl. DB connectivity).
- Basic alert recommendations: sustained `5xx` rate, growing outbox backlog, `DeadLetter > 0`, consecutive `FeedSync` failures.
- `/admin` system card displays health status, portal version, OTLP exporter status, and configurable external links for Logs / Traces / Dashboards.

## 6. Acceptance Criteria
1. Logs emitted as structured JSON include `TraceId` and redact all secrets/tokens.
2. Async `OutboxDispatcher` spans link cleanly to originating request traces via `TraceParent`.
3. RED and domain metrics are exported via OTLP without high-cardinality unbounded labels.
4. `/healthz` and `/readyz` accurately reflect service and database readiness.
