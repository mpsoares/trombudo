# Monitoring & Observability

Tromba Portal emits OpenTelemetry-compatible structured logs, W3C distributed traces, and bounded RED + domain metrics, alongside Kubernetes-ready liveness/readiness probes and an Admin diagnostics summary.

## Configuration

OTLP export is **disabled by default** when no OTLP endpoint is configured.

| Variable / Config Key | Default | Description |
| --- | --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `Observability:OtlpEndpoint` | empty (disabled) | OTLP collector endpoint (`http://` or `https://`). Enables OTLP export for logs, traces, and metrics. |
| `OTEL_SERVICE_NAME` / `Observability:ServiceName` | `tromba-portal-api` | OpenTelemetry `service.name` resource attribute. |
| `OBSERVABILITY_TRACE_SAMPLING_RATIO` / `Observability:TraceSamplingRatio` | `1.0` | Head trace sampling ratio (`0.0` to `1.0`, parent-based). Lower during bulk scans to cap trace volume. |
| `OBSERVABILITY_LOGS_URL` / `Observability:Links:LogsUrl` | empty | Optional external logs UI link shown in **Admin Console → Integrations & System**. |
| `OBSERVABILITY_TRACES_URL` / `Observability:Links:TracesUrl` | empty | Optional external traces UI link shown in **Admin Console → Integrations & System**. |
| `OBSERVABILITY_DASHBOARDS_URL` / `Observability:Links:DashboardsUrl` | empty | Optional external dashboards link shown in **Admin Console → Integrations & System**. |

Only `http://` and `https://` URLs without embedded credentials are accepted for external links.

## Structured JSON logging & redaction

The backend writes single-line structured JSON logs to stdout in all environments (and exports them via OTLP when configured). Each log record includes `timestamp`, `level`, `category`, `traceId`, `spanId`, `message`, and active scope attributes (`ProjectSlug`, `JobName`, `RunId`, `Outcome`).

Mandatory redaction (`SecretRedactor` + `RedactingLogRecordProcessor`) strips secrets from messages, structured fields, scopes, and exception messages before emission:

- Sensitive field names (`Password`, `PasswordHash`, `PersonalAccessToken`, `GitHubToken`, `X-Api-Key`, `Authorization`, `Cookie`, `SecurityStamp`, `RawKey`, `pat`, etc.)
- `Bearer` / `Basic` authorization headers, `ghp_*` / `github_pat_*` / `trmb_*` / `dp:v1:*` tokens, `tromba.session=*` cookies, URL userinfo (`https://user:pass@host`), and sensitive query parameters (`token=`, `pat=`, `api_key=`, `password=`, `secret=`).

## Distributed tracing (W3C `traceparent`)

- **Frontend → Backend:** `apiClient` and report download helpers generate and send a W3C `traceparent` header (`00-<traceId>-<spanId>-01`) on API requests. The backend echoes the active `traceparent` on HTTP responses.
- **Backend → PostgreSQL:** Traced via `OpenTelemetry.Instrumentation.AspNetCore`, `OpenTelemetry.Instrumentation.Http` (outbound URLs stripped of query strings), and `Npgsql.OpenTelemetry`.
- **Async Outbox & Background Jobs:**
  - `TrombaDbContext` automatically persists `Activity.Current?.Id` onto newly inserted `outbox_messages."TraceParent"` rows.
  - `OutboxDispatcherService` starts an `outbox.dispatch` consumer span linked back to the originating HTTP request via W3C `ActivityLink` parsed from `outbox_messages."TraceParent"`.
  - `JobRunner` wraps each job run in a `job.<JobName>` span and persists `TraceParent` on `job_runs`.

## Metrics catalog

Exported via OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured (no Prometheus scrape endpoint). All custom labels are strictly bounded — project slugs, user IDs, emails, and raw URLs are never emitted as metric labels.

### HTTP / API (ASP.NET Core OTel instrumentation)
- Standard OTel HTTP server metrics (`http.server.request.duration`, `http.server.active_requests`) covering request rate, `4xx`/`5xx` status codes, and latency histograms.

### Domain metrics (Meter: `TrombaPortal`)

| Instrument | Type | Unit | Allowed Labels |
| --- | --- | --- | --- |
| `tromba.ingest.duration` | Histogram | `ms` | `outcome` (`succeeded`, `failed`, `validation_error`) |
| `tromba.ingest.warnings` | Counter | `{warning}` | `source` (`scan`, `reachability`) |
| `tromba.ingest.failures` | Counter | `{failure}` | `reason` (`validation`, `project_not_found`, `schema`, `unexpected`) |
| `tromba.jobs.runs` | Counter | `{run}` | `job_name`, `status` (`Succeeded`, `Failed`, `Skipped`), `trigger` (`Scheduled`, `Manual`, `PostFeedSync`) |
| `tromba.outbox.pending_oldest_age` | ObservableGauge | `s` | *(none)* |
| `tromba.outbox.dead_letter` | ObservableGauge | `{message}` | `destination` (`AzureDevOps`, `Portal`, `Unsupported`) |
| `tromba.outbox.azdo_retries` | Counter | `{retry}` | `reason` (`http`, `network`, `timeout`, `credential`, `other`) |
| `tromba.feeds.failures` | Counter | `{failure}` | `feed` (`osv`, `kev`, `epss`, `ghsa`) |
| `tromba.auth.rejections` | Counter | `{rejection}` | `status_code` (`401`, `403`), `scheme` (`session`, `bearer`, `apikey`, `dev`, `anonymous`) |

## Health endpoints & Admin diagnostics

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | Anonymous | Liveness probe (`200 Alive`, process serving HTTP, no DB call). |
| `GET /readyz` | Anonymous | Readiness probe (`200 Ready` when PostgreSQL is reachable, `503` otherwise). |
| `GET /health` | Anonymous | Legacy health endpoint retained for Docker Compose health checks. |
| `GET /api/v1/admin/diagnostics` | `Admin` | Summary shown in **Admin Console → Integrations & System** (liveness, readiness, version, OTLP status/host without credentials, sampling ratio, outbox backlog, configured external links). |

## Alert recommendations

When connecting an external alerting stack (Grafana, OpenObserve, Alertmanager):

1. **Sustained 5xx rate:** `http.server.request.duration` count with `http.response.status_code >= 500` above 1% for 5 minutes.
2. **Dead-letter outbox messages:** `tromba.outbox.dead_letter > 0` (inspect and retry under **Admin Console → Operations**).
3. **Growing outbox backlog:** `tromba.outbox.pending_oldest_age > 600` seconds.
4. **Consecutive `FeedSync` failures:** `tromba.jobs.runs{job_name="FeedSync",status="Failed"}` increasing over 2 consecutive intervals, or sustained `tromba.feeds.failures`.
