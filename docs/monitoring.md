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

## Local demo viewer (Aspire Dashboard)

For local development and demos, `docker-compose.yml` includes the standalone .NET Aspire Dashboard (`mcr.microsoft.com/dotnet/aspire-dashboard:13.6.5`) under the optional **`observability`** profile (`OBS-DEMO` in `plan/DECISIONS.md`). Plain `docker compose up` does not start it and leaves OTLP export disabled.

```powershell
# Start the full stack with the Aspire Dashboard
docker compose --profile observability up -d

# If the stack was already running without the profile, recreate backend and frontend
# (frontend's nginx caches the backend container IP at startup)
docker compose --profile observability up -d --force-recreate backend frontend
```

- **Dashboard UI:** `http://127.0.0.1:18888` (override the host port with `ASPIRE_DASHBOARD_PORT`).
- **OTLP gRPC ingest:** `http://aspire-dashboard:18889` on the internal Docker Compose network only (port `18889` is not published to the host). When no external `OTEL_EXPORTER_OTLP_ENDPOINT` is set, the `backend` container automatically exports directly to `http://aspire-dashboard:18889` (no OpenTelemetry Collector).
- **Viewing telemetry:**
  - **Structured Logs** (`http://127.0.0.1:18888/structuredlogs`): JSON log records with `TraceId`/`SpanId`, redacted secrets, and job/ingest attributes.
  - **Traces** (`http://127.0.0.1:18888/traces`): End-to-end HTTP, PostgreSQL (`Npgsql`), and background job spans (`job.*`, `outbox.dispatch` with W3C `ActivityLink` to the originating request).
  - **Metrics** (`http://127.0.0.1:18888/metrics`): ASP.NET Core RED metrics (`http.server.request.duration`) and `TrombaPortal` domain metrics (`tromba.ingest.*`, `tromba.jobs.runs`, `tromba.outbox.*`, `tromba.feeds.failures`, `tromba.auth.rejections`).
- **Optional Admin Console deep links:** Set `OBSERVABILITY_LOGS_URL=http://127.0.0.1:18888/structuredlogs`, `OBSERVABILITY_TRACES_URL=http://127.0.0.1:18888/traces`, and `OBSERVABILITY_DASHBOARDS_URL=http://127.0.0.1:18888/metrics` in `.env` to surface one-click links in **Admin Console → Integrations & System**.
- **Demo-only limits:** Authentication is disabled (`ASPIRE_DASHBOARD_UNSECURED_ALLOW_ANONYMOUS=true`, loopback-only) and telemetry is kept strictly in memory (lost on container restart). Do not use this container as a production observability stack.

## Structured JSON logging & redaction

The backend writes single-line structured JSON logs to stdout in all environments (and exports them via OTLP when configured). Each log record includes `timestamp`, `level`, `category`, `traceId`, `spanId`, `message`, and active scope attributes (`ProjectSlug`, `JobName`, `RunId`, `Outcome`).

Mandatory redaction (`SecretRedactor` + `RedactingLogRecordProcessor`) strips secrets from messages, structured fields, scopes, and exception messages before emission:

- Sensitive field names (`Password`, `PasswordHash`, `PersonalAccessToken`, `GitHubToken`, `NvdApiKey`, `X-Api-Key`, `Authorization`, `Cookie`, `SecurityStamp`, `RawKey`, `pat`, etc.)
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
| `tromba.jobs.runs` | Counter | `{run}` | `job_name`, `status` (`Succeeded`, `Failed`, `Skipped`), `trigger` (`Scheduled`, `Manual`, `PostFeedSync`, `SbomImport`, `ScanUploaded`, `PolicyChange`, `ReleaseCreated`) |
| `tromba.package_scoring.fetches` | Counter | `{fetch}` | `source` (`deps_dev`, `npm_downloads`, `nuget_search`), `outcome` (`ok`, `not_found`, `error`, `rate_limited`) |
| `tromba.outbox.pending_oldest_age` | ObservableGauge | `s` | *(none)* |
| `tromba.outbox.dead_letter` | ObservableGauge | `{message}` | `destination` (`AzureDevOps`, `AzureDevOpsPrComment`, `GitHubIssue`, `GitHubPrComment`, `Email`, `Portal`, `Unsupported`) |
| `tromba.outbox.github_deliveries` | Counter | `{delivery}` | `operation`, `outcome` |
| `tromba.cra.open_cases` | ObservableGauge | `{case}` | *(none)* |
| `tromba.cra.overdue_steps` | ObservableGauge | `{step}` | *(none)* |
| `tromba.cra.unassessed_signals` | ObservableGauge | `{signal}` | *(none)* |
| `tromba.outbox.azdo_retries` | Counter | `{retry}` | `reason` (`http`, `network`, `timeout`, `credential`, `other`) |
| `tromba.feeds.failures` | Counter | `{failure}` | `feed` (`osv`, `kev`, `epss`, `ghsa`, `nvd`) |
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
