# Portal documentation

These pages describe how shipped behavior works, for people who use or run the portal. They are not plans: intent and acceptance criteria live in `plan/specs/`, and code on `main` wins if a page is out of date (`AGENTS.md`, "Source of Truth").

Write or update the page for a feature in the same pull request that changes it (`plan/WORKFLOW.md`, "Docs Discipline"). One page per feature; add it to the table below.

The CLI has its own documentation in `cli/docs/` (imported from upstream; see `plan/specs/cli-embedding.md`).

## Pages

| Page | Covers |
| :--- | :--- |
| [local-auth.md](local-auth.md) | Local accounts, sign-in modes, user administration, audit actions |
| [admin-console.md](admin-console.md) | Unified `/admin` console: access, API keys, projects, feeds, jobs, outbox, integrations |
| [reporting.md](reporting.md) | `/reports` workspace, `ReportModel`, PDF/HTML/CSV/JSON/NOTICE artifacts, retention, `ReportGenerator` & `ReportCleanup` |
| [monitoring.md](monitoring.md) | OpenTelemetry logging/tracing/metrics, secret redaction, `/healthz` + `/readyz`, Admin diagnostics |
| [sla-engine.md](sla-engine.md) | SLA policies, clocks, checkpoints, `SlaAlerts` job |
| [advisory-feeds.md](advisory-feeds.md) | Finding details drawer, advisory lookups |
| [reachability.md](reachability.md) | Reachability verdicts from the CLI |
| [assessment-metadata.md](assessment-metadata.md) | Assessment completeness and dependency scope |
| [license-compliance.md](license-compliance.md) | License obligations, curation and notice evidence |
| [license-policy-preview.md](license-policy-preview.md) | Previewing a license policy change |
| [suppression-taxonomy.md](suppression-taxonomy.md) | Suppression reasons and rule status |
| [project-badges.md](project-badges.md) | README badges |
| [upgrade-campaigns.md](upgrade-campaigns.md) | Dependency sprawl and upgrade campaigns |
| [war-room.md](war-room.md) | Zero-day impact search |

## Not documented yet

Tracked as `DOC-01` in `plan/TODO.md`. Until a page exists, the spec or the OpenAPI document (`/openapi/v1.json`) is the reference.

| Feature | Reference for now |
| :--- | :--- |
| Background jobs, the outbox, Azure DevOps delivery and its settings (`BG-01`) | `plan/specs/background-jobs.md` |
| Protected branches and tolerant scan ingestion (`ING-01`) | `plan/specs/cli-portal-architecture-alignment.md` |
| Scan upload, policy sync and API keys | OpenAPI document |
| Projects and project groups | OpenAPI document |
| Suppression request and review workflow, audit log | OpenAPI document |
| Executive dashboard, triage inbox, executive digest | OpenAPI document |
| Incident impact and response (`P4-02`) | `plan/ARCHITECTURE.md` |
