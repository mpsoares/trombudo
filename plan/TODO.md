# Tromba Portal — TODO

> **Rule:** One line per task. No implementation logs, test outputs, or review narratives here (put those in PR descriptions or commit messages). Historical notes live in `plan/archive/TODO-2026-12.md`. **Legend:** `[ ]` Todo | `[~]` In Progress | `[x]` Done | `[freeze]` Frozen | `[defer]` Deferred

## Active Locks

| Lock | Owner | Task / Branch |
| :--- | :--- | :--- |
| `migrations` (`TrombaDbContextModelSnapshot.cs`) | — | — |
| `openapi-client` (`frontend/src/api/schema.d.ts`) | — | — |

## Key Decisions (2026-12-17)

* **Env:** Docker UAT (`http://127.0.0.1:5173`) is also local dev; loopback-only. Disposable DB for automated tests.
* **Auth (`B6`):** Interactive sign-in is local accounts (`AUTH-01`, `AUTH_MODE`). Browser sign-in with Entra ID stays deferred until an Azure app registration exists; Dev auth is loopback-only.
* **Teams (`A6`):** Ignore Teams in Outbox hardening (incoming webhooks being retired).
* **Branches (`A4`):** Project defines protected branches; client `DefaultBranch` only seeds new projects.
* **Health (`B5`):** Portal owns package health for stored SBOM.
* **Licenses (`B2`):** CLI sends `License` per package; portal may enrich on shared package row separately. P4-07 CLI evidence stays frozen.

## Specs Index

A spec's `Status:` header is its only status. See `plan/WORKFLOW.md`.

* `plan/specs/cli-portal-architecture-alignment.md` — CLI vs. Portal responsibilities.
* `plan/specs/reachability-analysis-async-sync-spec.md` — Async/surgical CI reachability & persistence across scans.
* `plan/specs/background-jobs.md` — `BackgroundService` loops, advisory locks, `JobRuns`, hardened Outbox (`BG-01`).
* `plan/specs/sla-policies-metrics-spec.md` — SLA policies, checkpoints, MTTR (no Teams alerts).
* `plan/specs/package-license-approvals-spec.md` — Bulk/filtered audit records & explicit deny-list (`B3-APP`).
* `plan/specs/openapi-client-regeneration.md` — Regenerate the frontend API client (`FE-01`).
* `plan/specs/local-auth.md` — Local accounts and sign-in (`AUTH-01`); operator guide in `docs/local-auth.md`.
* `plan/specs/admin-console.md` — Unified `/admin` area (`ADM-01`).
* `plan/specs/monitoring.md` — OpenTelemetry, health and redaction (`OBS-01`).
* `plan/specs/reporting.md` — `/reports` workspace, `ReportModel`, report jobs (`REP-01`).

## Active & Next Tasks

| ID | Status | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P4-10** | `[~]` | — | — | — | Schema/matcher already in `main`; add feed sync (`B4`), endpoints, Outbox hook & `/watchlist` UI (no spec yet) |
| **ADM-01** | `[ ]` | — | — | `admin-console.md` | Unified `/admin` area for Admin-only screens (access, projects, feeds, jobs/outbox, integrations/system) |
| **OBS-01** | `[ ]` | — | — | `monitoring.md` | Structured logs, W3C trace propagation (`TraceParent` migration), RED/domain metrics, redaction, `/healthz` + `/readyz` |
| **REP-01** | `[ ]` | — | — | `reporting.md` | `ReportModel`, `ReportArtifacts`, `ReportGenerator` + `ReportCleanup` jobs, extending the existing `/reports` center |
| **B3-APP** | `[ ]` | — | — | `package-license-approvals-spec.md` | Bulk/filtered package audit records + deny-list (after CLI reads `blacklistedPackages[]` & per-project license fix) |
| **P4-09** | `[ ]` | — | — | — | Portal-owned registry package health for stored SBOM (`B5`) |
| **DOC-01** | `[ ]` | — | — | `docs/README.md` | Backfill the `docs/` pages listed as missing in `docs/README.md` (jobs & outbox, protected branches, Phase 1–3 basics) |
| **CLI-01** | `[~]` | `feat/portal-integration` | — | `tromba` repo | Rebase & merge `98791db` to `origin/main` (`--portal-strict`, ETag, gzip) |
| **CLI-02** | `[ ]` | — | — | `tromba` repo | Remaining Wave 2 telemetry (config YAML, `vexKind`, obligations/curation, assessment metadata) |

## Completed Milestones (Summary)

* `[x]` **Phase 0 (`P0-01`..`P0-05`):** Repo, `.NET 10` API + EF Core Postgres 17, Auth/RBAC, React/Vite + OpenAPI client.
* `[x]` **Phase 1 (`P1-01`..`P1-10`):** Scan ingestion, SBOM/findings read APIs, license policies, suppressions, audit logs, UI & initial CLI sync.
* `[x]` **Phase 2 (`P2-01`..`P2-07`):** Suppression request/review workflow, active scan worker, Outbox, Teams & AzDO connectors, UI.
* `[x]` **Phase 3 (`P3-01`..`P3-10`):** Project groups/API keys/diffs, executive dashboard & triage inbox, compliance reports & weekly digest.
* `[x]` **Phase 4 (`P4-00a`..`P4-08`, `CLI-02a`):** Deep-links, advisory feeds & drawer, policy simulator, war room, upgrade campaigns, SVG badges, reachability ingestion (CLI 0.32.0), VEX taxonomy, license evidence & assessment metadata (portal side).
* `[x]` **SLA (`SLA-01`..`SLA-03`, `SLA-03a`):** Calculation engine, persisted policies, checkpoints & `/sla` analytics, resolution history kept across async reachability updates.
* `[x]` **Review Fixes (`A1`, `A3`):** `plan/` versioned, WIP committed, compose bound to `127.0.0.1`, bootstrap key gated, JWT audience guard.
* `[x]` **Ingest, jobs and auth (PRs #4–#8):** `ING-01` protected branches, tolerant reader and persistent reachability; `BG-01` background jobs and hardened Azure DevOps outbox; `AUTH-01` local accounts; `FE-01` API client in sync with `main` (regeneration gives no diff).

## Frozen / Deferred

* `[freeze]` **P4-07 CLI evidence** — Obligations, curation history & texts frozen until CLI sends them (`B2`).
* `[defer]` **B6 Login** — Entra browser sign-in deferred until Azure app registration exists.
* `[defer]` **PF-01** — Private feed checks (`--check-feeds` / `tromba feeds`).
* `[defer]` **PF-02** — Managed scanners (`--trivy` / SARIF secrets, IaC, containers).
