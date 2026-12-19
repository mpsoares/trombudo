# Tromba Portal — TODO

> **Rule:** One line per task. No implementation logs, test outputs, or review narratives here (put those in PR descriptions or commit messages). Historical notes live in `plan/archive/TODO-2026-12.md`. **Legend:** `[ ]` Todo | `[~]` In Progress | `[x]` Done | `[freeze]` Frozen | `[defer]` Deferred

## Active Locks

| Lock | Owner | Task / Branch |
| :--- | :--- | :--- |
| `migrations` (`TrombaDbContextModelSnapshot.cs`) | `gemini` | `REP-01` / `feat/rep-01-reporting` |
| `openapi-client` (`frontend/src/api/schema.d.ts`) | `gemini` | `REP-01` / `feat/rep-01-reporting` |
| `cli-flags` (`cli/`: `ArgParser`, `CliApp`, options, env vars) | — | — |
| `portal-contract` (`cli/` `PortalClient` + backend scan/policy/reachability DTOs) | — | — |
| `report-schema` (`cli/`: JSON/SARIF schema and models) | — | — |

## Key Decisions (2026-12-17)

* **Env:** Docker UAT (`http://127.0.0.1:5173`) is also local dev; loopback-only. Disposable DB for automated tests.
* **Auth (`B6`):** Interactive sign-in is local accounts (`AUTH-01`, `AUTH_MODE`). Browser sign-in with Entra ID stays deferred until an Azure app registration exists; Dev auth is loopback-only.
* **Teams (`A6`):** Ignore Teams in Outbox hardening (incoming webhooks being retired).
* **Branches (`A4`):** Project defines protected branches; client `DefaultBranch` only seeds new projects.
* **Health (`B5`):** Portal owns package health for stored SBOM.
* **Licenses (`B2`):** CLI sends `License` per package; portal may enrich on shared package row separately. P4-07 CLI evidence stays frozen.
* **Repo (`MONO-01`, 2026-12-18):** The CLI is embedded under `cli/` as a one-way pull of `mpsoares/tromba`; no backporting; contract changes go in `contracts/`. Releases stay upstream.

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
* `plan/specs/cli-embedding.md` — The CLI under `cli/`: boundary, import record, pull procedure (`MONO-01`).

## Active & Next Tasks

| ID | Status | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P4-10** | `[~]` | — | — | — | Schema/matcher already in `main`; add feed sync (`B4`), endpoints, Outbox hook & `/watchlist` UI (no spec yet) |
| **ADM-01** | `[x]` | `feat/adm-01-admin-console` | `gemini` | `admin-console.md` | Unified `/admin` area for Admin-only screens (access, projects, feeds, jobs/outbox, integrations/system) |
| **OBS-01** | `[ ]` | — | — | `monitoring.md` | Structured logs, W3C trace propagation (`TraceParent` migration), RED/domain metrics, redaction, `/healthz` + `/readyz` |
| **REP-01** | `[~]` | `feat/rep-01-reporting` | `gemini` | `reporting.md` | `ReportModel`, `ReportArtifacts`, `ReportGenerator` + `ReportCleanup` jobs, extending the existing `/reports` center |
| **B3-APP** | `[ ]` | — | — | `package-license-approvals-spec.md` | Bulk/filtered package audit records + deny-list (after CLI reads `blacklistedPackages[]` & per-project license fix) |
| **P4-09** | `[ ]` | — | — | — | Portal-owned registry package health for stored SBOM (`B5`) |
| **DOC-01** | `[ ]` | — | — | `docs/README.md` | Backfill the `docs/` pages listed as missing in `docs/README.md` (jobs & outbox, protected branches, Phase 1–3 basics) |
| **CLI-02** | `[ ]` | — | — | `cli/` | Send/read `vexKind` (`P4-06`); verify upload parity for assessment metadata, license evidence (`P4-07`, frozen) and the `portal:` config block against the Portal contract |

## Completed Milestones (Summary)

* `[x]` **Phase 0 (`P0-01`..`P0-05`):** Repo, `.NET 10` API + EF Core Postgres 17, Auth/RBAC, React/Vite + OpenAPI client.
* `[x]` **Phase 1 (`P1-01`..`P1-10`):** Scan ingestion, SBOM/findings read APIs, license policies, suppressions, audit logs, UI & initial CLI sync.
* `[x]` **Phase 2 (`P2-01`..`P2-07`):** Suppression request/review workflow, active scan worker, Outbox, Teams & AzDO connectors, UI.
* `[x]` **Phase 3 (`P3-01`..`P3-10`):** Project groups/API keys/diffs, executive dashboard & triage inbox, compliance reports & weekly digest.
* `[x]` **Phase 4 (`P4-00a`..`P4-08`, `CLI-02a`):** Deep-links, advisory feeds & drawer, policy simulator, war room, upgrade campaigns, SVG badges, reachability ingestion (CLI 0.32.0), VEX taxonomy, license evidence & assessment metadata (portal side).
* `[x]` **SLA (`SLA-01`..`SLA-03`, `SLA-03a`):** Calculation engine, persisted policies, checkpoints & `/sla` analytics, resolution history kept across async reachability updates.
* `[x]` **Review Fixes (`A1`, `A3`):** `plan/` versioned, WIP committed, compose bound to `127.0.0.1`, bootstrap key gated, JWT audience guard.
* `[x]` **Ingest, jobs and auth (PRs #4–#8):** `ING-01` protected branches, tolerant reader and persistent reachability; `BG-01` background jobs and hardened Azure DevOps outbox; `AUTH-01` local accounts; `FE-01` API client in sync with `main` (regeneration gives no diff).
* `[x]` **CLI embedding (`MONO-01`, `CLI-01`, `GH-87`):** CLI embedded under `cli/` at upstream `7ce4d16` (CLI `0.33.1`), with `cli-ci.yml`, `contracts/` and the three CLI locks. `CLI-01` (`--portal-strict`, ETag, gzip) and `GH-87` (`--max-upgrade` bound) were already merged upstream.

## Frozen / Deferred

* `[freeze]` **P4-07 CLI evidence** — Obligations, curation history & texts frozen until CLI sends them (`B2`).
* `[defer]` **B6 Login** — Entra browser sign-in deferred until Azure app registration exists.
* `[defer]` **PF-01** — Private feed checks (`--check-feeds` / `tromba feeds`).
* `[defer]` **PF-02** — Managed scanners (`--trivy` / SARIF secrets, IaC, containers).
