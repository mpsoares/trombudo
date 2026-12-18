# Tromba Portal — TODO

> **Rule:** One line per task. No implementation logs, test outputs, or review narratives here (put those in PR descriptions or commit messages). Historical notes live in `plan/archive/TODO-2026-12.md`. **Legend:** `[ ]` Todo | `[~]` In Progress | `[x]` Done | `[freeze]` Frozen | `[defer]` Deferred

## Active Locks

* `migrations` (`TrombaDbContextModelSnapshot.cs`): (none)
* `openapi-client`: (none)

## Key Decisions (2026-12-17)

* **Env:** Docker UAT (`http://127.0.0.1:5173`) is also local dev; loopback-only. Disposable DB for automated tests.
* **Auth (`B6`):** Dev auth stays until Entra app registration exists (login deferred).
* **Teams (`A6`):** Ignore Teams in Outbox hardening (incoming webhooks being retired).
* **Branches (`A4`):** Project defines protected branches; client `DefaultBranch` only seeds new projects.
* **Health (`B5`):** Portal owns package health for stored SBOM.
* **Licenses (`B2`):** CLI sends `License` per package; portal may enrich on shared package row separately. P4-07 CLI evidence stays frozen.

## Specs Index

* `plan/specs/architecture-alignment.md` — `Status: partial` — CLI vs. Portal responsibilities.
* `plan/specs/reachability.md` — `Status: partial` — Async/surgical CI reachability & persistence across scans.
* `plan/specs/background-jobs.md` — `Status: planned` — Cadenced `BackgroundService` loops, `pg_try_advisory_lock`, `JobRuns`, hardened Outbox.
* `plan/specs/sla-policies-metrics-spec.md` — `Status: built` — SLA policies, checkpoints, MTTR (no Teams alerts).
* `plan/specs/package-license-approvals.md` — `Status: planned` — Bulk/filtered audit records & explicit deny-list.
* `plan/specs/openapi-client-regeneration.md` — `Status: planned` — Regenerate the frontend API client after `ING-01`/`BG-01`.

## Active & Next Tasks

| ID | Status | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ING-01** | `[x]` | `feat/ing-01-ingest-integrity` | `claude-1` | `architecture-alignment.md`, `reachability.md` | **A4** protected branches (migration), **A5** tolerant enum reader + `warnings[]`, **B1** keep reachability until revision changes + `POST /api/v1/projects/{slug}/reachability` |
| **BG-01** | `[x]` | `feat/bg-01-background-jobs` | `claude-2` | `background-jobs.md` | Cadenced loops + `pg_try_advisory_lock`, `JobRuns` + Admin endpoints, **A6** Outbox 1-row-per-dest (no Teams) + HTTP outside tx + `DeadLetter`/retry, **A7** encrypt AzDO PAT (HTTPS only) |
| **SLA-03a** | `[x]` | `feat/sla-03-reachability-history` | `codex` | `sla-policies-metrics-spec.md` | Preserve resolution history on asynchronous reachability updates and verify policy recalculation |
| **FE-01** | `[ ]` | — | — | `openapi-client-regeneration.md` | Regenerate `frontend/src/api/schema.d.ts` from `main` (`ING-01` + `BG-01` additions, additive diff); claim/release `openapi-client` lock; `npm run typecheck` + `npm run build` pass; no UI changes |
| **AUTH-01** | `[~]` | `feat/auth-01-local-auth` | `claude-auth-01` | `local-auth.md` | Local accounts (`AUTH_MODE=Local\|EntraId\|Hybrid\|Dev`), bootstrap admin, lockout, cookie session, `/api/v1/admin/users` |
| **P4-10** | `[~]` | `codex/phase-4-reference-links` | — | `P4-10` | Schema/matcher already in `main`; add feed sync (`B4`), endpoints, Outbox hook & `/watchlist` UI |
| **B3-APP** | `[ ]` | — | — | `package-license-approvals.md` | Bulk/filtered package audit records + deny-list (after CLI reads `blacklistedPackages[]` & per-project license fix) |
| **P4-09** | `[ ]` | — | — | — | Portal-owned registry package health for stored SBOM (`B5`) |
| **CLI-01** | `[~]` | `feat/portal-integration` | — | `tromba` repo | Rebase & merge `98791db` to `origin/main` (`--portal-strict`, ETag, gzip) |
| **CLI-02** | `[ ]` | — | — | `tromba` repo | Remaining Wave 2 telemetry (config YAML, `vexKind`, obligations/curation, assessment metadata) |

## Completed Milestones (Summary)

* `[x]` **Phase 0 (`P0-01`..`P0-05`):** Repo, `.NET 10` API + EF Core Postgres 17, Auth/RBAC, React/Vite + OpenAPI client.
* `[x]` **Phase 1 (`P1-01`..`P1-10`):** Scan ingestion, SBOM/findings read APIs, license policies, suppressions, audit logs, UI & initial CLI sync.
* `[x]` **Phase 2 (`P2-01`..`P2-07`):** Suppression request/review workflow, active scan worker, Outbox, Teams & AzDO connectors, UI.
* `[x]` **Phase 3 (`P3-01`..`P3-10`):** Project groups/API keys/diffs, executive dashboard & triage inbox, compliance reports & weekly digest.
* `[x]` **Phase 4 (`P4-00a`..`P4-08`, `CLI-02a`):** Deep-links, advisory feeds & drawer, policy simulator, war room, upgrade campaigns, SVG badges, reachability ingestion (CLI 0.32.0), VEX taxonomy, license evidence & assessment metadata (portal side).
* `[x]` **SLA (`SLA-01`..`SLA-03`):** Calculation engine, persisted policies, checkpoints & `/sla` analytics (merged in `chore/track-plan-and-lockdown`).
* `[x]` **Review Fixes (`A1`, `A3`):** `plan/` versioned, WIP committed, compose bound to `127.0.0.1`, bootstrap key gated, JWT audience guard.

## Frozen / Deferred

* `[freeze]` **P4-07 CLI evidence** — Obligations, curation history & texts frozen until CLI sends them (`B2`).
* `[defer]` **B6 Login** — Entra SPA/API login deferred until Azure app registration exists.
* `[defer]` **PF-01** — Private feed checks (`--check-feeds` / `tromba feeds`).
* `[defer]` **PF-02** — Managed scanners (`--trivy` / SARIF secrets, IaC, containers).