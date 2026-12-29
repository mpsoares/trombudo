# Tromba Portal — TODO

> **Rule:** One line per task. No implementation logs, test outputs, or review narratives here (put those in PR descriptions or commit messages). Historical notes live in `plan/archive/TODO-2026-12.md`. **Legend:** `[ ]` Todo | `[~]` In Progress | `[x]` Done | `[freeze]` Frozen | `[defer]` Deferred

## Active Locks

| Lock | Owner | Task / Branch |
| :--- | :--- | :--- |
| `migrations` (`TrombaDbContextModelSnapshot.cs`) | — | — |
| `openapi-client` (`frontend/src/api/schema.d.ts`) | — | — |
| `route:/admin` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/admin/integrations` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/ai-reviews` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/licenses` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/reports` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/sla` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/settings/sla` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `route:/suppressions` | `codex` | `BUG-03` / `feat/bug-03-project-selection` |
| `cli-flags` (`cli/`: `ArgParser`, `CliApp`, options, env vars) | — | — |
| `portal-contract` (`cli/` `PortalClient` + backend scan/policy/reachability DTOs) | — | — |
| `report-schema` (`cli/`: JSON/SARIF schema and models) | — | — |

Ad hoc `route:<path>` locks (for example `route:/admin`) are added as rows here when claimed and removed when released (`plan/WORKFLOW.md`, section 2).

## Key Decisions

Owner decisions (`ENV`, `A1`..`A7`, `B1`..`B6`, `MONO-01`, `MONO-COMP`, ...) live in `plan/DECISIONS.md`.

## Specs Index

A spec's `Status:` header is the spec's status; the row below is the task's (`plan/WORKFLOW.md`, section 3). New specs start from `plan/specs/_TEMPLATE.md`.

* `plan/specs/project-selection-and-approvals.md` — Complete project selection and license review corrections.
* `plan/specs/cli-portal-architecture-alignment.md` — CLI vs. Portal responsibilities.
* `plan/specs/reachability-analysis-async-sync-spec.md` — Async/surgical CI reachability & persistence across scans.
* `plan/specs/background-jobs.md` — `BackgroundService` loops, advisory locks, `JobRuns`, hardened Outbox (`BG-01`).
* `plan/specs/sla-policies-metrics-spec.md` — SLA policies, checkpoints, MTTR (no Teams alerts).
* `plan/specs/package-license-approvals-spec.md` — License identification rules, package approvals and the per-package permission answer (`B3-APP`).
* `plan/specs/cli-package-permission-spec.md` — The CLI asks the portal whether each package may be used (`CLI-05`).
* `plan/specs/cli-portal-sync.md` — `tromba sync` compares a repository's rules with the portal and requests them (`CLI-09`).
* `plan/specs/openapi-client-regeneration.md` — Regenerate the frontend API client (`FE-01`).
* `plan/specs/local-auth.md` — Local accounts and sign-in (`AUTH-01`); operator guide in `docs/local-auth.md`.
* `plan/specs/admin-console.md` — Unified `/admin` area (`ADM-01`).
* `plan/specs/company-profile.md` — Company name, website and contact in Admin, used in SBOMs and products (`ADM-02`).
* `plan/specs/monitoring.md` — OpenTelemetry, health and redaction (`OBS-01`).
* `plan/specs/reporting.md` — `/reports` workspace, `ReportModel`, report jobs (`REP-01`).
* `plan/specs/spdx3-export.md` — SPDX 3.0.1 SBOM export and what BSI TR-03183-2 asks for (`REP-07`).
* `plan/specs/cyclonedx-16-export.md` — CycloneDX export moves from 1.5 to 1.6, with the facts of the SPDX 3 file (`REP-08`).
* `plan/specs/cli-embedding.md` — The CLI under `cli/`: boundary, import record, pull procedure (`MONO-01`).
* `plan/specs/explicit-project-creation.md` — Scan upload never creates a portal project unless asked (`--portal-create-project`) (`ING-02`, `CLI-03`).
* `plan/specs/monorepo-components.md` — Repository components (`.csproj`/`package.json`), classification overrides, per-component attribution, partial scans, SLA exclusion (`COMP-01`..`COMP-04`, `CLI-04`).
* `plan/specs/package-health.md` — Portal-owned package health for stored SBOMs: deprecated, unlisted, abandoned, typosquat; information only (`PH-01`, `PH-02`; replaces `P4-09`).
* `plan/specs/sbom-import.md` — Create a project and import a CycloneDX/SPDX JSON SBOM (portal UI or pipeline API key) as its baseline inventory; vulnerability findings from `ActiveScan`, license findings from a portal evaluation job, registry license fill-in (`SBOM-01`..`SBOM-04`).
* `plan/specs/nvd-ratings.md` — Severity from NVD when OSV and GitHub have none, and an optional NVD API key (`SBOM-08`..`SBOM-10`).
* `plan/specs/scan-comparison.md` — Stored finding lists per scan, and naming what a pull request scan adds or resolves (`ING-06`).
* `plan/specs/notifications.md` — In-app list of the events the portal records (`NTF-01`).
* `plan/specs/page-tours.md` — A tour that explains every section of the open page (`UX-01`).
* `plan/specs/multi-tenancy.md` — Separate companies: one installation and database each, compared with shared models (`MT-01`).
* `plan/specs/tenant-admin.md` — Tenant admin interface: one tool for the operator to create, upgrade, suspend and remove companies (`MT-07`).
* `plan/specs/cra.md` — EU Cyber Resilience Act: signals for exploited vulnerabilities, cases with legal deadlines, releases with a kept SBOM (`CRA-01`).
* `plan/specs/email.md` — E-mail reminders about legal deadlines to named contacts (`NTF-02`).
* `plan/specs/email-accounts-alerts.md` — Password reset and invitations by e-mail, and e-mail about exploited vulnerabilities (`AUTH-02`, `CRA-07`).
* `plan/specs/email-users.md` — E-mail to Auditors and Admins about waiting requests and undecided licenses, and to requesters about results (`NTF-03`, `NTF-04`).
* `plan/specs/watchlist.md` — New vulnerabilities in products that are not packages, from NVD, ENISA EUVD and KEV (`P4-10`).
* `plan/specs/watchlist-enrichment.md` — Optional local `Vendor`, `Product`, and `VersionScope` refinements on watchlist rules (`WL-01`).
* `plan/specs/decision-register.md` — A reason for license policies, and the export of all license and package decisions (`GOV-10`).
* `plan/specs/auditor-roles.md` — Separate roles for license and security decisions, and no approval of one's own suppression (`AUTH-03`).
* `plan/specs/cli-upload-parity.md` — The CLI uses the portal's VEX kinds and uploads package digests (`CLI-02`).
* `plan/specs/ai-pr-security-review.md` — AI PR reviews, triage, project guidance, context and quality measurement (`AI-01`..`AI-12`).
* `plan/specs/_TEMPLATE.md` — Template for new specs.

## Active & Next Tasks

| ID | Status | Scope | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BUG-03** | `[~]` | `[frontend]` `[docs]` | `feat/bug-03-project-selection` | `codex` | `project-selection-and-approvals.md` | Complete project choices and reliable license review actions and pagination |
| **P4-10** | `[x]` | `[backend]` `[frontend]` | `feat/p4-10-watchlist` | `gemini` | `watchlist.md` | Rules, the `WatchlistSync` job over NVD, EUVD and KEV, `/watchlist` and work items as specified |
| **WL-01** | `[x]` | `[backend]` `[frontend]` | `feat/wl-01-watchlist-enrichment` | `gemini` | `watchlist-enrichment.md` | Watchlist rules support optional local `Vendor`, `Product`, and `VersionScope` refinements, NVD CPE & EUVD version extraction, and dropping provably out-of-scope versions |
| **AUTH-03** | `[x]` | `[backend]` `[frontend]` | `feat/auth-03-auditor-roles` | `claude` | `auditor-roles.md` | License and AppSec auditors decide only in their area, and nobody but an Admin approves their own suppression |
| **GOV-10** | `[x]` | `[backend]` `[frontend]` | `feat/gov-10-decision-register` | `gemini` | `decision-register.md` | License policies need a reason, and an Auditor exports the complete register of package decisions, license policies and identification rules |
| **ADO-03** | `[x]` | `[backend]` | `feat/ado-03-war-room-sla` | `gemini` | `docs/background-jobs.md` | War room tickets state the earliest SLA deadline of the findings they cover, as tickets for findings already do (`ADO-01`) |
| **CRA-06** | `[x]` | `[backend]` `[frontend]` | `feat/cra-06-release-scope` | `claude` | `cra.md` §3.3 rule 10 | Releases count and list vulnerabilities of production packages by default, and show those of dev and test packages on request |
| **AUTH-02** | `[x]` | `[backend]` `[frontend]` | `feat/email-accounts-alerts` | `claude` | `email-accounts-alerts.md` §3.1–3.3 | A user resets a forgotten password by e-mail, and a new user is invited by e-mail |
| **CRA-07** | `[x]` | `[backend]` `[frontend]` | `feat/cra-07-exploited-mail` | `claude` | `email-accounts-alerts.md` §3.4 | Contacts get an e-mail about new exploited vulnerabilities |
| **NTF-03** | `[x]` | `[backend]` `[frontend]` | `feat/ntf-03-review-mails` | `claude` | `email-users.md` §3.1–3.3 | Auditors and Admins get an e-mail about new suppression requests and undecided licenses |
| **NTF-04** | `[x]` | `[backend]` `[frontend]` | `feat/ntf-04-user-result-mails` | `gemini` | `email-users.md` §3.4 | A user gets an e-mail when a request is decided or a report is ready or failed |
| **CLI-11** | `[x]` | `[cli]` `[infra]` `[docs]` | `feat/cli-11-cli-releases` | `gemini` | `cli-embedding.md` §7 | A tag in this repository publishes the CLI, `tromba update` and the install guides point here, and no portal image is built by a CLI tag |
| **AI-03** | `[x]` | `[backend]` `[frontend]` | `feat/ai-03-ado-pr-comments` | `gemini` | `ai-pr-security-review.md` | Portal posts updatable Azure DevOps PR summary and capped inline threads via Outbox behind `IPullRequestCommentPoster`, only in the bound repository. After `AI-05` |
| **AI-04** | `[x]` | `[backend]` `[frontend]` | `feat/ai-04-appsec-triage` | `gemini` | `ai-pr-security-review.md` | Cross-project `/ai-reviews` AppSec triage queue, precision metrics and Azure DevOps work item creation from confirmed findings. After `AI-05` |
| **AI-06** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/ai-06-developer-triage` | `codex` | `ai-pr-security-review.md` | Developer AI review triage across projects with AppSec-only risk acceptance |
| **AI-05** | `[x]` | `[backend]` `[frontend]` | `feat/ai-05-review-ui` | `codex` | `ai-pr-security-review.md` | Admin AI Review page with usage, and the project AI Reviews tab and settings. After `AI-01` |
| **AI-10** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/ai-10-triage-feedback` | `codex` | `ai-pr-security-review.md` | Triage feedback and precision independent of remediation |
| **AI-12** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/ai-12-model-benchmarking` | `gemini` | `ai-pr-security-review.md` | Model benchmarking and review effectiveness |

## Completed Milestones (Summary)

* `[x]` **Bug sprint 2 (`BUG-02`)** — Corrected report scope selection, history, expiry and retention editing.
* `[x]` **Bug sprint 1 (`BUG-01`)** — Corrected AI benchmark comparison inputs, scoring and results.
* `[x]` **Phase 0 (`P0-01`..`P0-05`):** Repo, `.NET 10` API + EF Core Postgres 17, Auth/RBAC, React/Vite + OpenAPI client.
* `[x]` **Phase 1 (`P1-01`..`P1-10`):** Scan ingestion, SBOM/findings read APIs, license policies, suppressions, audit logs, UI & initial CLI sync.
* `[x]` **Phase 2 (`P2-01`..`P2-07`):** Suppression request/review workflow, active scan worker, Outbox, Teams & AzDO connectors, UI.
* `[x]` **Phase 3 (`P3-01`..`P3-10`):** Project groups/API keys/diffs, executive dashboard & triage inbox, compliance reports & weekly digest.
* `[x]` **Phase 4 (`P4-00a`..`P4-08`, `CLI-02a`):** Deep-links, advisory feeds & drawer, policy simulator, war room, upgrade campaigns, SVG badges, reachability ingestion (CLI 0.32.0), VEX taxonomy, license evidence & assessment metadata (portal side).
* `[x]` **SLA (`SLA-01`..`SLA-03`, `SLA-03a`):** Calculation engine, persisted policies, checkpoints & `/sla` analytics, resolution history kept across async reachability updates.
* `[x]` **Review Fixes (`A1`, `A3`):** `plan/` versioned, WIP committed, compose bound to `127.0.0.1`, bootstrap key gated, JWT audience guard.
* `[x]` **Ingest, jobs and auth (PRs #4–#8):** `ING-01` protected branches, tolerant reader and persistent reachability; `BG-01` background jobs and hardened Azure DevOps outbox; `AUTH-01` local accounts; `FE-01` API client in sync with `main` (regeneration gives no diff).
* `[x]` **Admin & reporting (`ADM-01`, `REP-01`, PRs #11–#12):** unified `/admin` console (spec `partial`: `OBS-01` and `P4-10` items left out); `/reports` workspace with `ReportModel`, `ReportArtifacts`, `ReportGenerator` + `ReportCleanup` jobs.
* `[x]` **Plan hygiene (`DOC-02`):** `plan/specs/_TEMPLATE.md`, `plan/DECISIONS.md`, advisory lock key registry, scope tags, `route:` locks, single contract list in `contracts/README.md`, stale specs corrected.
* `[x]` **CLI embedding (`MONO-01`, `CLI-01`, `GH-87`):** CLI embedded under `cli/` at upstream `7ce4d16` (CLI `0.33.1`), with `cli-ci.yml`, `contracts/` and the three CLI locks. `CLI-01` (`--portal-strict`, ETag, gzip) and `GH-87` (`--max-upgrade` bound) were already merged upstream.
* `[x]` **Portal guides (`DOC-01`, PR #17)** — documented all seven topics in `docs/README.md`, including CI onboarding, protected branches, governance, triage, delivery and incident response.
* `[x]` **Monitoring & observability (`OBS-01`, PR #18):** OpenTelemetry structured JSON logs with redaction, W3C `TraceParent` propagation (`outbox_messages` / `job_runs`), bounded RED & domain metrics, `/healthz` + `/readyz`, and `/admin/integrations` diagnostics card (`docs/monitoring.md`).
* `[x]` **Explicit project creation on scan upload (`ING-02`, PR #23)** — global keys opt in with `createProject`. The portal audits creation and returns `404 project_not_found` for unknown slugs by default.
* `[x]` **License obligations in the portal (`LIC-01`, PR #98):** obligations derived from the effective license (`LIC-PORTAL`); the registry fills licenses that a scan reported as `UNKNOWN` (`docs/license-compliance.md`).
* `[x]` **Jobs, monitoring and package health (`BG-02`, `OBS-02`, `PH-01`, `PH-02`):** own advisory lock per job, Aspire dashboard for local telemetry, and deprecated, abandoned or typosquatted packages (`docs/background-jobs.md`, `docs/monitoring.md`).
* `[x]` **Approvals and suppressions (`B3-APP`, `GOV-01`, `GOV-02`, `GOV-03`, `GOV-04`, `GOV-05`, `GOV-06`, `GOV-07`, `GOV-08`, `GOV-09`):** license identification, package approvals, and suppressions that only count once approved (`docs/suppression-review.md`, `docs/license-compliance.md`).
* `[x]` **CLI with the portal (`CLI-03`, `CLI-04`, `CLI-05`, `CLI-06`, `CLI-07`, `CLI-08`, `CLI-09`):** explicit project creation, components, package check, upload assessment and `tromba sync`.
* `[x]` **Scan ingestion and components (`ING-03`, `ING-04`, `ING-05`, `ING-06`, `ING-07`, `COMP-01`, `COMP-02`, `COMP-03`, `COMP-04`):** a scan closes only what it checked, scan comparison, safe project deletion, and monorepo components. `ING-06` was used for two tasks.
* `[x]` **Dashboard, tours and notifications (`DASH-02`, `DASH-03`, `DASH-04`, `DASH-05`, `DASH-06`, `DASH-07`, `DASH-08`, `SCAN-04`, `NTF-01`, `NTF-02`, `UX-01`):** honest figures, full exports, shareable links, age of the vulnerability data, notifications, e-mail and page tours.
* `[x]` **SBOM import and ratings (`SBOM-01`, `SBOM-02`, `SBOM-03`, `SBOM-04`, `SBOM-05`, `SBOM-06`, `SBOM-07`, `SBOM-08`, `SBOM-09`, `SBOM-10`):** import of CycloneDX and SPDX, license evaluation, severity from GitHub and NVD, and who rated a finding (`docs/sbom-import.md`).
* `[x]` **Reports and exports (`ADM-02`, `REP-02`, `REP-03`, `REP-04`, `REP-05`, `REP-06`, `REP-07`, `REP-08`):** complete reports, SARIF, valid SPDX 2.3, SPDX 3.0.1, CycloneDX 1.6 and the company profile (`docs/reporting.md`).
* `[x]` **SLA and work items (`SLA-04`, `SLA-05`, `SLA-06`, `ADO-01`, `ADO-02`):** SLA clocks that follow approvals and every upload, and Azure DevOps work items with context (`docs/sla-engine.md`).
* `[x]` **Separate companies (`MT-01`, `MT-02`, `MT-03`, `MT-04`, `MT-05`, `MT-06`, `MT-07`, `MT-08`, `MT-09`, `MT-10`, `MT-11`, `MT-12`, `MT-13`):** Helm chart with one installation for each company, isolation test in CI, tenant admin tool and UAT in minikube (`deploy/helm/README.md`).
* `[x]` **Cyber Resilience Act (`CRA-01`..`CRA-05`):** spec, signals for exploited vulnerabilities, products and cases with deadlines, releases with a kept SBOM and checks for new vulnerabilities, evidence report per product (`docs/cra.md`).
* `[x]` **CLI-10** — Closed without a build: gate settings and exclusions stay with the repository (`GATE-LOCAL`).
* `[x]` **AI-01** — Opt-in PR review API, quotas, in-memory worker, cache, finding identity and content cleanup (PR #133).
* `[x]` **AI-02** — CLI submits filtered and scrubbed PR diffs for opt-in review (PR #134).
* `[x]` **AI-07** — Versioned project context and custom review instructions with AppSec approval (PR #144).
* `[x]` **AI-08** — Built-in review profiles and component guidance overrides (PR #145).
* `[x]` **AI-09** — Review coverage, exclusions and omitted context (PR #146).
* `[x]` **AI-11** — Opt-in bounded intelligent code context across CLI, portal and UI.
* `[x]` **CLI-02** — The CLI uses the portal’s VEX kinds and uploads validated lockfile digests (PR #140).

## Frozen / Deferred

* `[freeze]` **P4-07 CLI evidence** — Obligations, curation history & texts frozen until CLI sends them (`B2`).
* `[defer]` **B6 Login** — Entra browser sign-in deferred until Azure app registration exists.
* `[defer]` **PF-01** — Private feed checks (`--check-feeds` / `tromba feeds`).
* `[defer]` **PF-02** — Managed scanners (`--trivy` / SARIF secrets, IaC, containers).
