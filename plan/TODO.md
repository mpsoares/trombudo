# Tromba Portal — TODO

> **Rule:** One line per task. No implementation logs, test outputs, or review narratives here (put those in PR descriptions or commit messages). Historical notes live in `plan/archive/TODO-2026-12.md`. **Legend:** `[ ]` Todo | `[~]` In Progress | `[x]` Done | `[freeze]` Frozen | `[defer]` Deferred

## Active Locks

| Lock | Owner | Task / Branch |
| :--- | :--- | :--- |
| `migrations` (`TrombaDbContextModelSnapshot.cs`) | — | — |
| `openapi-client` (`frontend/src/api/schema.d.ts`) | — | — |
| `cli-flags` (`cli/`: `ArgParser`, `CliApp`, options, env vars) | — | — |
| `portal-contract` (`cli/` `PortalClient` + backend scan/policy/reachability DTOs) | — | — |
| `report-schema` (`cli/`: JSON/SARIF schema and models) | — | — |

Ad hoc `route:<path>` locks (for example `route:/admin`) are added as rows here when claimed and removed when released (`plan/WORKFLOW.md`, section 2).

## Key Decisions

Owner decisions (`ENV`, `A1`..`A7`, `B1`..`B6`, `MONO-01`, `MONO-COMP`, ...) live in `plan/DECISIONS.md`.

## Specs Index

A spec's `Status:` header is the spec's status; the row below is the task's (`plan/WORKFLOW.md`, section 3). New specs start from `plan/specs/_TEMPLATE.md`.

* `plan/specs/project-selection-and-approvals.md` — Complete project selection and license review corrections.
* `plan/specs/upgrade-campaigns.md` — Dependency sprawl and upgrade campaign corrections.
* `plan/specs/intelligent-upgrade-advisor.md` — Compare and verify local upgrade alternatives (`ADV-01`).
* `plan/specs/security-debt-remediation-optimizer.md` — Rank portfolio remediation actions by additional exposure covered (`OPT-01`).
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
* `plan/specs/interactive-reports.md` — Advisory/path enrichment, separate `interactive-html` reports across Technical/Executive/License, and in-app Remediation Plan view (`REP-09`, `REP-10`).
* `plan/specs/spdx3-export.md` — SPDX 3.0.1 SBOM export and what BSI TR-03183-2 asks for (`REP-07`).
* `plan/specs/cyclonedx-16-export.md` — CycloneDX export moves from 1.5 to 1.6, with the facts of the SPDX 3 file (`REP-08`).
* `plan/specs/cli-embedding.md` — The CLI under `cli/`: boundary, import record, pull procedure (`MONO-01`).
* `plan/specs/explicit-project-creation.md` — Scan upload never creates a portal project unless asked (`--portal-create-project`) (`ING-02`, `CLI-03`).
* `plan/specs/monorepo-components.md` — Repository components (`.csproj`/`package.json`), classification overrides, per-component attribution, partial scans, SLA exclusion (`COMP-01`..`COMP-04`, `CLI-04`).
* `plan/specs/package-health.md` — Portal-owned package health for stored SBOMs: deprecated, unlisted, abandoned, typosquat; information only (`PH-01`, `PH-02`; replaces `P4-09`).
* `plan/specs/sbom-import.md` — Create a project and import a CycloneDX/SPDX JSON SBOM (portal UI or pipeline API key) as its baseline inventory; vulnerability findings from `ActiveScan`, license findings from a portal evaluation job, registry license fill-in (`SBOM-01`..`SBOM-04`).
* `plan/specs/sbom-vex-generation.md` — CLI & Portal CycloneDX 1.6 / SPDX 2.3 / SPDX 3.0.1 SBOM + standalone reachability-based VEX (CycloneDX VEX & OpenVEX), first-party/vendor inventory with push-only `VendorIngest` keys and `tromba sbom push`, 4-pillar package/SBOM scoring, configurable continuous advisory alerts, and War Room CVE pivot (`SBOM-11`..`SBOM-16`).
* `plan/specs/nvd-ratings.md` — Severity from NVD when OSV and GitHub have none, and an optional NVD API key (`SBOM-08`..`SBOM-10`).
* `plan/specs/scan-comparison.md` — Stored finding lists per scan, and naming what a pull request scan adds or resolves (`ING-06`).
* `plan/specs/notifications.md` — In-app list of the events the portal records (`NTF-01`).
* `plan/specs/page-tours.md` — A tour that explains every section of the open page (`UX-01`).
* `plan/specs/about-page.md` — Discreet `/about` page with collapsible About, Versions, Enabled Modules, License, and Tromba-generated Third-Party Notices (`UX-02`).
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
* `plan/specs/ai-pr-security-review.md` — AI PR reviews, triage, project guidance, context and quality measurement (`AI-01`..`AI-13`).
* `plan/specs/ai-assisted-fix.md` — Local developer AI-assisted auto-fix, user PATs, separate per-developer AI Fix budget pool, and CLI/TUI parity (`AUTH-04`, `AI-14`, `AI-15`).
* `plan/specs/ai-fix-verification.md` — AI Fix verification and rollback (`AI-16`).
* `plan/specs/ai-fix-findings-and-budget.md` — AI Fix findings and budget consistency (`AI-17`).
* `plan/specs/ide-security-integration.md` — IDE security integration via NativeAOT `tromba lsp`, read-only PAT policy access, VS Code extension and JetBrains Rider plugin (`IDE-01`..`IDE-04`).
* `plan/specs/personal-token-lifecycle.md` — Personal token handling and revocation (`AUTH-05`).
* `plan/specs/github-integration.md` — One provider per company, GitHub Issues and AI PR comments (`GH-01`).
* `plan/specs/dashboard-declutter.md` — Declutter Executive Dashboard Row 5 into exception-only incomplete banner, unified Scan Gaps tab, and compact scope summary (`DASH-09`).
* `plan/specs/operator-local-password.md` — Local Docker password (`OP-LOCAL`).
* `plan/specs/operator-compose.md` — Run the Operator in Docker for dev and UAT (`OP-01`).
* `plan/specs/operator-policy.md` — Publish per-tenant settings (`OP-02`).
* `plan/specs/operator-modules.md` — Plans and module controls (`OP-03`).
* `plan/specs/operator-ai.md` — Cloud AI budgets (`OP-04`).
* `plan/specs/operator-access.md` — Private Operator access and audit (`OP-05`).
* `plan/specs/operator-overview.md` — Fleet dashboard (`OP-06`).
* `plan/specs/operator-localization.md` — Locale and residency (`OP-07`).
* `plan/specs/operator-limits.md` — Resource quotas and retention (`OP-08`).
* `plan/specs/operator-releases.md` — Controlled upgrades (`OP-09`).
* `plan/specs/operator-subscriptions.md` — Trials and subscriptions (`OP-10`).
* `plan/specs/operator-regions.md` — Regional deployments (`OP-11`).
* `plan/specs/operator-sandbox.md` — Developer Sandbox (`OP-12`).
* `plan/specs/_TEMPLATE.md` — Template for new specs.

## Active & Next Tasks

| ID | Status | Scope | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ADV-01** | `[ ]` | `[cli]` `[docs]` | — | — | [Intelligent Upgrade Advisor](specs/intelligent-upgrade-advisor.md) | Compare NuGet and npm candidates and verify them in isolation without editing the checkout. |
| **OPT-01** | `[ ]` | `[backend]` `[frontend]` `[docs]` | — | — | [Security Debt & Remediation Optimizer](specs/security-debt-remediation-optimizer.md) | Rank distinct exposures, explain remaining debt and prefill campaigns for authorized users. |
| **OP-LOCAL** | `[x]` | `[operator]` `[backend]` `[infra]` `[docs]` | feat/op-local-password | Codex | [Local password](specs/operator-local-password.md) | Edit the local Docker installation through a password-only Owner account. |
| **OP-01** | `[x]` | `[operator]` `[infra]` `[docs]` | feat/op-01-compose | Codex | [P0 · Run the Operator in Docker for dev and UAT](specs/operator-compose.md) | Show one local portal and its live readiness without cluster access. |
| **OP-02** | `[x]` | `[operator]` `[backend]` `[infra]` `[docs]` | feat/op-02-policy | Codex | [P0 · Publish per-tenant settings](specs/operator-policy.md) | Apply versioned settings independently of Operator availability. |
| **OP-03** | `[x]` | `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]` | feat/op-03-modules | Codex | [P0 · Plans and module controls](specs/operator-modules.md) | Enforce plan defaults and company overrides across UI, API and jobs. |
| **OP-04** | `[x]` | `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]` | feat/op-04-fleet-pause | Codex | [P0 · Cloud AI budgets](specs/operator-ai.md) | Bound managed AI spend per tenant, workload and fleet. |
| **OP-05** | `[x]` | `[operator]` `[infra]` `[docs]` | feat/op-05-access | Codex | [P0 · Private Operator access and audit](specs/operator-access.md) | Protect managed access before enabling tenant writes. |
| **OP-06** | `[x]` | `[operator]` `[docs]` | feat/op-06-dashboard | Codex | [P1 · Fleet dashboard](specs/operator-overview.md) | Show aggregated health, version, AI spend and operational alerts. |
| **OP-07** | `[x]` | `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]` | feat/op-07-localization | Codex | [P1 · Locale and residency](specs/operator-localization.md) | Apply regional defaults and show actual hosting locations. |
| **OP-08** | `[x]` | `[operator]` `[backend]` `[infra]` `[docs]` | feat/op-08-limits | Codex | [P1 · Resource quotas and retention](specs/operator-limits.md) | Apply resource ceilings without removing existing data. |
| **OP-09** | `[x]` | `[operator]` `[infra]` `[docs]` | feat/op-09-releases | Codex | [P1 · Controlled upgrades](specs/operator-releases.md) | Roll out versions in stages with maintenance windows. |
| **OP-10** | `[x]` | `[operator]` `[docs]` | feat/op-10-subscriptions | Codex | [P2 · Trials and subscriptions](specs/operator-subscriptions.md) | Track plan validity, trials and billing state. |
| **OP-11** | `[x]` | `[operator]` `[infra]` `[docs]` | feat/op-11-regions | Codex | [P2 · Regional deployments](specs/operator-regions.md) | Manage isolated regions without automatic data movement. |
| **OP-12** | `[x]` | `[operator]` `[infra]` `[docs]` | feat/op-12-sandbox | Codex | [Developer Sandbox](specs/operator-sandbox.md) | Exercise subscriptions and regional placement in Docker UAT without external providers. |
| **AI-13** | `[~]` | `[backend]` `[frontend]` `[docs]` | feat/ai-13-benchmark-diagnostics | Codex | [ai-pr-security-review.md](specs/ai-pr-security-review.md) §3.12 | Explain benchmark results, normalize CWE IDs and offer temporary Admin previews. |
| **GH-01** | `[~]` | `[backend]` `[frontend]` `[docs]` | `feat/gh-01-github-integration` | `claude` | [github-integration.md](specs/github-integration.md) | Company-wide provider selection supports GitHub Issues and AI PR comments with safe routing and preserved Azure DevOps links. |
| **GH-02** | `[ ]` | `[cli]` `[docs]` | — | — | [github-integration.md](specs/github-integration.md) §5 | `tromba ai-review` submits GitHub Actions and explicit CI reviews with the correct repository, PR and head SHA while preserving Azure behavior. Release after GH-01. |
| **AUTH-05** | `[ ]` | `[backend]` `[frontend]` `[docs]` | — | — | [personal-token-lifecycle.md](specs/personal-token-lifecycle.md) | The one-time PAT stays out of mutation results, copy failures are visible and each revocation is audited once. |
| **REP-09** | `[x]` | `[backend]` `[frontend]` `[cli]` `[docs]` | tromba_interactive_report_portal | Antigravity | [interactive-reports.md](specs/interactive-reports.md) | Persist advisory summary, CVSS score and `Introduced By` paths (CLI + SBOM import), and ship separate `interactive-html` reports for Technical, Executive and License & Compliance. |
| **REP-10** | `[x]` | `[backend]` `[frontend]` `[docs]` | tromba_interactive_report_portal | Antigravity | [interactive-reports.md](specs/interactive-reports.md) | Expose the shared Remediation Plan API and add the in-app interactive Remediation Plan view on Project Detail and Global Findings. |
| **DASH-09** | `[x]` | `[frontend]` `[docs]` | feat/dash-09-dashboard-declutter | Antigravity | [dashboard-declutter.md](specs/dashboard-declutter.md) | Executive Dashboard removes Row 5 cards, surfaces exception-only incomplete scan alerts + inline badges + Scan Gaps tab, and folds dependency scope into Org License & SBOM Posture. |
| **SBOM-11** | `[x]` | `[cli]` `[docs]` | feat/sbom-11-cli-sbom-vex | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | CLI emits schema-valid CycloneDX 1.6 (with `--sbom-clean`), SPDX 2.3, SPDX 3.0.1, and standalone CycloneDX 1.6 VEX + OpenVEX v0.2.0 with reachability justifications. |
| **SBOM-12** | `[x]` | `[backend]` `[frontend]` `[docs]` | feat/sbom-12-portal-vex | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | Portal exports standalone CycloneDX 1.6 VEX & OpenVEX (UI, `/reports`, CRA releases, pipeline export API) and imports SPDX 3.0.1 JSON-LD. |
| **SBOM-13** | `[x]` | `[backend]` `[frontend]` `[cli]` `[docs]` | feat/sbom-13-vendor-inventory | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | First-party/third-party project origin, push-only `VendorIngest` API key scope (no policy read), and CLI `tromba sbom push` (file or `--generate`). |
| **SBOM-14** | `[x]` | `[backend]` `[frontend]` `[docs]` | feat/sbom-14-package-scoring | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | Portal-owned 4-pillar scoring (security, activity, popularity, quality) via `PackageScoreSync` across all 6 ecosystems for both first-party and imported SBOMs. |
| **SBOM-15** | `[~]` | `[backend]` `[frontend]` `[docs]` | feat/sbom-15-advisory-alerts | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | Configurable `ActiveScan` alert severity threshold and batched e-mail notifications when new advisories affect stored SBOMs without re-scanning. |
| **SBOM-16** | `[~]` | `[backend]` `[frontend]` `[docs]` | feat/sbom-16-cve-pivot | Claude | [SBOM & VEX Generation](specs/sbom-vex-generation.md) | Unified first-party/vendor filtering, `purl` search, War Room reachability/VEX + CRA release visibility, and one-click CSV/JSON/OpenVEX incident export. |
| **IDE-01** | `[x]` | `[backend]` `[cli]` `[docs]` | `feat/ide-01-pat-policy-read` | Antigravity | [IDE Security Integration](specs/ide-security-integration.md) | `UserPat` accesses read-only `GET /api/v1/policy` and `POST /api/v1/policy/packages` (all other restricted routes stay denied), and CLI policy reads accept `TROMBA_USER_TOKEN`. |
| **IDE-02** | `[ ]` | `[cli]` `[docs]` | — | — | [IDE Security Integration](specs/ide-security-integration.md) | NativeAOT `tromba lsp` serves column-accurate dependency/license diagnostics, hover cards, deterministic upgrade quick fixes, on-demand AI diff checks/fixes, and in-IDE report generation on Windows/Linux. |
| **IDE-03** | `[ ]` | external | `mpsoares/tromba-vscode` | — | [IDE Security Integration](specs/ide-security-integration.md) | Separate repo (`mpsoares/tromba-vscode`, own `AGENTS.md`/`plan/`/`TODO.md`) wraps `tromba lsp` with `SecretStorage` PAT auth, verified binary bootstrap, Findings/Status sidebar, native AI diff approval, and report preview/export. |
| **IDE-04** | `[ ]` | external | `mpsoares/tromba-rider` | — | [IDE Security Integration](specs/ide-security-integration.md) | Separate repo (`mpsoares/tromba-rider`, own `AGENTS.md`/`plan/`/`TODO.md`) wraps `tromba lsp` via Rider's LSP API with `PasswordSafe` PAT auth, Tool Window, native `DiffManager` AI approval, and report preview/export. |

## Completed Milestones (Summary)

* `[x]` **UX-02** — Discreet `/about` page (`GET /api/v1/about`, `RequireDev`) with collapsible About, Versions, Enabled Modules, MIT License, and Tromba-generated Third-Party Notices.
* `[x]` **AI-17** — AI Fix matches short and full branch names, reports omitted diff hunks and counts pending usage consistently during budget checks.
* `[x]` **AI-16** — AI Fix protects concurrent edits, rolls back failed phases and requires successful builds and complete dependency re-scans.
* `[x]` **AI-15** — CLI `tromba fix --ai` and TUI parity sharing read-only preview, explicit diff approval, Portal PAT vs. direct OpenAI-compatible routing, Option C security sourcing, mandatory verification and per-phase rollback.
* `[x]` **AI-14** — PAT-only Portal AI Fix gateway with separate global and developer monthly budgets, daily request caps, metadata-only usage ledger, revision-aware findings lookup and Admin UI.
* `[x]` **AUTH-04** — Session-managed, expiring user Personal Access Tokens (`tromba_pat_*`, `UserPat` scheme) limited to identity and AI Fix, with live account checks, transactional revocation and 10-token cap.
* `[x]` **BUG-05** — Upgrade campaigns report fragmentation and live progress correctly and support campaign creation.
* `[x]` **P4-10, WL-01** — Watchlist rules match advisories by vendor, product and version and support work items.
* `[x]` **AUTH-03, GOV-10** — Separate auditor roles, suppression approval safeguards and an exportable decision register.
* `[x]` **ADO-03** — War room tickets include the earliest applicable SLA deadline.
* `[x]` **CRA-06, CRA-07** — Releases default to production dependencies and contacts receive alerts about exploited vulnerabilities.
* `[x]` **AUTH-02, NTF-03, NTF-04** — Email invitations, password resets, review requests, decisions and report notifications.
* `[x]` **CLI-11** — CLI releases, updates and installation guides use this repository.
* `[x]` **AI-03, AI-04** — Azure DevOps PR comments, cross-project AI triage, precision metrics and tickets for confirmed findings.
* `[x]` **AI-05, AI-06** — Admin and project review settings, usage and developer triage with restricted risk acceptance.
* `[x]` **AI-10, AI-12** — Triage feedback, precision independent of remediation and model benchmarking.
* `[x]` **Bug sprint 4 (`BUG-04`)** — Corrected watchlist version matching, advisory reviews and pending actions.
* `[x]` **Bug sprint 3 (`BUG-03`)** — Completed project selectors and corrected license review results, decisions and pagination.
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
