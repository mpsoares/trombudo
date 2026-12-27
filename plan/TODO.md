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

Owner decisions (`ENV`, `A1`..`A7`, `B1`..`B6`, `MONO-01`, `MONO-COMP`, ...) live in `plan/DECISIONS.md`. Still open: `B4` (watchlist feed source).

## Specs Index

A spec's `Status:` header is the spec's status; the row below is the task's (`plan/WORKFLOW.md`, section 3). New specs start from `plan/specs/_TEMPLATE.md`.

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
* `plan/specs/_TEMPLATE.md` — Template for new specs.

## Active & Next Tasks

| ID | Status | Scope | Branch | Owner | Spec / Ref | Done When |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BG-02** | `[x]` | `[backend]` | `feat/bg-02-advisory-lock-keys` | `gemini` | `background-jobs.md` §3 | `ReportGenerator` and `AzureDevOpsConnector` no longer share advisory lock key `728391049`; every key comes from the registry |
| **P4-10** | `[ ]` | `[backend]` `[frontend]` | — | — | — | Schema/matcher already in `main`; needs a spec (`WORKFLOW` §3) and decision `B4` before feed sync, endpoints, Outbox hook & `/watchlist` UI |
| **OBS-02** | `[x]` | `[infra]` | `feat/obs-02-aspire-dashboard` | `gemini` | `monitoring.md`, `DECISIONS.md` `OBS-DEMO` | Compose service `aspire-dashboard` (`mcr.microsoft.com/dotnet/aspire-dashboard`, pinned tag) under profile `observability`, so `docker compose up` without the profile is unchanged; UI on `127.0.0.1:${ASPIRE_DASHBOARD_PORT:-18888}`, OTLP gRPC `18889` on the compose network only; unsecured auth (loopback only); in-memory telemetry, lost on restart; backend exports directly via `OTEL_EXPORTER_OTLP_ENDPOINT=http://aspire-dashboard:18889` (no Collector); `docs/monitoring.md` shows how to start it and see traces, logs and metrics |
| **B3-APP** | `[x]` | `[backend]` `[frontend]` | `feat/b3-app-package-approvals` | `claude` | `package-license-approvals-spec.md` | Auditors identify licenses by package pattern and approve or deny packages; new packages wait for approval whatever their license; the portal answers per package whether it may be used |
| **CLI-05** | `[x]` | `[cli]` | `feat/cli-05-portal-package-check` | `claude` | `cli-package-permission-spec.md` | After `B3-APP`: in portal mode the CLI asks the portal per scan and gates only on denied packages |
| **CLI-06** | `[x]` | `[cli]` `[docs]` | `fix/cli-06-upload-assessment` | `claude` | `docs/assessment-metadata.md` | Each upload carries the scan's assessment, so a failed or partial scan no longer closes the findings it missed |
| **CLI-07** | `[x]` | `[cli]` | `fix/cli-trivy-git-repositories` | `claude` | `cli/` | `--trivy secrets` and `--trivy iac` keep their findings when the scanned folder is the root of a git repository |
| **CLI-09** | `[x]` | `[backend]` `[cli]` | `feat/cli-09-portal-sync` | `claude` | `cli-portal-sync.md` | `tromba sync` copies the portal's decisions to `.tromba/portal-policy.yaml` for reading and compares the repository's rules with them; `--push` requests the rules without a scan |
| **PH-01** | `[x]` | `[backend]` | `feat/ph-01-package-health` | `gemini` | `package-health.md` | Replaces `P4-09` (`B5`, `PKG-HEALTH`): `package_health` + `package_health_settings` migration; `PackageHealthSync` job (own advisory lock key from the registry) fetches nuget.org registration and npm registry metadata for in-use packages with per-name TTL, bounded concurrency, `429` back-off, private feeds skipped as `NotFound`; offline typosquat list; signals `Deprecated`/`Unlisted`/`Abandoned` (read-time threshold)/`Typosquat`, information only (no findings/SLA/score); `health` filter + `Health` field on project dependencies and package search, project health summary, settings `GET` (Dev)/`PUT` (Admin, audited); `docs/package-health.md` |
| **PH-02** | `[x]` | `[frontend]` | `feat/ph-02-package-health-ui` | `gemini` | `package-health.md` | After `PH-01` (and not in parallel with `COMP-03`, shared `route:/projects`): `schema.d.ts` regenerated; Dependencies tab health chips, Health filter and column; `/packages` Health column and org-wide health filter without a name; `/admin/feeds` Package Health card (enabled, abandoned threshold, run now); everything hidden when disabled |
| **CLI-03** | `[x]` | `[cli]` | `feat/cli-03-explicit-project-creation` | Codex | `explicit-project-creation.md` | After `ING-02`: `--portal-create-project` / `TROMBA_PORTAL_CREATE_PROJECT`; unknown project is not uploaded (strict: exit 2 `PORTAL_PROJECT_NOT_FOUND`); slug source in messages; doctor wording |
| **CLI-02** | `[ ]` | `[cli]` | — | — | `cli/` | Send/read `vexKind` (`P4-06`); send package digests; verify upload parity for license evidence (`P4-07`, frozen) and the `portal:` config block against the Portal contract |
| **ING-03** | `[x]` | `[backend]` | `feat/ing-03-atomic-project-delete` | `claude` | `docs/projects.md` | `DELETE /api/v1/projects/{id}` removes a project with component inventory (`204`, was `500`); a failed delete rolls back and keeps the inventory |
| **ING-04** | `[x]` | `[backend]` | `feat/ing-04-keep-missing-ecosystem` | `claude` | `plan/specs/monorepo-components.md` §3.4.8 | A scan without components that reports nothing for an ecosystem keeps its packages, holds its findings unconfirmed and warns; ecosystems it reports are replaced as before |
| **ING-05** | `[x]` | `[backend]` | `feat/ing-05-keep-threat-intel` | `claude` | `docs/scan-upload.md` | A baseline scan without threat intel keeps the KEV flag and EPSS score of known findings; a scan that sends them still adds or refreshes them |
| **ING-06** | `[x]` | `[backend]` `[frontend]` `[cli]` | `fix/ing-06-hold-unchecked-findings` | `claude` | `docs/assessment-metadata.md` | What a repository leaves out of its scan (folders without a lockfile, excluded paths, packages, advisories, another ecosystem) no longer closes findings; reports include excluded packages by default |
| **ING-07** | `[x]` | `[frontend]` | `fix/ing-07-upload-size` | `claude` | `docs/scan-upload.md` | An upload over 1 MB through the portal's web address reaches the backend instead of a `413` from nginx |
| **DASH-02** | `[x]` | `[backend]` `[frontend]` | `feat/dash-02-no-data-not-healthy` | `claude` | `docs/dashboard.md`, `docs/project-badges.md` | Projects without data show "No data", have no grade and stay out of every score; the license badge shows unknown licenses; assessment health says when nothing was reported |
| **DASH-03** | `[x]` | `[backend]` `[frontend]` | `feat/dash-03-full-findings-export` | `claude` | `docs/dashboard.md` | The triage inbox CSV holds every matching finding instead of the first 100; all CSV exports neutralize spreadsheet formulas; inbox pages no longer overlap |
| **DASH-04** | `[x]` | `[backend]` `[frontend]` | `feat/dash-04-review-fixes` | `claude` | `docs/dashboard.md` | UX review follow-ups, one commit each: confirmed tickets, safer suppression requests, finding drawer, shareable filters, risk order, job and API key defaults, navigation, keyboard and mobile |
| **DASH-05** | `[x]` | `[backend]` `[frontend]` | `feat/dash-05-trend-scope` | `claude` | `docs/dashboard.md` | The burn-down trend counts the same findings as the dashboard cards: development and test findings are left out unless the project's SLA settings include them |
| **DASH-06** | `[x]` | `[backend]` | `feat/dash-06-quick-win-version` | `claude` | `docs/dashboard.md` | Quick wins on the dashboard, in reports and in the digest recommend the newest fixed version by version order, so the upgrade covers every finding they count |
| **GOV-01** | `[x]` | `[backend]` `[frontend]` | `feat/gov-01-suppression-status` | `claude` | `docs/suppression-review.md` | Findings show the state of their suppression (pending, approved, rejected, expired) with the reviewer, comment and expiry; a second request for the same target is refused with `409` while one waits |
| **GOV-02** | `[x]` | `[backend]` `[frontend]` | `feat/gov-02-bulk-suppression-review` | `claude` | `docs/suppression-review.md` | Auditors review several suppression requests with one decision and comment; the pending queue has pages and shows its real total |
| **DASH-07** | `[x]` | `[backend]` `[frontend]` | `feat/dash-07-shareable-links` | `claude` | `docs/dashboard.md`, `docs/projects.md` | An open finding and a scan comparison are in the address and have **Copy link**; `GET /api/v1/findings/{id}` loads one finding, resolved or archived ones included |
| **NTF-01** | `[x]` | `[backend]` `[frontend]` | `feat/ntf-01-notifications` | `claude` | `notifications.md` | SLA, new critical, EPSS and suppression events and recorded digests are listed under a bell in the header; the digest card no longer says a snapshot is sent |
| **DASH-08** | `[x]` | `[backend]` `[frontend]` | `feat/dash-08-resolved-figures` | `claude` | `docs/dashboard.md` | Resolved counts and MTTR on the dashboard, in reports and in the digest cover only findings that are still resolved, once each, over the trend's window and scope |
| **SCAN-04** | `[x]` | `[backend]` `[frontend]` | `feat/scan-04-feed-freshness` | `claude` | `docs/background-jobs.md` | `GET /api/v1/scanning/data-status` reports how old the vulnerability data is; sidebar status and a banner on finding pages show stale, failed or missing checks |
| **COMP-01** | `[x]` | `[backend]` | `feat/comp-01-monorepo-components` | `gemini` | `monorepo-components.md` | After `ING-02`: `ProjectComponents` / `ComponentDependencies` / `FindingComponents` + migration with `Unattributed` backfill; ingest reads `scanRoot`/`components[]`, partial scans update only covered components, legacy scans don't move a component-tracked baseline; active scan links components; portal contract note |
| **COMP-02** | `[x]` | `[backend]` | `feat/comp-02-components-api-sla` | `gemini` | `monorepo-components.md` | After `COMP-01`: components list + audited `RequireAuditor` classification endpoint; findings/dependencies component filters and fields; SLA `Excluded` (KEV included), metrics/MTTR and health score skip non-production unless the per-repo `SlaIncludesNonProduction` setting is on; `docs/monorepo-components.md` |
| **CLI-04** | `[x]` | `[cli]` | `feat/cli-04-monorepo-components` | `gemini` | `monorepo-components.md` | After `CLI-03` and `COMP-01`: send `scanRoot` (git-root relative), `components[]` with `.sln`/`.slnx` membership and suggested classification, `packages[].components[]`; local slug fallback = repo root dir name; CLI contract note |
| **CLI-08** | `[x]` | `[cli]` | `fix/cli-doctor-portal-mode` | `claude` | `cli/` | `tromba doctor` shows `Mode: portal` when a scan would use the portal |
| **COMP-03** | `[x]` | `[frontend]` | `feat/comp-03-components-ui` | `gemini` | `monorepo-components.md` | After `COMP-02`: Findings tab component filter + solution → component → findings tree; drawer components; Settings → Components bulk classification; `schema.d.ts` regenerated |
| **COMP-04** | `[x]` | `[backend]` `[frontend]` | `feat/comp-04-components-tab` | `claude` | `monorepo-components.md` | Components tab: solution → component drill-down with findings and packages, search and type filters, type changes in place (moved from Settings), group totals that count a finding once |
| **ING-06** | `[x]` | `[backend]` `[frontend]` | `feat/ing-06-scan-comparison` | `claude` | `scan-comparison.md` | Every CI scan stores its finding list; a scan comparison names new and resolved findings against the latest complete protected-branch CI scan, and says so when no list is stored |
| **SBOM-01** | `[x]` | `[backend]` | `feat/sbom-01-sbom-import` | `gemini` | `sbom-import.md` | `POST /api/v1/projects/{id}/sbom-imports` (Admin) + `POST /api/v1/sbom-imports` (pipeline, `ING-02` creation rules); CycloneDX 1.4–1.6 / SPDX 2.2–2.3 JSON, purl types nuget/npm/pypi/maven/golang/cargo; inventory-only findings mode (no findings created, resolve only packages that left); `ScanSource.SbomImport` + `Scans` import columns migration; queues `ActiveScan` (trigger `SbomImport`); `Scan.SbomImported` audit; refusals write nothing; contract note; `docs/sbom-import.md` |
| **SBOM-02** | `[x]` | `[frontend]` | `feat/sbom-02-sbom-import-ui` | `gemini` | `sbom-import.md` | After `SBOM-01`: Initial SBOM field in the create-project modal (`/admin/projects`), **Import SBOM** modal on the project Scans tab (Admin), CLI-baseline confirmation, result summary, `SBOM import` badge with provenance |
| **SBOM-03** | `[x]` | `[backend]` | `feat/sbom-03-license-evaluation` | `gemini` | `sbom-import.md` | After `SBOM-01`: `LicenseEvaluation` job (lock key `728391052`, reserved) evaluates import-fed projects only against the effective license policy with CLI-equivalent SPDX expression rules: `Denied` → `High`, `ReviewRequired` → `Medium`, suppressions applied, resolves what no longer violates; queued after imports and license policy/suppression changes; CLI-fed projects untouched |
| **SBOM-04** | `[x]` | `[backend]` `[frontend]` | `feat/sbom-04-registry-license-fill` | `gemini` | `sbom-import.md` | After `SBOM-03` and `PH-01`: `PackageHealthSync` fills null `Packages.License` from nuget.org `licenseExpression` / npm `license` (`LicenseSource = registry`, migration); ingest clears the source when it writes a license; dependencies DTO `EffectiveLicense`/`EffectiveLicenseSource`, Dependencies tab marker |
| **SBOM-05** | `[x]` | `[backend]` `[docs]` | `fix/imp-license-acknowledgement` | `claude` | `sbom-import.md` | When a CycloneDX file has a declared and a concluded license for a package, the import takes the concluded one instead of joining both with `AND` |
| **SBOM-06** | `[x]` | `[backend]` `[docs]` | `fix/sbom-06-maven-purl-fixed-version` | `claude` | `sbom-import.md` | Exported SBOMs name Maven and Go packages with a valid purl, and a finding gets the fixed version of its own package and release line |
| **SBOM-07** | `[x]` | `[backend]` `[docs]` | `fix/sbom-07-osv-ratings-and-duplicates` | `claude` | `sbom-import.md` | Unrated Go, Python and Cargo advisories take the rating of the GitHub advisory they name, and several records of one vulnerability are one finding and count once |
| **SBOM-08** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/sbom-08-nvd-ratings` | `claude` | `nvd-ratings.md` | Findings without a severity in OSV and GitHub take the one from NVD; an upload without a severity no longer clears a stored one |
| **SBOM-10** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/sbom-10-severity-source` | `claude` | `nvd-ratings.md` | After `SBOM-08`: the finding details and the API say who gave the severity: an uploaded report, OSV or GitHub, or NVD |
| **SBOM-09** | `[x]` | `[backend]` `[frontend]` `[infra]` `[docs]` | `feat/sbom-09-nvd-api-key` | `claude` | `nvd-ratings.md` | After `SBOM-08`: an Admin can save an optional NVD API key, for installations that share an outbound address |
| **REP-02** | `[x]` | `[backend]` | `feat/rep-02-report-grade` | `claude` | `docs/reporting.md` | The health grade in a report is the dashboard's grade for the projects in scope and no longer changes with finding filters; an executive report for one project covers only that project |
| **ADO-01** | `[x]` | `[backend]` `[infra]` | `feat/ado-01-ticket-context` | `claude` | `docs/background-jobs.md` | Azure DevOps work items for a finding name its components and SLA date and link back to it when `PORTAL_PUBLIC_URL` is set |
| **REP-03** | `[x]` | `[backend]` | `feat/rep-03-report-suppressions` | `claude` | `docs/reporting.md` | Technical reports mark a finding as an accepted risk by the same matching the finding page uses, including `name@version` package rules; license rules no longer mark vulnerabilities |
| **REP-04** | `[x]` | `[backend]` | `feat/rep-04-sarif-locations` | `claude` | `docs/reporting.md` | Both SARIF exports carry the manifest location, a stable fingerprint and `security-severity` that code scanning tools need |
| **REP-05** | `[x]` | `[backend]` `[cli]` | `feat/rep-05-complete-reports` | `claude` | `docs/reporting.md` | Every report file lists all rows that match its filters, PDF text wraps instead of being cut, and HTML and PDF headers carry the Tromba logo |
| **REP-06** | `[~]` | `[backend]` | `fix/rep-06-valid-spdx` | `claude` | `docs/reporting.md` | SPDX 2.3 exports pass validation: unknown licenses are `NOASSERTION`, licenses outside the SPDX list are declared `LicenseRef-` entries, and the creation date is UTC in whole seconds; CycloneDX 1.5 exports use `license.id` only for listed licenses |
| **ADM-02** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/adm-02-company-profile` | `claude` | `company-profile.md` | An Admin enters the company name, website and contact e-mail once; new products use them, and the SPDX 3 export names the company as creator |
| **REP-07** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/rep-07-spdx3-export` | `claude` | `spdx3-export.md` | SBOMs can also be exported as SPDX 3.0.1; SPDX 2.3 stays unchanged. After `ADM-02` |
| **REP-08** | `[x]` | `[backend]` `[frontend]` `[docs]` | `feat/rep-08-cyclonedx-16` | `claude` | `cyclonedx-16-export.md` | SBOM exports use CycloneDX 1.6 instead of 1.5 and name the company, both licenses and the completeness |
| **SLA-04** | `[x]` | `[backend]` | `feat/sla-04-prefix-rules` | `claude` | `docs/sla-engine.md` | An approved package rule with an ecosystem prefix (`npm:name`) pauses the SLA clock, as it already suppressed the finding |
| **GOV-03** | `[x]` | `[backend]` `[frontend]` | `feat/gov-03-review-decision` | `claude` | `docs/suppression-review.md` | Reviewing a suppression request without a valid `decision` is refused with a 400 instead of approving it |
| **ADO-02** | `[x]` | `[backend]` `[frontend]` | `feat/ado-02-grouped-tickets` | `claude` | `docs/background-jobs.md` | Selected findings become one Azure DevOps work item per project, grouped by package; work items for findings link to NVD, GitHub and OSV |
| **GOV-04** | `[x]` | `[backend]` | `fix/b3-keep-package-denials` | `claude` | `package-license-approvals-spec.md` | A scan that could not ask the portal no longer resolves the finding of a package the portal still denies |
| **GOV-07** | `[x]` | `[backend]` `[cli]` | `feat/gov-07-portal-decides-suppressions` | `claude` | `docs/suppression-review.md` | With a portal, only its approvals hide a vulnerability from the CLI's build gate; repository suppressions are requests, from any branch, and `exclude_advisories` is not used |
| **GOV-08** | `[x]` | `[backend]` `[frontend]` | `feat/gov-08-suppression-request-origin` | `claude` | `docs/suppression-review.md` | A suppression request from a rule file shows its branch and marks the author as unverified; a protected branch's rule replaces a waiting request from another branch |
| **GOV-05** | `[x]` | `[backend]` `[cli]` | `fix/gov-05-suppressions-need-approval` | `claude` | `docs/suppression-review.md` | A suppression rule in a repository no longer hides a portal finding before it is approved, and a finding opens again when its approval ends |
| **GOV-06** | `[x]` | `[backend]` | `fix/gov-06-reopen-when-approval-ends` | `claude` | `docs/suppression-review.md` | A finding opens as soon as its approval ends, without waiting for a scan of its folder; approving one of two denied licenses no longer lifts the finding in SBOM projects |
| **SLA-05** | `[x]` | `[backend]` `[frontend]` | `fix/sla-05-pause-for-any-advisory-id` | `claude` | `docs/sla-engine.md` | An approval for any ID of an advisory pauses the SLA clock and shows on the finding, in reports and in the register; a license clock pauses only when the whole license is approved |
| **SLA-06** | `[x]` | `[backend]` | `fix/sla-component-uploads` | `claude` | `docs/sla-engine.md` | A scan upload updates the SLA clock of every finding it rates, fixes or reopens, also in projects with components |
| **UX-01** | `[x]` | `[frontend]` `[infra]` `[docs]` | `feat/ux-tour-page-tours` | `claude` | `page-tours.md` | **Tour this page** explains every section of the open page to the current role; CI fails when a step and its section no longer match |
| **GOV-09** | `[x]` | `[backend]` `[frontend]` | `fix/gov-09-policy-decision` | `claude` | `docs/license-compliance.md` | Creating or changing a license policy without a valid `decision` is refused with a `400` and no longer stored as `Approved` |
| **GOV-10** | `[ ]` | `[backend]` `[frontend]` | — | — | — | Needs a spec (`WORKFLOW` §3): an Auditor exports the register of package decisions, license policies and identification rules, with who decided, when and why, complete for the chosen filters |
| **ADO-03** | `[ ]` | `[backend]` | — | — | `docs/background-jobs.md` | War room tickets state the earliest SLA deadline of the findings they cover, as tickets for findings already do (`ADO-01`) |
| **CLI-10** | `[ ]` | `[backend]` `[frontend]` `[cli]` | — | — | `DECISIONS.md` `PORTAL-WINS` | Needs an owner decision, then a spec: whether the portal also sets `exclude_packages`, `exclude_paths`, `fail_on`, baselines and Trivy suppressions, which `PORTAL-WINS` leaves local |
| **MT-01** | `[x]` | `[docs]` | `docs/open-gaps` | `claude` | `multi-tenancy.md` | The isolation model for separate companies is chosen and recorded (`TENANT-ISO`) |
| **MT-02** | `[x]` | `[infra]` | `fix/mt-02-release-images` | `claude` | `multi-tenancy.md` §5 | The API release image builds in `release-images.yml` |
| **MT-03** | `[x]` | `[backend]` | `fix/mt-03-portal-address` | `claude` | `multi-tenancy.md` §5 | Behind an HTTPS proxy, onboarding commands and the origin check use `Portal:PublicUrl` |
| **MT-04** | `[x]` | `[infra]` `[docs]` | `feat/mt-04-helm-chart` | `claude` | `multi-tenancy.md` §4, §5 | After `MT-02` and `MT-03`: a Helm chart installs one company into its own Kubernetes namespace from one values file, in `Production` and without `Dev` auth |
| **MT-05** | `[x]` | `[infra]` | `test/mt-05-isolation` | `claude` | `multi-tenancy.md` §8 | After `MT-04`: CI runs two installations side by side and proves they share nothing |
| **MT-06** | `[x]` | `[infra]` `[docs]` | `docs/mt-06-operations` | `claude` | `multi-tenancy.md` §5 | After `MT-04`: a guide to add, upgrade, back up, restore and remove a company |
| **MT-07** | `[x]` | `[docs]` | `docs/mt-07-spec` | `claude` | `tenant-admin.md` | The design of the tenant admin tool is written and its open questions are answered (`TENANT-ADMIN`) |
| **MT-08** | `[x]` | `[infra]` `[docs]` | `docs/mt-07-spec` | `claude` | `tenant-admin.md` §4, §9 | The guides give every company its final names: namespace `company-<name>`, database `company_<name>` |
| **MT-09** | `[x]` | `[operator]` `[infra]` `[docs]` | `feat/mt-09-tenant-admin` | `claude` | `tenant-admin.md` §9, §14 | A private, read-only tool in the cluster lists the companies with version, state and problems |
| **MT-10** | `[x]` | `[operator]` `[infra]` `[docs]` | `feat/mt-10-create-companies` | `claude` | `tenant-admin.md` §9, §14 | After `MT-09` (`TENANT-NOW`): the tool creates, suspends and resumes companies and keeps a history |
| **MT-11** | `[x]` | `[operator]` `[infra]` `[docs]` | `feat/mt-11-change-and-remove` | `claude` | `tenant-admin.md` §9, §14 | After `MT-10` (`TENANT-NOW`): the tool backs up, upgrades and removes companies |
| **MT-12** | `[x]` | `[infra]` `[docs]` | `feat/mt-12-minikube-uat` | `claude` | `deploy/minikube/README.md` | A UAT environment in minikube with a database server, the tenant admin tool and a telemetry dashboard, both with an address behind a password (`UAT-K8S`) |
| **MT-13** | `[x]` | `[infra]` `[docs]` | `feat/mt-13-uat-certificate` | `claude` | `deploy/minikube/README.md` | One certificate for all addresses of the UAT environment, that the computer can trust (`UAT-K8S`) |
| **CRA-01** | `[x]` | `[docs]` | `docs/cra-01-spec` | `claude` | `cra.md` | The spec is written and the owner answered its questions (`CRA`) |
| **CRA-02** | `[x]` | `[backend]` `[frontend]` | `feat/cra-02-exploitation-signals` | `claude` | `cra.md` §3.1 | A known finding that becomes exploited raises one signal and one notification |
| **CRA-03** | `[x]` | `[backend]` `[frontend]` | `feat/cra-03-products-cases` | `claude` | `cra.md` §3.2 | Products, and cases with the deadlines for reporting, reminders and prepared texts |
| **CRA-04** | `[ ]` | `[backend]` `[frontend]` | — | — | `cra.md` §3.3 | After `CRA-03`: a release keeps its SBOM and support end date, and is checked for new vulnerabilities |
| **CRA-05** | `[ ]` | `[backend]` `[frontend]` | — | — | `cra.md` §3.4 | After `CRA-04`: an evidence report per product |
| **NTF-02** | `[x]` | `[backend]` `[frontend]` `[infra]` | `feat/ntf-02-email` | `claude` | `email.md` | E-mail to named contacts: sending, contacts, test e-mail and visible failures |

## Completed Milestones (Summary)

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

## Frozen / Deferred

* `[freeze]` **P4-07 CLI evidence** — Obligations, curation history & texts frozen until CLI sends them (`B2`).
* `[defer]` **B6 Login** — Entra browser sign-in deferred until Azure app registration exists.
* `[defer]` **PF-01** — Private feed checks (`--check-feeds` / `tromba feeds`).
* `[defer]` **PF-02** — Managed scanners (`--trivy` / SARIF secrets, IaC, containers).
