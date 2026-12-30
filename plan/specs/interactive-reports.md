# Interactive Reports & Remediation View (`REP-09`, `REP-10`)

Status: built
Scope: `[backend]` `[frontend]` `[cli]` `[docs]`
Depends on: `REP-01`, `COMP-01`, `SBOM-01`, `SBOM-08`, `PH-01`
Locks: `migrations`, `openapi-client`, `portal-contract`, `route:/reports` (`REP-09`); `openapi-client`, `route:/projects`, `route:/findings` (`REP-10`)
Contract impact: yes: `POST /api/v1/scans` in `contracts/README.md` (optional `dependencyPath` on `ScanPackageComponentInput` / `ScanPackageInput` and optional `summary`, `cvssScore` on `ScanFindingInput`); add `contracts/2026-12-30-interactive-report-enrichment.md` in `REP-09`

**Baseline (2026-12-30, `main` at `8078b77`):**
- `/reports` (`frontend/src/features/reports/ReportsCenterPage.tsx`, `ReportsHistoryTab.tsx`) generates normalized reports via `ReportWorkspaceEndpoints.cs`, `ReportModelBuilder.cs`, and `ReportRenderers.cs` in `html`, `pdf`, `json`, `csv`, `sarif`, `cyclonedx`, `spdx`, `spdx3`, and `notice`.
- Existing `html` output in `ReportRenderers.RenderHtml` is a static, flat table with no package grouping, no interactive filtering, no collapsible sections, and plain-text advisory IDs without links.
- `Findings` stores `ExternalId`, `Aliases`, `Severity`, `SeveritySource`, `FixedVersion`, `EpssScore`, `IsKev`, and reachability, but does not store advisory `Summary` or numeric `CvssScore`.
- `ProjectDependencies` and `ComponentDependencies` store `IsTransitive` and `IsDev`, but do not store the transitive `DependencyPath` (`Introduced By` chain). `SbomParser.cs` already reads CycloneDX `dependencies[]` and SPDX `relationships[]` for 1-hop directness, and `cli/` already computes `DependencyPath` locally but does not send it in `PortalClient.cs`.
- External advisory/license URL construction exists only in the frontend (`frontend/src/lib/reference-links.ts`).

## 1. Objective

Bring the richness and actionability of the Tromba CLI interactive HTML report into Tromba Portal in two clean steps:

1. **`REP-09` (Step 1 — Data Enrichment & Separate Interactive Reports):** Persist advisory summaries, numeric CVSS scores, and transitive `Introduced By` dependency paths (for both CLI-scanned and SBOM-imported projects), build a shared package-grouped `RemediationPlanBuilder`, and expose a separate **Interactive Report** format (`interactive-html`) across **Technical & Vulnerabilities**, **Executive Summary**, and **License & Compliance** in `/reports` — with clickable KPI cards, project/component/attribute filtering, sortable tables, expandable `<details>` sections, and clickable OSV / GHSA / NVD / SPDX links, backed by a compact deduplicated JSON payload so multi-project org reports stay small and fast offline.
2. **`REP-10` (Step 2 — In-App Interactive Remediation View):** Expose the same `RemediationPlanBuilder` projection via OpenAPI-typed JSON endpoints and render an interactive Remediation Plan view inside the Portal UI (per-project tab on `/projects/:id`, plus cross-project view for auditors/admins) with live Portal actions (Advisory Drawer, suppression requests, work items, and filtered Interactive Report export).

## 2. Scope

* **Allowed (`REP-09`):**
  * `backend/src/TrombaPortal.Infrastructure/Entities/**`, `Persistence/Migrations/**`, `Persistence/Configurations/**` (new optional columns on `Findings`, `ProjectDependencies`, `ComponentDependencies`).
  * `backend/src/Modules/Scanning/Services/HttpVulnerabilityFeedClient.cs`, `ActiveScanCoordinator.cs`, `NvdRatings.cs` (populate `Summary` and `CvssScore` from OSV/NVD feeds).
  * `backend/src/Modules/Ingestion/Contracts/IngestionContracts.cs`, `Services/ScanIngestionService.cs`, `Services/ScanRequestReader.cs`, `Services/ComponentIngestion.cs`, `Sbom/SbomParser.cs` (accept optional `Summary`, `CvssScore`, `DependencyPath`; extract BFS `DependencyPath` from CycloneDX/SPDX graphs).
  * `backend/src/Modules/Ingestion/Reporting/**` and `Endpoints/ReportWorkspaceEndpoints.cs` (`ReportModel` enrichment, `RemediationPlanBuilder`, `InteractiveReportRenderer`, `ReferenceLinks`, `ReportFormats.InteractiveHtml`).
  * `cli/src/Tromba.Core/Portal/PortalClient.cs` and CLI unit tests (send optional `DependencyPath`, `Summary`, `CvssScore` on upload).
  * `frontend/src/features/reports/**`, `frontend/src/api/schema.d.ts` (add Interactive Report preview/download/snapshot actions on Executive, Technical, and License tabs + history preview).
  * `contracts/2026-12-30-interactive-report-enrichment.md`, `docs/reporting.md`, `docs/sbom-import.md`, `plan/ARCHITECTURE.md`, `plan/TODO.md`.
* **Allowed (`REP-10`):**
  * `backend/src/Modules/Ingestion/Endpoints/**`, `Contracts/**`, `Reporting/RemediationPlanBuilder.cs` (JSON remediation plan endpoints).
  * `frontend/src/features/projects/**`, `frontend/src/features/findings/**`, `frontend/src/components/**`, `frontend/src/api/schema.d.ts` (shared interactive remediation components, Project Detail tab, cross-project view).
  * `docs/reporting.md`, `plan/TODO.md`.
* **Forbidden:**
  * Never reference `cli/` projects from `backend/` or `frontend/` (or vice versa).
  * Do not alter existing static `html`, `pdf`, `csv`, `json`, `sarif`, `cyclonedx`, `spdx`, `spdx3`, or `notice` behavior or break existing `ComplianceReportEndpoints`.
  * Do not alter health score, SLA calculations, policy gates, or CRA rules based on `Summary`, `CvssScore`, or `DependencyPath`.
* **Non-goals:**
  * Inspecting local repository manifests (`Directory.Packages.props`, `packages.config`, `.csproj`) on the Portal server for CPM-exact edit instructions (the Portal generates clean starter guidance from stored component paths and `FixedVersion`).
  * Re-introducing local CLI gate pass/fail verdicts (`GATE-LOCAL`) or Trivy managed scanner output (`PF-02`).
  * Fetching live OSV/NVD/GitHub HTTP calls during report generation (all report data comes from PostgreSQL).

## 3. Rules

### 3.1 Advisory Summary & CVSS Score Enrichment
1. **Storage bounds:** `Summary` is trimmed, control-character stripped, and capped at 500 characters. `CvssScore` is a nullable decimal in `[0.0, 10.0]` rounded to 1 decimal place. Invalid values on scan upload are ignored with a warning (tolerant reader, `A5`).
2. **OSV / NVD feed hydration (`ActiveScan`):**
   - `HttpVulnerabilityFeedClient.HydrateOsvVulnAsync` extracts `summary` (falling back to the first non-empty line/sentence of `details` when `summary` is absent) and parses numeric CVSS base score from OSV `severity[]` (supporting CVSS v3.0/v3.1/v4.0 score computation or numeric score if supplied; when OSV lacks a numeric score and `NvdRatings` runs, NVD's numeric CVSS base score is carried through).
   - When multiple OSV records merge in `MergeAsync`, choose the highest non-null `CvssScore` and the first non-empty `Summary` (preferring GHSA, then CVE, then OSV).
   - `ActiveScanCoordinator` sets `Summary` and `CvssScore` on new findings. On existing findings, it backfills missing values and refreshes them for import-fed projects (`ScanSource.SbomImport`); it never overwrites a non-null value with `null`.
3. **CLI upload (`POST /api/v1/scans`):** `ScanFindingInput` accepts optional `Summary` and `CvssScore`. When supplied by newer CLI versions, `ScanIngestionService` stores/updates them on `Finding`; when omitted by older clients, existing values on `Finding` are preserved.

### 3.2 Transitive `Introduced By` Dependency Paths
1. **Representation & bounds:** `DependencyPath` is a `string[]?` ordered from manifest/subject root to the package (e.g. `["package.json", "@angular-devkit/build-angular@17.3.2", "vite@5.1.5"]`). Max 16 hops per path, max 200 characters per hop; control characters are stripped and blank hops dropped. Direct dependencies may leave `DependencyPath` null.
2. **CLI upload:** `ScanPackageComponentInput` (and `ScanPackageInput` for legacy non-component uploads) accepts optional `DependencyPath`. `PortalClient` populates it from the CLI's computed `DependencyPath` per location. `ComponentIngestion` persists it on `ComponentDependency.DependencyPath` and copies a representative shortest path onto `ProjectDependency.DependencyPath`.
3. **SBOM import (`SbomParser`):**
   - **CycloneDX 1.4–1.6:** Build an adjacency map from `dependencies[]` (`ref` → `dependsOn[]`). Run BFS from `metadata.component.bom-ref` (tracking visited nodes to prevent cycles, capped at depth 16). For each transitive component reachable from the subject with path length ≥ 2, emit `DependencyPath` as human-readable labels (`subjectName`, `pkg@ver`, …).
   - **SPDX 2.2–2.3:** Build an adjacency map from `relationships[]` (`A DEPENDS_ON B` and `B DEPENDENCY_OF A` both add edge `A → B`). Run BFS from the described subject IDs (capped at depth 16) and emit `DependencyPath` for reachable transitive packages.
   - **Graceful degradation:** If the SBOM has no graph or no path from subject to a transitive package, `DependencyPath` is `null` (never fabricated, no error).

### 3.3 Remediation Plan Ranking, Upgrade Classification & Links
1. **Package grouping (`RemediationPlanBuilder`):**
   - Vulnerability findings in scope are grouped by `(Ecosystem, PackageName, PackageVersion)` (case-insensitive on ecosystem/name), ordered by:
     1. Priority tier: `P0` (KEV or Critical), `P1` (High), `P2` (Medium), `P3` (Low or Unknown)
     2. `HasKev` descending
     3. Max `Severity` rank descending
     4. Max `CvssScore` descending (nulls last)
     5. Max `EpssScore` descending (nulls last)
     6. Worst reachability (`reachable` > `unknown` > `unreachable`)
     7. Distinct advisory count descending
     8. Package name ascending
   - License findings stay in the License section / non-vulnerability view rather than mixing into package upgrade tasks.
2. **Target fix & upgrade classification:**
   - Choose the highest required `FixedVersion` among open vulnerability findings for the package (SemVer-aware where parseable).
   - Classify upgrade type from current `PackageVersion` → `TargetFix`:
     - `Quick win`: SemVer patch or minor bump
     - `Major upgrade`: SemVer major bump
     - `Upgrade`: non-SemVer fixed version available
     - `No fix`: no `FixedVersion` on any finding
   - Starter fix guidance uses `Ecosystem`, `IsDirect`, `TargetFix`, and affected `ProjectComponent.Path` values (all values sanitized against shell metacharacters; never claims local `Directory.Packages.props` inspection).
3. **Canonical external links (`ReferenceLinks`):**
   - Strictly validate identifiers before generating `https://` URLs (matching `frontend/src/lib/reference-links.ts`):
     - `CVE-YYYY-NNNN+` → NVD (`https://nvd.nist.gov/vuln/detail/{cve}`) + OSV (`https://osv.dev/vulnerability/{cve}`)
     - `GHSA-xxxx-xxxx-xxxx` → GitHub (`https://github.com/advisories/{ghsa}`) + OSV (`https://osv.dev/vulnerability/{ghsa}`)
     - `OSV-*`, `MAL-*`, `PYSEC-*`, `RUSTSEC-*` → OSV (`https://osv.dev/vulnerability/{id}`)
     - Valid SPDX IDs (excluding `LicenseRef-*`, `DocumentRef-*`, `NOASSERTION`, `UNKNOWN`, `UNLICENSED`, `PROPRIETARY`, `OTHER`) → SPDX (`https://spdx.org/licenses/{id}.html`)
   - Deduplicate links across `ExternalId` and `Aliases`. Every external link uses `target="_blank" rel="noopener noreferrer"`.

### 3.4 Separate `interactive-html` Format & File-Size Efficiency
1. **Format identity:** Add `ReportFormats.InteractiveHtml = "interactive-html"` (MIME `text/html; charset=utf-8`, extension `interactive.html`). Supported for `technical`, `executive`, and `license-compliance`. Existing `html` remains static and script-free.
2. **Authorization & sync/async rules:** Identical to `html` in `ReportWorkspaceEndpoints`:
   - `Dev`: single-project `technical` only (`executive`, `license-compliance`, and multi-project return `403`).
   - `LicenseAuditor`: `technical`, `executive`, `license-compliance` (single or multi-project).
   - `AppSecAuditor`: `technical` and `executive` (single or multi-project; `license-compliance` returns `403`).
   - `Auditor` / `Admin`: all three types, single or multi-project.
   - Single-project exports may stream synchronously via `POST /api/v1/reports/export`; multi-project and saved snapshots run asynchronously via `POST /api/v1/reports/artifacts` (`ReportGenerator`).
   - `GET /api/v1/reports/artifacts/{id}/download?inline=true` serves `interactive-html` inline just like `html`.
3. **Compact single-file payload (no DOM bloat):**
   - Embed a single deduplicated `<script id="tromba-report-data" type="application/json">` payload with integer-indexed string tables (`projects[]`, `components[]`, `advisories[]`) instead of duplicating attributes across thousands of hidden DOM nodes.
   - Escape `</` as `<\/`, `<!--` as `<\!--`, and `\u2028`/`\u2029` inside the JSON script block; every rendered text node uses DOM `textContent` (never `innerHTML` with untrusted strings).
   - Zero external CSS, font, or JS URLs — works completely offline when saved to disk.
   - Include a `<noscript>` fallback message recommending static HTML/PDF when opened in a script-disabled viewer.
4. **Interactive features per report type:**
   - **Technical & Vulnerabilities:**
     - Clickable KPI strip (`Critical`, `High`, `CISA KEV`, `Quick Wins`, `Major Upgrades`, `No Fix`, `Overdue SLA`, `Packages`).
     - Filter bar: search + dropdowns (auto-shown when ≥ 2 distinct values exist) for **Project**, **Component**, **Classification** (`Production`/`Test`/`DevOnly`), **Severity**, **KEV**, **Upgrade**, **Ecosystem**, **Reachability**, **Status / VEX**, **SLA**, **Relationship** (`Direct`/`Transitive`); Clear filters, Expand all, Collapse all; URL-hash state persistence.
     - Sortable **Remediation Queue** linking to expandable `<details>` **Remediation Details** cards.
     - Each package card shows: priority/KEV/CVSS/EPSS/reachability/upgrade badges, version → target fix, Package Health signals (`Deprecated`, `Unlisted`, `Abandoned`, `Typosquat`), `Introduced By` chains, starter fix commands & guidance, SLA status/due date, work item ID, VEX status/justification/expiry, and nested expandable **Advisories & Locations** with clickable **OSV / GHSA / NVD** links and per-project/component locations.
     - Secondary collapsible sections: **License Summary**, **Package Health Signals**, **Suppressed / VEX Findings**, **Scope & Provenance** (plus NVD attribution notice when any finding has `SeveritySource == Nvd`).
   - **Executive Summary:**
     - Clickable KPI strip (Health Grade, Projects, Open Findings, Critical, High, KEV, Overdue SLA, MTTR).
     - Filter bar: search + **Product Group**, **Tier**, **Owner Team**, **Severity**, **KEV**.
     - Collapsible sections: **Burn-Down Trend** (inline SVG chart + data table), **Blast-Radius Hotspots** (expandable cards with clickable OSV/GHSA/NVD links, summary, CVSS, affected projects & packages), **Quick-Win Upgrades** (expandable), **Posture by Product Group** (sortable), **Projects Without a Recent Scan** (sortable).
   - **License & Compliance:**
     - Clickable KPI strip (`Packages`, `Denied`, `Review Required`, `Approved`, `Unclassified`, `Unknown License`, `Active Suppressions`).
     - Filter bar: search + **Project**, **Component**, **Scope** (`Production`/`Test`/`DevOnly`), **Ecosystem**, **Policy Decision**, **Obligation**, **License Source**, **Curation Status**, **Relationship**.
     - Expandable package/license rows with clickable **SPDX** links, obligations, curation audit fields, and collapsible upstream `LICENSE` / `NOTICE` texts when stored.
     - Collapsible, filterable **Risk-Acceptance & VEX Register**.
   - **Print support:** `beforeprint` expands collapsed sections and hides empty filter chrome; `afterprint` restores prior state.

## 4. Data Model (claim `migrations` in `REP-09`)

EF Core migration `AddInteractiveReportEnrichment` (no `BackgroundJobs.sql` changes):

* **`findings`** (`Finding`):
  * `summary` (`text`, nullable, max length 500)
  * `cvss_score` (`numeric(4,1)`, nullable)
* **`project_dependencies`** (`ProjectDependency`):
  * `dependency_path` (`text[]`, nullable)
* **`component_dependencies`** (`ComponentDependency`):
  * `dependency_path` (`text[]`, nullable)

No new tables or indexes required; all columns are nullable and additive (zero-downtime compatible).

## 5. Endpoints

### `REP-09` (Step 1)
* `POST /api/v1/reports/export` (`RequireDev`): accepts `format: "interactive-html"` for single-project `technical`, `executive`, and `license-compliance` (subject to existing role checks).
* `POST /api/v1/reports/artifacts` (`RequireDev`): accepts `format: "interactive-html"` for single- or multi-project `technical`, `executive`, and `license-compliance`.
* `GET /api/v1/reports/artifacts/{id}/download?inline=true` (`RequireDev`): streams `interactive-html` inline with `text/html; charset=utf-8` (existing `403`/`404`/`409`/`410` preserved).
* `POST /api/v1/scans` (`RequirePipeline`): accepts optional `summary`, `cvssScore` on `findings[]` and optional `dependencyPath` on `packages[]` and `packages[].components[]`.

### `REP-10` (Step 2)
* `GET /api/v1/projects/{projectId:guid}/remediation-plan` (`RequireDev`):
  * Query params: `componentId` (optional `Guid`), `classification` (`Production|Test|DevOnly`), `status` (`Open|Suppressed|Resolved`, default `Open`), `severity`, `isKev`, `reachability`, `upgradeType` (`QuickWin|MajorUpgrade|Upgrade|NoFix`), `includeDev`, `includeTest`, `includeExcluded`, `search`, `page` (default 1), `pageSize` (default 50, max 200).
  * Response `200 OK`: `RemediationPlanResponse` (KPI summary counts, available filter facets including project components, paginated `RemediationPackageItem[]` with ranked priority, target fix, upgrade classification, advisories with summary/CVSS/aliases/canonical links, affected components + `dependencyPath`, package health signals, SLA, VEX, work item ID, and starter fix guidance).
  * Errors: `404 ProblemDetails` if project not found.
* `GET /api/v1/remediation-plan` (`RequireAnyAuditor`):
  * Same response and query params plus `projectId`, `groupId`, `tier`, `team` for cross-project triage.
  * Errors: `403 ProblemDetails` for `Dev`.

## 6. Background Jobs

None added. Reuses existing `ReportGenerator`, `ReportCleanup`, and `ActiveScan` jobs without new advisory lock keys or config settings.

## 7. UI

### `REP-09` (Step 1 — `/reports`, lock `route:/reports`)
* On **Executive Summary**, **Technical & Vulnerabilities**, and **License & Compliance** tabs in `ReportsCenterPage.tsx`:
  * Add a distinct **Interactive Report** action group/buttons alongside existing static HTML/PDF/CSV/JSON buttons:
    - Single-project: **Preview Interactive Report** (opens in new tab via `openAuthenticatedHtmlReport` / POST blob) and **Download Interactive HTML**.
    - Multi-project / saved snapshot: **Queue Interactive Report** (`POST /api/v1/reports/artifacts` with `format: "interactive-html"`).
* In `ReportsHistoryTab.tsx`:
  * Display format badge `INTERACTIVE HTML` and enable the **Preview** button (inline new tab) alongside **Download** for completed `interactive-html` artifacts.

### `REP-10` (Step 2 — `/projects/:id` and `/findings`, locks `route:/projects`, `route:/findings`)
* **Project Detail → `Remediation Plan` tab** (visible to all signed-in roles):
  * Renders clickable KPI cards, search + Component / Classification / Severity / KEV / Upgrade / Reachability / Status filters, sortable Remediation Queue, and expandable package cards with `Introduced By`, CVSS + advisory summary, clickable OSV / GHSA / NVD links, Package Health badges, SLA due dates, and copyable starter fix commands.
  * Live actions on each card/advisory: open existing **Advisory Drawer**, **Request Suppression**, **Create / view Work Item** (where permitted), and **Export Interactive Report** carrying current filters.
  * Loading, empty ("No actionable vulnerabilities match the current filters"), and error states with retry.
* **Global Findings / Cross-Project Remediation View** (visible to `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin`):
  * Adds a **Remediation Plan** view/tab on `/findings` reusing the same component with Project, Group, and Component filters.

## 8. Audit, Security & Observability

* **Audit actions:** Reuses existing `Report.Exported`, `Report.ArtifactRequested`, and `Report.ArtifactDownloaded` with `format: "interactive-html"` (zero secrets).
* **XSS & injection hardening:**
  * All external links validated by strict allow-list regex (`https://` only); untrusted strings never placed into `href` or `innerHTML`.
  * Embedded JSON escapes `</`, `<!--`, `\u2028`, `\u2029`.
  * Starter shell commands strip quotes, backticks, `$`, and control characters from package names, versions, and component paths.
* **Privacy:** No internal emails, secrets, tokens, or reviewer curation notes leak into external URLs or unauthorized scopes. Role enforcement stays server-side before `ReportModel` is built.

## 9. Docs to Update

* `docs/reporting.md` — document the separate `interactive-html` format across Executive, Technical, and License & Compliance, its filters/links/offline behavior, and (`REP-10`) the in-app Remediation Plan view.
* `docs/sbom-import.md` — note BFS `Introduced By` extraction when uploaded CycloneDX/SPDX files contain a dependency graph.
* `contracts/2026-12-30-interactive-report-enrichment.md` — document optional `dependencyPath`, `summary`, and `cvssScore` fields on `POST /api/v1/scans` and backward/forward compatibility.
* `plan/ARCHITECTURE.md` — note the new enrichment columns (`Findings.Summary`/`CvssScore`, `DependencyPath`) and `interactive-html` format.
* `plan/TODO.md` — update task rows `REP-09` and `REP-10` and release locks.

## 10. Acceptance Criteria

### `REP-09` (Step 1)
1. **Enrichment persistence:** Integration tests (`ScanIngestionTests`, `SbomImportTests`, `ActiveScanTests`) verify:
   - `POST /api/v1/scans` stores optional `summary`, `cvssScore`, and per-component `dependencyPath` (and tolerates invalid/oversized values with warnings without failing older payloads).
   - `SbomParser` extracts shortest BFS `DependencyPath` for CycloneDX `dependencies[]` and SPDX `relationships[]`, handles cycles safely, and leaves `DependencyPath` null when no graph exists.
   - `ActiveScanCoordinator` populates `Summary` and `CvssScore` from OSV/NVD hydration without clearing existing non-null values.
2. **CLI upload parity:** CLI unit tests verify `PortalClient` includes `DependencyPath`, `Summary`, and `CvssScore` in `PortalScanUploadRequest` while remaining compatible with older portals (`dotnet test -c Release` in `cli/`).
3. **Interactive HTML rendering:** Unit & integration tests (`ReportWorkspaceTests`, `InteractiveReportRendererTests`) verify:
   - `interactive-html` renders valid self-contained HTML for `technical`, `executive`, and `license-compliance` with zero external script/style links, properly escaped JSON data island (tested with `</script>` and XSS payloads in package names/summaries/paths), clickable OSV/GHSA/NVD/SPDX links, project/component filter facets, and `Introduced By` chains.
   - Existing static `html` output remains unchanged and script-free.
   - Authorization rules enforce `403` for `Dev` on multi-project, `executive`, and `license-compliance` `interactive-html` requests, and `403` for `AppSecAuditor` on `license-compliance`.
   - `GET /api/v1/reports/artifacts/{id}/download?inline=true` streams `interactive-html` inline.
4. **Frontend `/reports`:** `npm run typecheck`, `npm test`, and `npm run build` pass, with unit/component coverage for Interactive Report actions and history preview.

### `REP-10` (Step 2)
5. **Remediation Plan API:** Integration tests (`RemediationPlanEndpointsTests`) verify single-project (`RequireDev`) and cross-project (`RequireAnyAuditor`, `403` for `Dev`) endpoints return accurate priority ordering, component filtering, `Introduced By` chains, canonical links, and pagination.
6. **In-App UI:** `npm run typecheck`, `npm test`, and `npm run build` pass with regenerated OpenAPI client (`schema.d.ts`), and Project Detail + Global Remediation Plan views filter by component/project/severity/KEV/upgrade type and trigger existing Portal actions (Advisory Drawer, suppression request, work item, Interactive Report export).

## 11. Out of Scope / Follow-ups

* Exporting `DependencyPath` edges into outgoing CycloneDX 1.6 / SPDX 3.0.1 SBOM downloads (`REP-07`/`REP-08` follow-up).
* Local manifest-aware CPM (`Directory.Packages.props`) rewrite automation in the Portal.
* Scheduled email delivery of Interactive Reports (per `EMAIL-USES`, emails continue to link back to `/reports` rather than attaching HTML files).

## 12. As Built

* **`REP-09` (built):**
  * EF Core migration `AddInteractiveReportEnrichment` adds nullable `Findings.Summary`, `Findings.CvssScore`, `ProjectDependencies.DependencyPath`, and `ComponentDependencies.DependencyPath`.
  * `HttpVulnerabilityFeedClient` (with FIRST CVSS v3.0/3.1 base-score calculation), `NvdRatings` (`GetDetailsAsync`), `FeedSyncService`, and `ActiveScanCoordinator` hydrate `Summary` and `CvssScore` from OSV/NVD without clearing existing non-null values.
  * `POST /api/v1/scans` and CLI `PortalClient` support optional `summary`, `cvssScore`, and per-component/package `dependencyPath` (documented in `contracts/2026-12-30-interactive-report-enrichment.md`); `SbomParser` extracts shortest BFS `DependencyPath` chains from CycloneDX `dependencies[]` and SPDX `relationships[]` (cycle-safe, max 16 hops).
  * Shared `ReferenceLinks`, `RemediationPlanBuilder`, and `InteractiveReportRenderer` expose a separate `interactive-html` format across `technical`, `executive`, and `license-compliance` using a compact deduplicated JSON string-table payload, DOM `textContent` rendering, strict `https://` allow-list links, print expansion, and inline artifact preview. Static `html` remains unchanged and script-free.
  * `/reports` (`ReportsCenterPage.tsx`, `ReportsHistoryTab.tsx`) exposes separate Preview / Download / Queue **Interactive Report** actions and inline history preview; `frontend/src/api/schema.d.ts` regenerated in sync.
* **`REP-10` (built):**
  * Added `RemediationPlanEndpoints` (`GET /api/v1/projects/{projectId}/remediation-plan` under `RequireDev`, and `GET /api/v1/remediation-plan` under `RequireAnyAuditor`) reusing `ReportModelBuilder` + `RemediationPlanBuilder` with component, classification, severity, KEV, reachability, upgrade type, status, search, and pagination support.
  * Regenerated `frontend/src/api/schema.d.ts` against `/openapi/v1.json`.
  * Built shared `frontend/src/features/findings/RemediationPlanView.tsx` wired into **Project Detail → Remediation Plan** (`?tab=remediation`) and **Findings → Remediation Plan** (`?view=remediation` for Auditors/Admins), including clickable KPI cards, sortable queue, expandable package cards with `Introduced By` chains and copyable starter commands, canonical NVD/GHSA/OSV links, and live Portal actions (`LinkedFindingDrawer`, `CreateWorkItemsDialog`, `RequestSuppressionModal`, and Interactive Report export).
