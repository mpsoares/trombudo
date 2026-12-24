# Monorepo Components (`COMP-01`, `COMP-02`, `COMP-03`, `COMP-04`, `CLI-04`)

Status: built
Scope: `[backend]` `[frontend]` `[cli]`
Depends on: decision `MONO-COMP` in `plan/DECISIONS.md`; `ING-02` and `CLI-03` (`plan/specs/explicit-project-creation.md`) merged first, because they hold `portal-contract` on the same files. Order inside this spec: `COMP-01` → `COMP-02` and `CLI-04` (in parallel) → `COMP-03`.
Locks: `COMP-01`: `migrations`, `portal-contract`. `COMP-02`: none (it reads `COMP-01`'s schema; it does not migrate). `CLI-04`: `portal-contract`. `COMP-03`: `openapi-client`, `route:/projects` (`frontend/src/features/projects/**`, `frontend/src/features/findings/**`).
Contract impact: yes: `POST /api/v1/scans` (request: `scanRoot`, `components[]`, `packages[].components[]`; response: `components`; new rule that a scan without components is not a baseline for a project tracked by component). Notes: `contracts/YYYY-MM-DD-monorepo-components-portal.md` (`COMP-01`) and `contracts/YYYY-MM-DD-monorepo-components-cli.md` (`CLI-04`). `GET /api/v1/policy`, `POST /api/v1/projects/{slug}/reachability` and `cli/schemas/*.json` are unchanged.

**Baseline (2026-12-19, `main` at `7b2dfdc`):**

* **One flat inventory per project.** `ScanIngestionService.IngestAsync` (`backend/src/Modules/Ingestion/Services/ScanIngestionService.cs`): when a scan moves the baseline it runs `ProjectDependencies.Where(ProjectId).ExecuteDeleteAsync()` and re-inserts the scan's packages; then every open finding the scan did not list is resolved (unless the assessment is incomplete or findings were skipped: `holdUnlisted`). The baseline high-water mark is the newest protected-branch scan of the **whole project** (`lastBaselineScan`).
* **The overwrite bug.** In CI the CLI's slug comes from `GITHUB_REPOSITORY` / `CI_PROJECT_PATH` / `BUILD_REPOSITORY_NAME` (`PortalContext.Resolve`, `cli/src/Tromba.Core/Portal/PortalClient.cs`), so a scan of `iac/src/frontend` uploads to the repository's project and the rule above replaces the whole repository's dependency list and resolves every finding outside that folder. Recorded as a follow-up in `plan/specs/explicit-project-creation.md` §11; absorbed here (§3.4).
* **Findings.** `Findings` is unique on `(ProjectId, PackageId, ExternalId)` (`InventoryEntities.cs`). A finding knows its package, not where in the repository the package is used.
* **Scope flags already exist, package-level and information only.** `ProjectDependencies.IsDev`, `IsTestProject`, `IsExcluded` (from `ScanPackageInput.IsDev` / `IsTestProject` / `Excluded`) feed `DependencyScopeFilter` (`scope=production,dev,test` on the findings endpoints) and `AssessmentRules.Classify`. They are merged across manifests per package (`AssessmentEvidence.cs`), so one test project using a package marks nothing; SLA, alerts and the health score do not read them. The embedded CLI (`0.33.1`) does **not** send them: `PortalScanPackage` has only `Ecosystem, Name, Version, IsTransitive, License`, so in practice every dependency is `Production` today.
* **The CLI knows the components, the payload drops them.** Every `PackageOccurrence` and `FindingLocation` (`cli/src/Tromba.Core/Model/Report.cs`) carries `ProjectPath` (the `.csproj` / `package.json` path relative to the scan target), `IsDev` and `IsTestProject`. Test detection: `NuGetProjectInspector` (`<IsTestProject>`, test framework references; `cli/src/Tromba.Core/Inventory/NuGetProject.cs`) and `TestProjectDetector.IsTestPath` (`cli/src/Tromba.Core/Engine/TestProjectDetector.cs`). `PortalClient.BuildUploadRequest` collapses occurrences into one row per `(ecosystem, name, version)`. The CLI does not read `.sln` / `.slnx` files. It finds the git root (`ReadGitMetadata`) but uses it only for branch/commit/remote.
* **SLA.** `SlaRecorder.SaveAsync` (`backend/src/TrombaPortal.Infrastructure/Governance/SlaRecorder.cs`) writes `sla_checkpoints` with an `SlaClock`; `SlaPolicyEntry.Resolve` returns `null` for "no SLA" (`SlaStatus.NotApplicable`). `SlaMetrics.Calculate` counts MTTR for every resolved issue, with or without an SLA. `SlaAlerts` fires only for `AtRisk` / `Breached`.
* **Active scanning.** `ActiveScanCoordinator` (`backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs`) matches `ProjectDependencies` against feeds and creates findings directly.
* **UI.** `ProjectDetailPage.tsx` tabs `overview | findings | dependencies | scans | settings`; `ProjectFindingsTable.tsx` has a `scope` filter (`ScopeFilterSelect`); `ProjectSettingsTab.tsx` edits project fields (`PUT /api/v1/projects/{id}`, `RequireAdmin`). There is no way to say "this sub-project is a test project".

## 1. Objective

A repository such as `iac` holds several .NET solutions with many `.csproj` and several Angular apps, but the portal sees one flat package list. Users cannot tell which sub-project a vulnerability comes from, cannot fix a sub-project the CLI mis-classified as production or test, and test or dev-only code counts against SLA like shipped code. Worse, scanning one sub-folder in CI replaces the whole repository's baseline.

Outcome: the portal project stays the repository, and each manifest the CLI finds becomes a **component** (a `.csproj`, grouped under the `.sln` files that include it, or an npm `package.json`). Each component is `Production`, `Test` or `DevOnly`: the CLI suggests one, an Auditor can override it in the portal, and the override survives rescans and is audited. Findings list the components that use the vulnerable package (one finding, many components). The repository's Findings tab can be filtered by component and opened as a tree: solution → component → findings. Findings used only by `Test` / `DevOnly` components stay visible but are excluded from SLA, SLA metrics and the health score by default; a per-repository setting brings them back. A scan of a sub-folder updates only the components under that folder.

## 2. Scope

* **Allowed (`COMP-01`, backend: model and ingest):** `backend/src/TrombaPortal.Infrastructure/**` (entities, configurations, one EF migration and the model snapshot, `SlaCheckpoint`), `backend/src/Modules/Ingestion/**` (contracts, `ScanRequestReader`, `ScanIngestionService`, a new `ComponentIngestion` helper), `backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs` (link new findings to components), `backend/tests/**`, the portal contract note, `plan/ARCHITECTURE.md`, its `plan/TODO.md` row and locks.
* **Allowed (`COMP-02`, backend: classification, SLA and read APIs):** `backend/src/Modules/Ingestion/Endpoints/**` and `Contracts/**` (components endpoints, findings/dependencies filters and fields), `backend/src/Modules/Ingestion/Services/DependencyScopeSupport.cs`, `PostureCalculator.cs` callers, `backend/src/TrombaPortal.Infrastructure/Governance/SlaRecorder.cs`, `FindingSla.cs`, `SlaClock.cs` (only the `SlaStatus` enum), `SlaMetrics.cs`, `backend/src/Modules/Governance/Endpoints/SlaMetricsEndpoint.cs` and `Contracts/SlaContracts.cs`, `backend/tests/**`, `docs/monorepo-components.md` (new), `docs/README.md`, `docs/sla-engine.md`, its row.
* **Allowed (`CLI-04`):** `cli/src/Tromba.Core/Portal/**`, `cli/src/Tromba.Core/Discovery/**` (solution reading, component classification), `cli/src/Tromba.Core/Engine/TestProjectDetector.cs`, `cli/tests/**`, `cli/docs/configuration.md` (portal section), the CLI contract note, its row and locks.
* **Allowed (`COMP-03`, frontend):** `frontend/src/api/schema.d.ts` (regenerated, never hand-edited), `frontend/src/features/projects/**`, `frontend/src/features/findings/**`, `frontend/src/features/assessment/Assessment.tsx` (badges), `frontend/src/features/sla/**` (one footnote), its row and locks.
* **Forbidden:** the findings uniqueness key `(ProjectId, PackageId, ExternalId)`; suppression matching (`SlaRecorder.Matches`, suppression endpoints); `GET /api/v1/policy`; the reachability upload; `NormalizeSlug` and the CI slug sources (only the local directory fallback changes, rule 3.6.6); CLI report and config schemas (`cli/schemas/`); new CLI flags; deleting or skipping existing tests.
* **Non-goals:** splitting one Angular CLI workspace (one `package.json`, several apps in `angular.json`) into several components; per-component suppressions, policies, owners or SLA tiers; component-level health badges; declaring classification in the repository's `.tromba` config; following a component across a rename or move (a new path is a new component); SLA exclusion for `devDependencies` inside a production component (package-level `IsDev` stays information only).

## 3. Rules

### 3.1 Components and identity

1. A **component** is one manifest the CLI resolved: a `.csproj` (`Kind = DotnetProject`), a `package.json` (`NpmPackage`), or a `packages.config` without a sibling `.csproj` (`NuGetPackagesConfig`). Anything else the CLI may add later is `Other`.
2. A component's identity is `(ProjectId, Path)`, where `Path` is the manifest's path **relative to the repository root** (the git work tree root), with `/` separators, no leading `./`, no `..` segment, not absolute, at most 1024 characters. Comparison is case-insensitive (unique index on `lower("Path")`), so a scan from Windows and one from Linux map to the same component; the stored spelling is the latest scan's.
3. `SolutionPaths` (text[], repo-relative) lists every `.sln` / `.slnx` that includes the `.csproj`; empty when none does. `WorkspaceRoot` (repo-relative path of the npm workspace root `package.json`) is set for npm workspace members; null otherwise. These group components in the UI; they are not identities.
4. A component row is never deleted by ingest. A full-coverage baseline scan (rule 3.4.2) that does not report it sets `Status = Removed` and removes its dependency and finding links; a later scan that reports the same path sets it back to `Active` with its override intact.
5. Each project with existing inventory or open findings gets one `Unattributed` component at migration (§4.6). It is `Production`, cannot be reclassified, is never in a partial scan's coverage, and is set `Removed` by the first full-coverage component-aware baseline scan.

### 3.2 Classification

1. `ComponentClassification` is `Production`, `Test` or `DevOnly`.
2. `SuggestedClassification` and `SuggestedReason` come from the latest scan that reported the component (CLI rules in §3.6.3). `ClassificationOverride` (nullable) is set only through the portal (§5.2).
3. `EffectiveClassification = ClassificationOverride ?? SuggestedClassification`. It is stored (indexed) and recomputed in the same transaction whenever either input changes.
4. A rescan updates `SuggestedClassification` / `SuggestedReason` and never touches `ClassificationOverride`. When a rescan's suggestion now equals the override, the override is kept (it is not auto-cleared).
5. A suggestion the portal does not recognise is read as `Production` with a `warnings[]` entry (tolerant reader, `A5`): an unknown value must never hide a finding.

### 3.3 Finding ↔ component attribution

1. Attribution is by inventory membership, computed by the portal, not sent per finding: a finding on package `P@V` is linked to **every active component whose resolved inventory contains `P@V`** (`ComponentDependencies`), with `IsDirect` from that component's occurrence. A shared transitive dependency therefore lists every component that resolves it; there is no single "owner" and no duplicate finding.
2. Version is exact. Component A resolving `P@1.0` and component B resolving `P@2.0` against an advisory affecting both give two findings (different `PackageId`, as today), each linked to its own component.
3. `Finding.IsNonProduction` is `true` when the finding has at least one link and **every** linked component has `EffectiveClassification` `Test` or `DevOnly`. A finding with no links (legacy data, or a package missing from every component's inventory) is production: when in doubt, never hide.
4. `IsNonProduction` is recomputed for the affected findings in the same transaction as: a baseline scan's link changes, an active-scan finding creation, a component reclassification. It is a fact about usage and does not depend on the project setting in rule 3.5.1; whether it removes the finding from SLA is decided there.
5. Package-level scope on `ProjectDependencies` is derived from components so the existing `scope` filter keeps working: `IsTestProject = true` when every active component using the package is `Test`; `IsDev = true` when every active component using it is `DevOnly` or lists the occurrence as `isDev`; otherwise production. Recomputed with rule 3.3.4.
6. License findings follow the same rules (they are package findings).

### 3.4 Scan coverage and baseline (fixes the sub-folder overwrite)

1. A component-aware scan carries `scanRoot`: the scan target's path relative to the repository root (`""` = the root). A scan's **coverage** is every component whose `Path` is under `scanRoot` (`Path` starts with `scanRoot + "/"`, or any path when `scanRoot` is `""`), plus every component the scan reports. `Unattributed` is in coverage only when `scanRoot` is `""`. A component the scan names in `uncheckedComponents` and does not report is **out of coverage** wherever it is (`ING-06`): the scan found it but did not check it.
2. **Full coverage** (`scanRoot == ""`): the components the scan reports become the active set; every other component (including `Unattributed`) becomes `Removed`.
3. **Partial coverage** (`scanRoot != ""`): only components in coverage change. Reported ones are upserted; covered but unreported ones become `Removed`. Components outside coverage keep their inventory, links, `LastBaselineScanId` and findings untouched.
4. For each covered component the scan replaces its `ComponentDependencies`. `ProjectDependencies` is then rebuilt as the union over active components (first-seen license evidence per package as today; `LastSeenScanId` = the newest scan that reported the package). Existing readers (`ActiveScanCoordinator`, reports, license inventory, policy preview) keep reading `ProjectDependencies` unchanged.
5. Findings: incoming findings are upserted exactly as today (severity, reachability, suppressed state, reopen), except that a scan never clears a known KEV flag or EPSS score: KEV is only added, and EPSS changes only when the scan sends a score (`ING-05`). Then links of covered components are replaced from rule 3.3.1. An open finding that now has **no** link to an active component, and had at least one link to a covered component before this scan, is resolved, subject to the existing `holdUnlisted` guard (incomplete assessment, filtered/split view, skipped findings: held open and `IsUnconfirmed` instead). An open finding whose links are all outside coverage is not touched, whether or not this scan listed it, except that one the scan did not list and that is linked to an unchecked component becomes `IsUnconfirmed`. A vulnerability the scan did not list on a package it sent as `excluded` is held open and `IsUnconfirmed` too (`ING-06`). A finding the portal created without a link, such as a license denial, is held the same way when an unchecked component uses its package. A finding with no links at all is resolved only by a full-coverage scan that does not list it (today's rule).
6. High-water mark per component: a scan moves the baseline only if it is on a protected branch (`A4`, unchanged) and `scannedAt >= LastBaselineScanAt` of **every** active covered component. Otherwise it is recorded without changing inventory or findings, with the warning `Scan of '<scanRoot>' is older than the current baseline of <n> component(s) under it; recorded without changing the baseline.` This replaces the project-wide `lastBaselineScan` check for component-aware scans. `Project.BaselineScanId` / `BaselineAssessmentStatus` / `BaselineReportView` move with every baseline-moving scan, partial or full, as today.
7. A failed assessment (`KeepsInventory`) keeps the covered components' inventory and links, exactly as it keeps the project inventory today.
8. **Legacy scans** (no `components` field): on a project with **no** active component other than `Unattributed`, replace the inventory per ecosystem and keep `Unattributed` in sync with the flat inventory: an ecosystem the scan reports is fully replaced, as before; an ecosystem the baseline has and the scan reports no package for keeps its packages, its unlisted findings are held open and `IsUnconfirmed`, and the response carries a warning (`MONO-COMP-ECO`). SBOM imports are not affected. On a project with any other active component, the scan is recorded but does not move the baseline, with the warning `This project is tracked by component; this client did not send components, so the scan was recorded without changing the baseline. Upgrade the Tromba CLI.` This is what stops an old CLI's sub-folder scan from wiping the repository.
9. `components` present and `scanRoot` absent: read as `""` with a warning. `scanRoot` present without `components`: rule 3.4.8 applies (legacy) and `scanRoot` is stored on the scan only.
10. A `packages[].components[].path` that names no entry in `components[]`, or a component whose path fails rule 3.1.2, is dropped with one aggregated warning; the package still enters the flat inventory, attributed to no component.

### 3.5 SLA, metrics and health score

1. **Per-repository setting.** `Projects.SlaIncludesNonProduction` (bool, default `false`) is set on the repository's project, never per component. A finding is **excluded** when `IsNonProduction == true` and the project's setting is `false`; otherwise it is **counted**. There is no per-component or per-finding variant.
2. An excluded finding gets no SLA, **KEV included** (owner decision `MONO-COMP-SLA`; unlike the unreachable rule in `plan/specs/sla-policies-metrics-spec.md` §2, there is no KEV exception): `SlaRecorder` writes its checkpoint with `Applied = null` and `Excluded = NonProduction`; `FindingSla` reports the new status `SlaStatus.Excluded`. It never becomes `AtRisk` / `Breached`, so `SlaAlerts` never fires for it. With the setting `true`, test and dev-only findings follow the normal SLA policies exactly like production ones.
3. `Findings.SlaCountedSince` (nullable) is set to the transaction time whenever a finding goes from excluded to counted (a production component now uses it, a component was reclassified to `Production`, or the project setting was turned on), and when a finding is created counted; it is kept otherwise. On that transition the clock starts fresh at `SlaCountedSince` (same as a new episode in `SlaRecorder`: `new SlaClock(SlaCountedSince, applied)`), not at `FirstSeenAt`. When a finding goes from counted to excluded, the open clock is taken out of metrics by the `Excluded` checkpoint (no `ResolvedAt`).
4. Changing the setting (through `PUT /api/v1/projects/{id}`, §5.4) recomputes every open finding of the project in the same transaction (`SlaRecorder.SaveAsync(refresh: true, projectId)`), after updating `SlaCountedSince` per rule 3.5.3.
5. `SlaMetrics.Calculate` skips issues whose checkpoint at `asOf` is `Excluded`: they count in no counter and **not in MTTR**. The metrics response adds `excludedNonProduction` (open excluded findings in the filter; always `0` for projects with the setting on).
6. The project health score and dashboard KPIs (the `PostureCalculator` callers: `DashboardAndTriageEndpoints`, `BadgeEndpoints` / `BadgeRenderer`) count only counted findings (rule 3.5.1), so the same setting governs SLA and health score. Lists still show every finding.
7. Nothing else changes for excluded findings: they keep status, suppressions, work items, reachability and reports (reports show the SLA status `Excluded`).

### 3.6 CLI (`CLI-04`)

1. **Repository root and `scanRoot`.** The CLI finds the git work tree root by the same walk as `ReadGitMetadata` (`.git` directory or `gitdir:` file). `scanRoot` = target directory relative to it (`""` at the root; for a file target, its directory). Outside a git work tree the root is the target and `scanRoot` is `""`.
2. **Components.** One component per distinct `PackageOccurrence.ProjectPath`, re-based from target-relative to repo-relative. `Kind` from the manifest file name (rule 3.1.1); `Name` = the `.csproj` file name without extension, or the `package.json` `name` (fallback: the directory name); `Ecosystem` as on packages (`nuget`, `npm`).
3. **Suggested classification**, first match wins, with `classificationReason` naming the rule:
   1. `.csproj` with `IsTestProject` from `NuGetProjectInspector` (explicit `<IsTestProject>true</IsTestProject>` or a test framework reference) → `test` (`"msbuild IsTestProject"` / `"test framework reference"`).
   2. `TestProjectDetector.IsTestPath(path)` (existing patterns, plus the suffixes `-e2e`, `.e2e`, `_e2e` for Angular/Nx e2e apps) → `test` (`"test path pattern"`).
   3. A path segment equal (case-insensitive) to `benchmarks`, `benchmark`, `samples`, `sample`, `examples`, `example`, `tools`, `eng`, or a `.csproj` name ending `.Benchmarks` / `.Samples` / `.Tools` → `dev-only` (`"dev-only path pattern"`).
   4. A `package.json` with no `dependencies` and at least one `devDependencies` entry → `dev-only` (`"devDependencies only"`).
   5. Otherwise `production` (`"default"`).
4. **Solutions.** The CLI reads every `*.sln` (`Project("{…}") = "<name>", "<path>", …` lines) and `*.slnx` (`<Project Path="…" />`, nested `<Folder>` included) in the scan target tree and in each ancestor directory up to the repository root (ancestors: that directory only, not their subtrees), resolves each project path relative to the solution file, and fills `solutions[]` for matching `.csproj` components. A malformed solution file is skipped with a verbose note, never an error.
5. **Payload.** `BuildUploadRequest` keeps one `packages[]` row per `(ecosystem, name, version)` (unchanged) and adds `components[]` on it: one entry per component that resolves it, `{ path, isTransitive, isDev }`. It also sends top-level `scanRoot` and `components[]` (§5.1). It sends package-level `isDev` / `isTestProject` derived as rule 3.3.5 for portals before `COMP-01`.
6. **Local slug fallback.** In the project name chain, the `directory name` step becomes the **repository root directory name** when the target is inside a git work tree (unchanged for a scan of the root, so existing local slugs do not move). `ProjectSlugSource` (from `CLI-03`) reports `repository directory name` in that case. The CI sources and their order do not change.
7. Every new field is optional for the portal (§3.7); no new flag, env var or exit code.

### 3.7 Compatibility (repeated in both contract notes)

| CLI | Portal | Result |
| :--- | :--- | :--- |
| before `CLI-04` | before `COMP-01` | today: a sub-folder CI scan replaces the repository baseline |
| before `CLI-04` | `COMP-01` | project without components: as today (rule 3.4.8). Project with components: scan recorded, baseline unchanged, warning |
| `CLI-04` | before `COMP-01` | `scanRoot`, `components` ignored (unknown properties are ignored by `ScanRequestReader`); package-level `isDev` / `isTestProject` now populated; sub-folder overwrite still happens |
| `CLI-04` | `COMP-01` | components tracked; partial scans update only their components |

## 4. Data Model (`COMP-01`, claim `migrations`)

One EF migration `AddProjectComponents`. Nothing in `BackgroundJobs.sql`.

### 4.1 `ProjectComponents` (new)

| Column | Type | Notes |
| :--- | :--- | :--- |
| `Id` | `uuid` PK | |
| `ProjectId` | `uuid` FK → `Projects` | cascade delete |
| `Path` | `varchar(1024)` not null | rule 3.1.2; `""` only for `Unattributed` |
| `Kind` | `varchar(32)` not null | `DotnetProject \| NpmPackage \| NuGetPackagesConfig \| Other \| Unattributed` (string conversion) |
| `Ecosystem` | `varchar(32)` null | |
| `Name` | `varchar(256)` not null | |
| `SolutionPaths` | `text[]` not null default `{}` | |
| `WorkspaceRoot` | `varchar(1024)` null | |
| `SuggestedClassification` | `varchar(16)` not null default `Production` | |
| `SuggestedReason` | `varchar(128)` null | |
| `ClassificationOverride` | `varchar(16)` null | |
| `OverrideReason` | `varchar(1000)` null | |
| `OverriddenBy` | `varchar(256)` null | |
| `OverriddenAt` | `timestamptz` null | |
| `EffectiveClassification` | `varchar(16)` not null default `Production` | rule 3.2.3 |
| `Status` | `varchar(16)` not null default `Active` | `Active \| Removed` |
| `FirstSeenAt`, `LastSeenAt` | `timestamptz` not null | |
| `LastBaselineScanId` | `uuid` null FK → `Scans` (set null) | |
| `LastBaselineScanAt` | `timestamptz` null | rule 3.4.6 |

Indexes: unique `(ProjectId, lower("Path"))`; `(ProjectId, Status, EffectiveClassification)`.

### 4.2 `ComponentDependencies` (new)

`ComponentId` (FK, cascade), `PackageId` (FK → `Packages`), `IsTransitive bool`, `IsDev bool?`, `LastSeenScanId uuid`. PK `(ComponentId, PackageId)`; index `(PackageId)` for active-scan and attribution lookups.

### 4.3 `FindingComponents` (new)

`FindingId` (FK, cascade), `ComponentId` (FK, cascade), `IsDirect bool`. PK `(FindingId, ComponentId)`; index `(ComponentId)`.

### 4.4 Changed tables

* `Findings`: `IsNonProduction bool not null default false`, `SlaCountedSince timestamptz null`. Index `(ProjectId, IsNonProduction, Status)`.
* `Projects`: `SlaIncludesNonProduction bool not null default false`.
* `Scans`: `ScanRoot varchar(1024) null` (null = legacy scan), `ComponentCount int null`.
* `sla_checkpoints`: `Excluded varchar(32) null` (`NonProduction`; null = not excluded).

### 4.5 Enums (Infrastructure)

`ComponentKind`, `ComponentClassification { Production, Test, DevOnly }`, `ComponentStatus { Active, Removed }`; `SlaStatus` gains `Excluded`, appended last (statuses are derived from the clock at read time, never stored).

### 4.6 Data migration (in the same migration, SQL)

For every project with at least one `ProjectDependencies` row or one non-resolved finding:

1. Insert one `ProjectComponents` row: `Kind = Unattributed`, `Path = ''`, `Name = 'Unattributed (before components)'`, classifications `Production`, `Status = Active`, `FirstSeenAt = LastSeenAt = now()`, `LastBaselineScanId = Projects.BaselineScanId`, `LastBaselineScanAt` = that scan's `ScannedAt`.
2. Copy its `ProjectDependencies` into `ComponentDependencies` (`IsTransitive`, `IsDev`, `LastSeenScanId`).
3. Link every non-resolved finding of the project to it (`IsDirect = NOT ProjectDependencies.IsTransitive` when the package is on the list, else `false`).
4. `Findings.IsNonProduction = false`, `SlaCountedSince = FirstSeenAt` for all rows; `Projects.SlaIncludesNonProduction = false`.

Result: every existing finding stays production and keeps its SLA clock; the first full-coverage component-aware scan replaces `Unattributed` with real components and resolves nothing that the scan still sees. `Down` drops the new tables and columns (no data loss outside them).

## 5. Endpoints

### 5.1 `POST /api/v1/scans` (`RequirePipeline`), changed (`COMP-01`)

Request (`CreateScanRequest`), all optional, appended last:

```json
{
  "scanRoot": "src/frontend",
  "components": [
    {
      "path": "src/frontend/apps/portal/package.json",
      "kind": "npm-package",
      "ecosystem": "npm",
      "name": "portal",
      "solutions": [],
      "workspaceRoot": "src/frontend/package.json",
      "classification": "production",
      "classificationReason": "default"
    }
  ],
  "packages": [
    { "ecosystem": "npm", "name": "lodash", "version": "4.17.20", "isTransitive": true,
      "components": [ { "path": "src/frontend/apps/portal/package.json", "isTransitive": true, "isDev": false } ] }
  ]
}
```

* `ScanComponentInput(string Path, string? Kind, string? Ecosystem, string? Name, IReadOnlyList<string>? Solutions, string? WorkspaceRoot, string? Classification, string? ClassificationReason)`. `kind` values `dotnet-project | npm-package | nuget-packages-config` (anything else → `Other`); `classification` values `production | test | dev-only`. Both are text, read tolerantly (rule 3.2.5), so they never cause a `400`.
* `ScanPackageInput` gains `IReadOnlyList<ScanPackageComponentInput>? Components`, `ScanPackageComponentInput(string Path, bool IsTransitive = false, bool? IsDev = null)`.
* Validation (`400`, before anything is written): at most 5000 components, at most 5000 `components[]` entries per package, `scanRoot` and component paths at most 1024 characters. A path that is absolute or contains `..` is a warning and a dropped component (rule 3.4.10), not a `400`.
* Response `CreateScanResponse` gains `ComponentOutcome? Components` (null for legacy scans): `ComponentOutcome(string ScanRoot, int Reported, int Created, int Reactivated, int Removed, int OutOfCoverage, bool BaselineMoved)`.
* Status codes unchanged (`201`, `400`, `401`, `403`, `404`/`409` from `ING-02`, `415`).

### 5.2 Components (`COMP-02`)

* `GET /api/v1/projects/{id}/components` (`RequireDev`). Query: `status` (`active` default \| `removed` \| `all`), `classification` (comma list), `solution` (exact path; `-` = components in no solution). Response `ProjectComponentListResponse { Items, Solutions }`:
  * `ProjectComponentItem(Guid Id, string Path, ComponentKind Kind, string? Ecosystem, string Name, IReadOnlyList<string> SolutionPaths, string? WorkspaceRoot, ComponentClassification Suggested, string? SuggestedReason, ComponentClassification? Override, string? OverrideReason, string? OverriddenBy, DateTimeOffset? OverriddenAt, ComponentClassification Effective, ComponentStatus Status, DateTimeOffset LastSeenAt, DateTimeOffset? LastBaselineScanAt, int PackageCount, ComponentFindingCounts OpenFindings)`.
  * `ComponentFindingCounts(int Critical, int High, int Medium, int Low, int Unknown, int Kev, int License)`: open findings linked to the component (a finding shared by three components counts in each).
  * `Solutions`: distinct solution paths with component counts, for the tree's first level.
  * Not paginated (bounded by rule 5.1 validation); sorted by first solution path, then `Path`. `404` for an unknown project.
* `PUT /api/v1/projects/{id}/components/classification` (`RequireAuditor`; `Admin` passes). Body `SetComponentClassificationRequest(IReadOnlyList<Guid> ComponentIds, ComponentClassification? Classification, string? Reason)`. `Classification = null` clears the override. `Reason` required (1–1000 chars) when setting, optional when clearing. One transaction: lock the project row (`SELECT … FOR UPDATE`, the same row ingest updates, so ingest and reclassification serialize), update each component (rule 3.2.3), recompute rule 3.3.4/3.3.5 for the affected findings and dependencies, `SlaRecorder.SaveAsync`, write audit rows. Response `200` with the updated `ProjectComponentItem`s. Errors: `400` (empty list, more than 500 ids, missing reason, an `Unattributed` component), `404` (project, or an id not in this project: nothing is changed). Idempotent: setting the current value writes nothing and no audit row.

### 5.3 Changed read endpoints (`COMP-02`)

* `GET /api/v1/projects/{id}/findings` and `GET /api/v1/findings` (global): new query `componentId` (comma list of ids; a finding matches if linked to any), `solution` (path; matches findings linked to a component in it), `nonProduction` (`include` default \| `exclude` \| `only`). New item fields on `FindingListItem` / `GlobalFindingListItem`: `IsNonProduction bool`, `Components` (up to 5 `FindingComponentRef(Guid Id, string Path, string Name, ComponentClassification Effective, bool IsDirect)`, direct first, then by path) and `ComponentCount int`. `sla.status` can be `Excluded`.
* New `GET /api/v1/projects/{id}/findings/{findingId}/components` (`RequireDev`): every `FindingComponentRef` of the finding, uncapped, plus each component's `SolutionPaths` (the drawer has no detail endpoint today; it renders the list item). `404` when the finding is not in the project.
* `GET /api/v1/projects/{id}/dependencies`: new query `componentId`; item gains `ComponentCount`.
* `GET /api/v1/sla/metrics`: response gains `ExcludedNonProduction int`.
* The existing `scope` filter keeps its meaning, now fed by component-derived flags (rule 3.3.5).

All `RequireDev`, as today.

### 5.4 Repository SLA setting (`COMP-02`)

* `PUT /api/v1/projects/{id}` (`RequireAdmin`, unchanged policy): `UpdateProjectRequest` gains `bool? SlaIncludesNonProduction = null`, appended last; `null` leaves the setting unchanged, so a client that does not send it cannot reset it. Rules 3.5.3–3.5.4 run in the same transaction; the existing `Project.Updated` audit row records the change (§8).
* `ProjectDetailResponse` (and `ProjectListItem`) gain `SlaIncludesNonProduction bool`.

## 6. Background Jobs

No new job. `ActiveScan` (`COMP-01`): when it creates a finding it inserts the `FindingComponents` links from `ComponentDependencies` (rule 3.3.1) and sets `IsNonProduction` / `SlaCountedSince` before `SlaRecorder.SaveAsync`. It still reads `ProjectDependencies` to match; no advisory lock change.

## 7. UI (`COMP-03`)

Project detail page (`ProjectDetailPage`, router case `projects`), all roles; editing as noted.

* **Findings tab.**
  * Toggle **List | By component** (persisted in the URL query `view=list|tree`).
  * List: new **Component** multi-select (grouped by solution, searchable) and **Non-production** select (`Include` default, `Exclude`, `Only`), both passed to the API; a **Components** column with up to two chips (`path` tail, classification colour) and `+N`; rows whose `sla.status` is `Excluded` show an `Excluded from SLA` badge in the SLA column; with the project setting on, non-production rows show only their classification chips.
  * By component: level 1 = solution path (or npm workspace root; `No solution` bucket last; `Unattributed` shown at the top with the hint "Run a scan from the repository root to attribute these findings"); level 2 = component row (name, path, classification badge with "overridden" marker, severity count chips from `OpenFindings`); expanding a component loads `GET …/findings?componentId=<id>` (paged, same row component and `FindingDrawer` as the list). Collapsed by default; expanding a solution needs no request (data from `/components`).
  * Empty states: no components yet → "This project has no component data yet. It appears after a scan with Tromba CLI <version from CLI-04> or later." Loading and error states reuse the table's.
* **Finding drawer.** A **Components** section (from `GET …/findings/{findingId}/components`): every linked component with path, solution, classification and direct/transitive; a line "Excluded from SLA: used only by test or dev-only components" when `sla.status` is `Excluded`, or "Counts toward SLA: this repository includes test and dev-only components" when `isNonProduction` and the project setting is on.
* **Components tab (`COMP-04`, replaces the Settings → Components card).** `?tab=components`; the Overview tab links to it.
  * List: components grouped by solution, or npm workspace root, with `No solution` last and `Unattributed` first. Search over name, path and solution; filters for type, kind (.NET, npm, …) and status. **Production by default** lists components that are Production only because the CLI found no sign of anything else (`suggestedReason = default`, no override). Group totals count a finding once (`groups` in `GET …/components`) and are hidden while a filter hides part of the group.
  * One component: `?tab=components&component=<id>`, with its type and where the type comes from, its findings and its packages.
  * `Admin`/`Auditor`: **Change type** on one component or on a selection (Production / Test / Dev-only / Clear override, required reason, confirmation with the number of open findings and the SLA effect) calling `PUT …/components/classification`. A selection only covers rows the filters show. `Dev`: read-only. `Unattributed` cannot be changed.
* **Settings tab → SLA for test and dev-only components.** A switch "Count test and dev-only components toward SLA and health score" (off by default) with the help text "Off: findings used only by test or dev-only components are visible but have no SLA, KEV included." `Admin` can change it (saved through `PUT /api/v1/projects/{id}`, confirmation showing the number of open non-production findings affected); `Auditor`/`Dev` see it read-only. The Change type dialog's text says whether a reclassification changes SLA, depending on this switch.
* **Dependencies tab.** Component filter (same control as findings).
* **`/sla`.** Footnote under the KPI cards: "Excludes <n> open findings used only by test or dev-only components." from `excludedNonProduction`.
* `schema.d.ts` regenerated per `plan/specs/openapi-client-regeneration.md`; no hand-typed DTO.

## 8. Audit, Security & Observability

* Audit `ProjectComponent.ClassificationChanged`, one row per changed component: actor = user, entity `ProjectComponent`/`<id>`, details `{ ProjectId, Path, From, To, Override, Reason, AffectedOpenFindings }` (`From`/`To` = effective classification; `Override` = the new override or null when cleared).
* Ingest writes no audit row for component creation/removal (data, not decisions); counts are in the scan response and `Scans.ComponentCount`.
* Only `Auditor`/`Admin` can move findings out of SLA by reclassifying a component (same policy as SLA policy edits); every change is audited with a reason. Only `Admin` changes `SlaIncludesNonProduction` (it is a project setting, `RequireAdmin`), audited in the existing `Project.Updated` row with `SlaIncludesNonProduction` `{ From, To }` in its details and `AffectedOpenFindings`. KEV findings are excluded like any other (rule 3.5.2), so the setting is the only way back into SLA.
* Component paths are repository data sent by the pipeline: rendered as text (React escapes), never as HTML or links.
* Log (`Information`) per baseline-moving component-aware scan: `Scan {ScanId} of {Slug} root '{ScanRoot}': {Reported} reported, {Removed} removed, {OutOfCoverage} out of coverage`. `Warning` for rule 3.4.8 refusals.

## 9. Docs to Update

* `COMP-01`: `plan/ARCHITECTURE.md` §3 "Added after Phase 0" (three tables, the `Unattributed` component, coverage rule); `contracts/YYYY-MM-DD-monorepo-components-portal.md`.
* `COMP-02`: new `docs/monorepo-components.md` (what a component is, classification and overrides, attribution of shared dependencies, partial scans and the legacy-scan refusal, SLA/health exclusion by default (KEV included), the per-repository `SlaIncludesNonProduction` setting, how to get from `Unattributed` to components); row in `docs/README.md`; `docs/sla-engine.md` (status `Excluded`, MTTR exclusion, fresh clock at `SlaCountedSince`).
* `CLI-04`: `cli/docs/configuration.md` portal section (`scanRoot`, components, classification rules, local slug fallback); `contracts/YYYY-MM-DD-monorepo-components-cli.md`.
* `COMP-03`: the UI section of `docs/monorepo-components.md`; the spec's `Status:` header when the last task lands.
* `plan/specs/explicit-project-creation.md` §11: the monorepo follow-up points here (done in the PR adding this spec).

## 10. Acceptance Criteria

**`COMP-01` (model and ingest):**

1. Migration applies on a database with existing projects: each project with inventory or open findings has exactly one active `Unattributed` component; its `ComponentDependencies` equal the project's `ProjectDependencies`; every non-resolved finding has one link to it; no finding changes status. (`ProjectComponentMigrationTests`)
2. `ScanIngestionTests`: a full-coverage scan with components A (`.csproj` in `X.sln`), B and C creates three components with the sent paths, solutions and suggestions, sets `Unattributed` `Removed`, and resolves no finding the scan lists.
3. Shared transitive dependency: a finding on `P@V` resolved by A and B is one `Findings` row with two `FindingComponents` links (`IsDirect` per component).
4. Partial scan `scanRoot = "src/frontend"` reporting only B (under it) leaves A and C's inventory, links and findings untouched, replaces B's inventory, and resolves a finding linked only to B that the scan no longer lists; a finding linked to A and B that B no longer resolves stays open with one link. `ProjectDependencies` equals the union of active components afterwards.
5. A covered component not reported by a partial scan becomes `Removed`; reported again later, it is `Active` with its override intact.
6. Partial scan older than a covered component's `LastBaselineScanAt` → recorded, baseline unchanged, warning (rule 3.4.6).
7. Legacy scan (no `components`) on a project with real components → `201`, `DefaultBranchUpdated == false`, the rule 3.4.8 warning, no inventory or finding change. On a project with only `Unattributed` → full replace per ecosystem; an ecosystem missing from the scan keeps its packages and holds its findings unconfirmed.
8. Incomplete assessment or split view on a partial scan → covered findings that lost all links are held open and `IsUnconfirmed`, not resolved.
9. Unknown `classification` / `kind`, an absolute or `..` path, and a package component path with no matching component → `201` with aggregated warnings, never `400`; unknown classification stored as `Production`.
10. `ActiveScanCoordinatorTests`: a finding created by active scanning is linked to every active component resolving the package and gets `IsNonProduction` per rule 3.3.3.
11. `dotnet build` and the affected test classes pass; the contract note exists.

**`COMP-02` (classification, SLA, read APIs):**

12. `ProjectComponentEndpointsTests`: `GET …/components` returns counts per component (a shared finding counted in each), filters by status/classification/solution; `Dev` gets `200`, anonymous `401`.
13. `PUT …/components/classification` as `Dev` → `403`; as `Auditor` setting `Test` with a reason → `200`, one `ProjectComponent.ClassificationChanged` row per changed component, `Effective == Test`; without a reason → `400`; with an `Unattributed` id or a foreign id → `400`/`404` and nothing changed; repeating the same call writes no audit row.
14. A rescan suggesting `production` for a component overridden to `Test` keeps `Override == Test`, `Effective == Test`.
15. SLA: a finding used only by `Test` components, KEV or not, has SLA status `Excluded`, is absent from `SlaMetrics` counters and MTTR, and `SlaAlerts` records nothing for it after its would-be deadline (`SlaRecorderTests`, `SlaMetricsTests`).
16. Reclassifying the only component of an excluded finding to `Production` starts a fresh clock at the reclassification time (`DueAt = SlaCountedSince + window`).
16a. `PUT /api/v1/projects/{id}` with `slaIncludesNonProduction: true` (as `Admin`) gives the project's test/dev-only findings normal SLA statuses with clocks starting at the change, counts them in metrics and the health score, and writes `Project.Updated` with the from/to values; turning it off again makes them `Excluded`. As `Auditor` → `403`. Omitting the field leaves the setting unchanged. (`ProjectManagementTests`, `SlaRecorderTests`)
17. A finding linked to one `Test` and one `Production` component is production; one with no links is production.
18. Health score: excluded findings do not change `PostureCalculator` results on the dashboard and the project badge; they still appear in finding lists.
19. Findings filters `componentId`, `solution`, `nonProduction=exclude|only` return the right sets on the project and global endpoints; items carry `components`, `componentCount`, `isNonProduction`; `scope=test` returns findings whose packages are used only by `Test` components.
20. `docs/monorepo-components.md` and `docs/sla-engine.md` updated; OpenAPI lists the new endpoints and fields.

**`CLI-04`:**

21. `PortalIntegrationTests` (or a new `PortalComponentPayloadTests`): a fixture repo with `a.sln` (two `.csproj`, one test) and an Angular workspace (`apps/portal/package.json`, `apps/portal-e2e/package.json`) scanned from the root sends `scanRoot: ""`, four components with the classifications and reasons of rule 3.6.3, `solutions` for both `.csproj`, and `packages[].components[]` for each occurrence.
22. The same fixture scanned from `apps/` sends `scanRoot: "apps"` and repo-relative paths (`apps/portal/package.json`); a `.slnx` at the root is read when scanning `src/` below it.
23. A malformed `.sln` does not fail the scan.
24. Local scan of a sub-folder without `--portal-project` and outside CI resolves the slug from the repository root directory name; a root scan's slug is unchanged.
25. From `cli/`: `dotnet build -c Release` and the affected tests pass; the contract note exists.

**`COMP-03`:**

26. Findings tab: component filter and non-production filter change the request; the tree shows solution → component → findings and loads findings only on component expand; excluded rows show the badge; drawer lists components.
27. Settings → Components: `Auditor`/`Admin` can bulk set and clear a classification with a reason; `Dev` sees it read-only.
28. `npm run typecheck` and `npm run build` pass; `schema.d.ts` regenerated, not hand-edited.

## 11. Out of Scope / Follow-ups

**Decisions taken in this spec (change them in review if wrong):**

* D1. The repository stays the portal project; components live inside it (no sub-projects, no per-component slug). `MONO-COMP`.
* D2. Attribution is computed by the portal from per-component inventory (rule 3.3.1), not sent per finding, so active-scan findings get components too.
* D3. Mixed attribution is production: one production component makes a finding count (rule 3.3.3).
* D4. Excluded → counted starts a fresh SLA clock at `SlaCountedSince` (rule 3.5.3). Alternative rejected: resume from `FirstSeenAt`, which would breach immediately after a mis-tag correction. Gaming risk accepted: only `Auditor`/`Admin` can reclassify and every change is audited.
* D5. Old CLIs cannot move the baseline of a component-tracked project (rule 3.4.8); this is the fix for the sub-folder overwrite before every pipeline upgrades.
* D6. Overrides are keyed by path; a moved or renamed `.csproj` starts unclassified-by-override.

**Answered by Pedro (2026-12-19, decision `MONO-COMP-SLA`):**

* Q1. Test and dev-only findings do not count toward SLA by default, KEV included; a per-repository setting (not per component) brings them back (rules 3.5.1–3.5.4).
* Q2. The health score excludes them too (rule 3.5.6), under the same setting.
* Q3. `Auditor` (and `Admin`) can reclassify components (§5.2).

**Follow-ups (not created here):**

* Per-component owners, SLA tiers or suppressions.
* Declaring classification in the repository's `.tromba` config (read by the CLI, shown as the suggestion source).
* Splitting Angular CLI workspaces per `angular.json` project.
* Following a component across a rename (path history).
* Reachability uploads compare `sourceRevision` to the project's latest baseline commit; with partial scans, components can have different baseline commits. Revisit if uploads start to be refused as stale.
* Remove the legacy full-replace path once supported CLIs all send components.

## 12. As Built

- **`COMP-01` (backend model & ingest):** Built. Added EF migration `AddProjectComponents` (`project_components`, `component_dependencies`, `finding_components`, case-insensitive unique index on `(ProjectId, lower("Path"))`, `Findings.IsNonProduction`/`SlaCountedSince`, `Projects.SlaIncludesNonProduction`, `Scans.ScanRoot`/`ComponentCount`, `sla_checkpoints.Excluded`, `SlaStatus.Excluded`, and §4.6 `Unattributed` data backfill), `ComponentIngestion` + `ScanIngestionService` component-aware full/partial scan coverage & legacy-scan refusal, `ActiveScanCoordinator` component linking and `IsNonProduction` calculation, and `contracts/2026-12-21-monorepo-components-portal.md`.
- **`COMP-02` (backend classification, SLA & read APIs):** Built. Added `GET /api/v1/projects/{id}/components`, audited `PUT /api/v1/projects/{id}/components/classification` (`RequireAuditor`), `GET /api/v1/projects/{id}/findings/{findingId}/components`, component/solution/nonProduction filters & fields on project and global findings, `componentId` + `ComponentCount` on project dependencies, `SlaIncludesNonProduction` on `PUT /api/v1/projects/{id}` and project responses, `SlaStatus.Excluded` (KEV included) in `SlaRecorder`/`FindingSla`/`SlaMetrics`/`SlaMetricsEndpoint` (`excludedNonProduction`), fresh clock at `SlaCountedSince`, non-production health score exclusion in dashboard & badges, and `docs/monorepo-components.md` + `docs/sla-engine.md`.
- **`CLI-04` (CLI component discovery & upload):** Built. Added `TestProjectDetector` `-e2e`/`.e2e`/`_e2e` heuristics, `ComponentDiscovery` (repo-relative `scanRoot`, `.sln`/XXE-safe `.slnx` ancestor+subtree discovery skipping malformed files, npm/pnpm/yarn workspace member attribution and `workspaceRoot`, rule 3.6.3 suggested classifications), `PortalContext` git-root local slug fallback (`"repository directory name"`), `PortalClient` `scanRoot`/`components[]`/`packages[].components[]` upload payload and derived package-level `isDev`/`isTestProject`, `cli/docs/configuration.md` portal docs, `contracts/2026-12-21-monorepo-components-cli.md`, and `PortalComponentPayloadTests`.
- **`ING-04` (legacy scans and missing ecosystems):** Built. Rule 3.4.8 changed after an npm-only legacy scan resolved every NuGet finding of a project (`MONO-COMP-ECO`); contract note `contracts/2026-12-22-legacy-scan-missing-ecosystem-portal.md`.
- **`COMP-03` (frontend UI):** Built. Regenerated `frontend/src/api/schema.d.ts` from `COMP-02` OpenAPI; added `ComponentPrimitives.tsx` (classification badges, finding chips, solution grouping, searchable solution-grouped `ComponentMultiSelect`), **List | By component** toggle (`view=list|tree`) and `ProjectFindingsComponentTree.tsx` (lazy per-component findings load on expand), non-production filter & Components column in `ProjectFindingsTable.tsx`, uncapped **Components** list & SLA exclusion/inclusion note in `FindingDrawer.tsx`, `SlaStatus.Excluded` badge in `SlaIndicator.tsx`, non-production exclusion footnote in `SlaPage.tsx`, component filter in `ProjectDependenciesTab.tsx`, Settings **SLA for test and dev-only components** switch (`Admin` only) & **Components** bulk classification card (`Auditor`/`Admin`, read-only for `Dev`) in `ProjectComponentsSettingsCard.tsx`, and the Portal UI section in `docs/monorepo-components.md`.
- **`COMP-04` (Components tab):** Built. `GET …/components` also returns `groups` (path, component count, distinct open findings; an empty path means neither solution nor workspace). `ProjectComponentsTab.tsx` and `ClassifyComponentsDialog.tsx` replace the Settings card, which keeps only the SLA switch; the Findings tree uses the same group totals. The project page keeps its tab in the URL, so tabs can be linked and the back button works.
