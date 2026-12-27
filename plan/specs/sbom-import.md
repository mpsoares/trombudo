# SBOM Import (`SBOM-01`..`SBOM-04`)

Status: built
Scope: `[backend]` (`SBOM-01`, `SBOM-03`, `SBOM-04`) `[frontend]` (`SBOM-02`)
Depends on: decision `SBOM-IMPORT` in `plan/DECISIONS.md`; `ING-02` (built). `SBOM-02` and `SBOM-03` after `SBOM-01`; `SBOM-04` after `SBOM-03` and `PH-01` (`plan/specs/package-health.md`). Interaction with `COMP-01` is defined either way it lands (rule 3.6).
Locks: `SBOM-01`: `migrations`, `portal-contract` (one enum value on `POST /api/v1/scans`, rule 3.7), `openapi-client`. `SBOM-02`: `openapi-client` only if `SBOM-01` did not regenerate, `route:/projects`, `route:/admin`. `SBOM-03`: none (no migration, no API change; reserved lock key `728391052`). `SBOM-04`: `migrations`, `openapi-client`
Contract impact: yes, small: `POST /api/v1/scans` request field `source` gains the value `SbomImport` in the OpenAPI enum, which a client may not set (rule 3.7). Note `contracts/YYYY-MM-DD-sbom-import-portal.md`. The two new import endpoints are **not** CLI-facing and are not added to `contracts/README.md`. `GET /api/v1/policy`, the reachability upload and `cli/schemas/*.json` are unchanged.

**Baseline (2026-12-21, `main` at `f9d779a`):**

* **Ingest.** `ScanIngestionService.IngestAsync` (`backend/src/Modules/Ingestion/Services/ScanIngestionService.cs`) takes a `CreateScanRequest` (packages + findings). On a protected branch with a newer `scannedAt` it replaces `ProjectDependencies` and reconciles `Findings`: every finding the request does not list is **resolved** unless the assessment is incomplete (`holdUnlisted`). Only `POST /api/v1/scans` (`RequirePipeline`) calls it. Projects are created explicitly (`ING-02`, `plan/specs/explicit-project-creation.md`).
* **Findings without the CLI already exist.** `ActiveScanCoordinator` (`backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs`, job `ActiveScan`, lock `728391045`) matches every active project's `ProjectDependencies` against OSV (+ KEV, EPSS) and **opens** vulnerability findings. It never resolves one. `HttpVulnerabilityFeedClient.MapOsvEcosystem` already maps `nuget`, `npm`, `pypi`, `maven`, `go`, `cargo`. `FeedSyncService.LoadAsync` caches advisories per package.
* **License findings** (`FindingType.License`) come only from the CLI, which evaluates the synced policy on the runner. The portal has no evaluator that writes them (`LicensePolicySimulationEndpoint` is read-only).
* **Ecosystems.** The CLI resolves only NuGet and npm (`cli/src/Tromba.Core/Inventory/`). Python, Java, Go and Rust repositories cannot reach the portal today.
* **SBOM export exists, import does not.** `ComplianceReportEndpoints.ExportProjectSbomAsync` writes CycloneDX 1.5 JSON and SPDX 2.3 JSON. Nothing reads either format.
* **Project creation.** `POST /api/v1/projects` (`RequireAdmin`) and the admin console `ProjectFormModal` (`frontend/src/features/projects/ProjectFormModal.tsx`, opened from `AdminProjectsSection.tsx`).
* **Scans.** `Scans.Source` is `varchar(32)` with string conversion of `ScanSource { CI, ActiveScan }`; `ScanRequestReader` maps an unknown `source` to `CI` with a warning. `ProjectScansTab.tsx` shows `scan.source` as a badge.
* **Jobs.** `PortalJobs` (`backend/src/TrombaPortal.Api/PortalJobs.cs`) runs manual jobs from a bounded channel; `IReportGenerationNotifier` is the existing pattern for an Ingestion endpoint waking a job.

## 1. Objective

Today a project's inventory can only come from the Tromba CLI, which supports NuGet and npm and must run in the repository. Teams that already produce a CycloneDX or SPDX SBOM (syft, cdxgen, Trivy, `dotnet CycloneDX`, Maven/Gradle plugins), or whose stack the CLI does not support, cannot use the portal. This task adds **SBOM import**: an Admin creates a project and uploads an SBOM in the portal, or a pipeline uploads one with an API key (optionally creating the project, same rules as `ING-02`). The SBOM becomes the project's baseline inventory exactly like a CLI scan of a protected branch. Vulnerability findings come from the portal's existing `ActiveScan` match, woken right after the import. The import is an inventory source, not a second scanner: it never creates findings itself and never asserts that an unlisted finding is fixed unless its package version left the inventory. License findings for import-fed projects come from a portal license evaluation job (`SBOM-03`) that applies the license policy the CLI would sync, and missing licenses of `nuget`/`npm` packages are filled from the registry metadata `PH-01` already fetches (`SBOM-04`).

## 2. Scope

* **Allowed (`SBOM-01`):** `backend/src/Modules/Ingestion/**` (new `Sbom/` folder: parsers, `PackageUrl`, `SbomImportService`; new `SbomImportEndpoints`; `ScanIngestionService` gains the inventory-only findings mode; contracts), `backend/src/TrombaPortal.Infrastructure/Entities/Enums.cs` (`ScanSource.SbomImport`), `Entities/Scan.cs` + one EF migration, `backend/src/TrombaPortal.Api/PortalJobs.cs` (implement the wake interface, carry a trigger), `backend/src/TrombaPortal.Infrastructure/Observability/TrombaTelemetry.cs` (bounded trigger and outcome values), `appsettings*.json` (new section), `backend/tests/**`, `frontend/src/api/schema.d.ts` (regenerated, never hand-edited), `docs/sbom-import.md` (new), `docs/README.md`, `docs/project-creation.md`, `docs/scan-upload.md`, `plan/ARCHITECTURE.md`, the contract note, its `plan/TODO.md` row and locks.
* **Allowed (`SBOM-03`):** `backend/src/Modules/Scanning/**` (new `Services/LicenseEvaluation/`: `LicenseExpressionEvaluator`, `LicenseEvaluationCoordinator`; registration), `backend/src/TrombaPortal.Api/PortalJobs.cs` (schedule, manual allow-list, wake), `backend/src/Modules/Governance/Endpoints/LicensePolicyEndpoints.cs` and `SuppressionEndpoints.cs` (call the wake interface after a successful change only), `appsettings*.json`, `backend/tests/**`, `docs/sbom-import.md`, `docs/background-jobs.md`, `plan/specs/background-jobs.md` (job row; the key is already reserved), `plan/ARCHITECTURE.md`, its row.
* **Allowed (`SBOM-04`):** the `PH-01` registry client and `PackageHealthSyncService` (capture the license from the payload they already download), `ScanIngestionService.UpsertPackagesAsync` (rule 3.10.4), `IngestionReadEndpoints` dependency DTO (effective license and source), one EF migration, `frontend/src/api/schema.d.ts` (regenerated) and the Dependencies tab source label, `backend/tests/**`, `docs/sbom-import.md`, `docs/package-health.md`, its row.
* **Allowed (`SBOM-02`):** `frontend/src/features/projects/**` (import modal, Scans tab), `frontend/src/features/admin/AdminProjectsSection.tsx`, `ProjectFormModal.tsx`, shared components only if reused unchanged, `docs/sbom-import.md` (UI section), its row and locks.
* **Forbidden:** `cli/**`; the `POST /api/v1/scans` decision table from `ING-02`; `ActiveScanCoordinator` matching logic (it is only woken); writing findings from SBOM content; storing the uploaded file; any outbound fetch of anything an SBOM references (`externalReferences`, URLs, license texts).
* **Non-goals:** XML SBOMs; SPDX 3.0 / tag-value; CycloneDX VEX/`vulnerabilities[]` import; portal license evaluation for projects whose baseline came from the CLI (the CLI stays the evaluator there); license tiers (`fail_on`) and repo-local allow rules, which exist only in a repository's `.tromba` config; license lookups for ecosystems other than `nuget` and `npm`; monorepo components from an SBOM; SBOM retention or re-download of the original file; Dependency-Track-style multi-version projects.

## 3. Rules

### 3.1 Accepted formats and detection

1. Format is detected from content, never from file name or part `Content-Type`:
   * **CycloneDX JSON**: root object with `bomFormat == "CycloneDX"` and `specVersion` in `1.4`, `1.5`, `1.6`.
   * **SPDX JSON**: root object with `spdxVersion` in `SPDX-2.2`, `SPDX-2.3`.
   * Anything else (XML, tag-value, SPDX 3, CycloneDX < 1.4, not JSON) → `400` `code: "sbom_unsupported_format"` with `detail` naming what was found (`"CycloneDX 1.3"`, `"not JSON"`, …).
2. Limits (`SbomImportOptions`, section `SbomImport`): `MaxFileBytes` default `26214400` (25 MiB) → `413` `code: "sbom_too_large"`; `MaxComponents` default `50000` (after flattening, before filtering) → `400` `code: "sbom_too_many_components"`. JSON is parsed with `JsonDocument` (`MaxDepth = 128`); a parse error → `400` `code: "sbom_invalid"` with the reader's line/position.
3. The whole file is read into memory once (bounded by rule 2), hashed (SHA-256 of the exact bytes) and parsed. It is never written to disk or the database.

### 3.2 Mapping a component to a package

1. Only entries with a **package URL** (`purl`) are imported. CycloneDX: `components[]`, flattened recursively through nested `components[]`, excluding `metadata.component` (the subject). SPDX: `packages[]` with an `externalRefs[]` entry `referenceType == "purl"` (category `PACKAGE-MANAGER` or `PACKAGE_MANAGER`), excluding packages that are the target of `DESCRIBES` from the document.
2. A new internal `PackageUrl.TryParse` (no new NuGet dependency) reads `pkg:<type>/<namespace>/<name>@<version>`, percent-decodes each part, ignores qualifiers and subpath. Unit tests cover the purl spec's examples for the six types below.
3. Supported types and the portal key (`PackageKey.Normalize` applies on top: ecosystem lower-cased, name and version trimmed):

   | purl type | `Ecosystem` | `Name` | `Version` |
   | :--- | :--- | :--- | :--- |
   | `nuget` | `nuget` | name; if a `Packages` row with ecosystem `nuget` and the same name ignoring case exists, its spelling is reused | as given |
   | `npm` | `npm` | `@namespace/name` when namespace present, else `name` | as given |
   | `pypi` | `pypi` | PEP 503 normalized (lower-case, runs of `-`, `_`, `.` → `-`) | as given |
   | `maven` | `maven` | `namespace:name` (OSV Maven form) | as given |
   | `golang` | `go` | `namespace/name` (full module path) | as given; the implementer checks OSV's Go version form with one live query and normalizes (strip or keep the leading `v`) in `PackageUrl`, with a test |
   | `cargo` | `cargo` | name | as given |

4. Skipped, counted per reason and reported in `warnings[]` (one line per reason with up to 5 examples): no purl; unparseable purl; unsupported type (`gem`, `composer`, `deb`, `apk`, `oci`, `github`, `generic`, …: listed by type with counts); missing version; field longer than the ingest limits (`Ecosystem` 50, `Name` 300, `Version` 150). An SBOM with **zero** importable packages → `422` `code: "sbom_empty"`, nothing written (a bad file must never wipe an inventory).
5. Duplicates collapse by `PackageKey` (the existing `DeduplicatePackages`).
6. **Directness.** CycloneDX: the entry of `dependencies[]` whose `ref` is `metadata.component.bom-ref`; its `dependsOn` refs are direct, everything else transitive. SPDX: packages related to the described package by `DEPENDS_ON` (or `DEPENDENCY_OF` the other way, or `CONTAINS` when there is no `DEPENDS_ON` at all) are direct. When the graph or the subject is absent, every package is **direct** (`IsTransitive = false`) and the warning `"The SBOM has no dependency graph for its subject; all packages are shown as direct."` is added. Direct is the conservative reading (it never hides a package from upgrade guidance).
7. **Scope.** CycloneDX `scope == "excluded"` → `IsDev = true`; `required`, `optional` or absent → `IsDev = null` (unknown). SPDX → `IsDev = null`. `IsTestProject = false`, `Excluded = false`.
8. **License** (stored on the dependency row as `License`, `LicenseSource = "sbom"`):
   * CycloneDX (`SBOM-05`): when at least one entry with an expression, ID or name is marked `acknowledgement: concluded`, only the concluded entries count. A concluded `license.name` is therefore unknown, even beside a declared ID.
   * CycloneDX, for the entries that count: one `expression` → it; else the `license.id` values, one → it, several → joined `" AND "` in document order (the conservative reading); a `license.name` without `id` is not SPDX → `License = null`, counted in the warning `"<n> package(s) declare a license that is not an SPDX ID; shown as unknown."`
   * SPDX: `licenseConcluded`, else `licenseDeclared`; `NOASSERTION` or `NONE` → `null`; `LicenseRef-*` kept as given.
   * Longer than 200 characters (the `License` column) → `null`, counted.
   No `Obligations`, `Curation`, license or notice text are ever set from an SBOM.
9. **Hashes.** CycloneDX `hashes[]` and SPDX `checksums[]` with algorithm `SHA-512`, `SHA-384`, `SHA-256`, `SHA-1` (SPDX spells `SHA256` etc.; normalize) → `PackageHashInput`. Others ignored silently.
10. CycloneDX `vulnerabilities[]`, `services[]`, `compositions[]`, `annotations` and SPDX `snippets`/`files` are ignored. A non-empty CycloneDX `vulnerabilities[]` adds the warning `"The SBOM's vulnerabilities section was ignored; findings come from the portal's own vulnerability match."`

### 3.3 Provenance

1. `Scan.Source = SbomImport` for every import. `Scan.CommitSha`: the caller's `commitSha` when given (≤ 64 chars), else `sbom-<first 12 hex of the file SHA-256>`.
2. `scannedAt` = the caller's `scannedAt` if given and not in the future (same clamp as ingest), else server `now`. The SBOM's own timestamp (`metadata.timestamp`, `creationInfo.created`) is **not** used: an older document timestamp would make a fresh import a "late upload" that does not move the baseline. It is recorded in the audit details.
3. New `Scans` columns (§4) record format, spec version, SHA-256, sanitized file name and generator. Generator: CycloneDX `metadata.tools` (1.4 array or 1.5+ `tools.components[]`): first entry as `"<name> <version>"`; SPDX: first `creationInfo.creators` entry starting `Tool:` with the prefix removed. Truncated to 200 chars.
4. File name: the multipart file name's last path segment, control characters removed, truncated to 255; `null` when absent.

### 3.4 What an import does to the baseline and findings

The import builds a `CreateScanRequest` (`Packages` from §3.2, `Findings = []`, no assessment, no local suppressions) and calls `ScanIngestionService.IngestAsync` with a new parameter `FindingsMode.InventoryOnly` (the CLI path keeps `FindingsMode.Reported`, today's behaviour). Everything else (project lookup, protected branches and the high-water mark `A4`, inventory replacement, package catalog upsert, `SlaRecorder.SaveAsync`) is the existing code path.

In `InventoryOnly` mode, when the scan moves the baseline:

1. No finding is created or reopened by the import.
2. A non-resolved finding (any type) whose `PackageId` is **not** in the new inventory becomes `Resolved` (`IsUnconfirmed = false`), counted in `summary.resolvedFindings`. That package version is no longer in the project; the CLI path would resolve it the same way.
3. A finding whose package is still in the inventory keeps its status, severity, `FixedVersion`, EPSS, KEV, suppression and `LastSeenAt`. Its reachability goes through `ReachabilityRollup.KeepOrClear(finding, commitSha)`: kept only when the import's `commitSha` equals the verdict's revision (`B1`), so a CLI verdict for another commit does not survive an import.
4. License findings on packages still present are left to `SBOM-03`: the import does not touch them, and the next `LicenseEvaluation` run (queued by rule 3.4.6) reconciles them, including any the CLI wrote before the project switched to imports.
5. When the scan does not move the baseline (unprotected branch, or older than the baseline), it is recorded with its summary only, exactly as ingest does today, including the existing warnings.
6. After the transaction commits and **only** when the baseline moved, the import calls `IActiveScanNotifier.Requested()` (and, once `SBOM-03` is built, `ILicenseEvaluationNotifier.Requested()`, same mechanism, trigger `SbomImport`) (new interface in `Ingestion`, implemented by `PortalJobs`, like `IReportGenerationNotifier`). `PortalJobs` writes the `ActiveScan` job to its manual channel with trigger `SbomImport` (the channel carries the trigger; `Manual` stays the trigger for the admin run endpoint). If `BackgroundJobs:ActiveScan:Enabled` is `false` or the channel is full, nothing is queued and the response says so (rule 3.5.4). The run covers all projects; `FeedSyncService`'s per-package cache keeps the cost to the newly seen packages.
7. A full `ActiveScan` already running when the import commits may have passed this project; the import's queued run catches it afterwards. If `JobRunner` skips the queued run because the lock is held by a scheduled run, the next scheduled run (`6h`) covers it. The response never promises a time.

### 3.5 Responses

1. `201` `SbomImportResponse(Guid ScanId, Guid ProjectId, string ProjectSlug, bool ProjectCreated, string Branch, string CommitSha, DateTimeOffset ScannedAt, bool BaselineMoved, SbomImportFormatInfo Format, SbomImportCounts Counts, int ResolvedFindings, bool VulnerabilityMatchQueued, IReadOnlyList<string> Warnings)`.
2. `SbomImportFormatInfo(string Format, string SpecVersion, string Sha256, string? FileName, string? Generator)`; `Format` is `CycloneDX` or `SPDX`.
3. `SbomImportCounts(int Components, int Imported, int Direct, int Transitive, int Duplicates, IReadOnlyDictionary<string,int> Skipped)`; `Skipped` keys: `noPurl`, `invalidPurl`, `unsupportedType:<type>`, `noVersion`, `tooLong`.
4. `VulnerabilityMatchQueued` is `true` only when rule 3.4.6 queued a run. When `false` and the baseline moved, `warnings[]` gets `"The vulnerability match was not queued (ActiveScan disabled or busy); findings appear after the next scheduled ActiveScan run."`
5. Errors are `ProblemDetails` with extension `code`: `sbom_unsupported_format`, `sbom_invalid`, `sbom_too_large`, `sbom_too_many_components`, `sbom_empty` (all before any write), `project_not_found` (rule 3.8.3), `component_tracked_project` (rule 3.6), validation `400` for form fields.

### 3.6 Monorepo components (`COMP-01`)

1. Before `COMP-01`: nothing extra.
2. After `COMP-01`: an import is a legacy scan (no `components`). On a project whose only active component is `Unattributed` (or none), it behaves as `monorepo-components.md` rule 3.4.8 first half (full replace, `Unattributed` kept in sync). On a project with any other active component it is refused **before** writing: `409` `code: "component_tracked_project"`, `detail: "This project is tracked by component from Tromba CLI scans. An SBOM import would not move its baseline; import into a separate project or remove the components first."` (Recording a scan that cannot move the baseline would be noise.) Whichever of `SBOM-01`/`COMP-01` lands second implements this rule and its test.

### 3.7 `POST /api/v1/scans` and the new source

`ScanSource.SbomImport` appears in the OpenAPI enum of `CreateScanRequest.source`. A client that sends `source: "SbomImport"` is read as `CI` with the warning `"source 'SbomImport' is set only by the portal's SBOM import; read as CI."` (in `ScanRequestReader`, next to the existing tolerant read). Old CLIs never send it; the CLI's own model is unchanged.

### 3.8 Who may import

1. **Portal user, existing project:** `POST /api/v1/projects/{id}/sbom-imports`, `RequireAdmin` (project management and baseline replacement are Admin actions, `ARCHITECTURE.md` §4). Archived project → `409` `title: "Project archived"`.
2. **Create and import in the portal:** two calls from the UI: `POST /api/v1/projects` (unchanged) then the import. If the import fails, the project stays (empty) and the UI says so with a retry; no atomic create-and-import endpoint for users.
3. **Pipeline:** `POST /api/v1/sbom-imports`, `RequirePipeline`. Project resolution reuses the `ING-02` decision table verbatim (`projectSlug`, `createProject`; scoped key never creates → `403`; unknown slug without `createProject: true` → `404 project_not_found` with the same `detail`). `Ingestion:ImplicitProjectCreation` does **not** apply: an absent `createProject` is `false` here (new endpoint, no legacy clients). A project created here writes `Project.Created` with `Source: "sbom-import"`.

### 3.9 License evaluation (`SBOM-03`)

1. **Which projects.** Only active (not archived) projects whose current baseline scan (`Projects.BaselineScanId`) has `Source == SbomImport`. A project whose baseline is a CLI scan is never touched: the CLI remains its evaluator. When a project's baseline moves from an import back to a CLI scan, the CLI scan's reconciliation (`FindingsMode.Reported`) owns its license findings again from that scan on.
2. **Effective license of a dependency:** `ProjectDependency.License`, else (after `SBOM-04`) `Package.License`. Null or an unknown marker (`NOASSERTION`, `NONE`, `UNKNOWN`, empty) → no finding. The portal has no tier policy (`fail_on` is repo-local), so an unknown license is never a violation here; it stays visible as unknown in the license views.
3. **Effective policy per project:** the same merge as `GET /api/v1/policy` (`PolicySyncEndpoints`): global `LicensePolicies` plus the project's, the project rule winning for the same SPDX ID compared case-insensitively. The evaluator reads `LicensePolicies` directly (shared `TrombaDbContext`), like the policy simulation does; it does not call the HTTP endpoint.
4. **Expression semantics,** reimplemented in the backend to match the CLI's `LicensePolicy` (`cli/src/Tromba.Core/Engine/Licenses.cs`; read for reference only, never referenced, `MONO-01`):
   * Canonical id: trimmed, upper-cased; a trailing `+` becomes `-OR-LATER`; a deprecated bare `GPL-`/`LGPL-`/`AGPL-n.n` becomes `-ONLY`; a ` WITH <exception>` suffix is kept (exception upper-cased).
   * Deny set = canonical ids of `Denied` rules; allow set = canonical ids of `Approved` rules.
   * Leaf: violates when the full canonical leaf is denied, or it has a `WITH` part, the full leaf is not allowed, and its base id is denied. The matched leaf (as written) is the finding's `ExternalId`.
   * `OR` complies when any branch complies; when none does, the first branch's violation is used. `AND` violates on the first violating branch. Outer parentheses are stripped; nesting deeper than 64 is treated as unknown (no finding).
   * Test vectors: the evaluator's unit tests copy the CLI's deny/allow cases from `cli/tests` (as data) so both sides agree.
5. **Findings written,** keyed `(ProjectId, PackageId, ExternalId)` like every finding:
   * Denied violation → `Type = License`, `Severity = High`, `ExternalId` = matched leaf (CLI rule `deny-license`).
   * Not denied, and the whole effective license (trimmed, case-insensitive) equals the SPDX ID of a `ReviewRequired` rule → `Type = License`, `Severity = Medium`, `ExternalId` = that ID (the CLI's ReviewRequired surfacing).
   * Suppression: an approved, unexpired `License` suppression for that ID that leaves the whole license passing (both of two denied licenses that apply need one), or a `Package` suppression matching the package (name or `ecosystem:name`, optional `@version`, `SuppressionRuleEvaluator.ParsePackageTarget`), in the project's or global scope → `Status = Suppressed`; the suppression ending → `Open` on the next run.
6. **Reconciliation** per evaluated project, one transaction per project: a new violation creates an `Open` (or `Suppressed`) finding with `FirstSeenAt = LastSeenAt = now`; an existing one updates `Severity`, `LastSeenAt` and reopens a `Resolved` one; a non-resolved `License` finding with no current violation becomes `Resolved`. Vulnerability findings are never touched. `SlaRecorder.SaveAsync` runs before commit, as ingest does. A project whose evaluation throws is logged and skipped; the run continues and ends `Failed` only if every project failed.
7. **Alerts:** a new `High` license finding enqueues nothing (the CLI path does not alert on license findings either). Information for SLA follows the existing SLA policy by type and severity, unchanged.
8. **When it runs:** job `LicenseEvaluation` (§6): scheduled, on manual run, after an import that moved a baseline (rule 3.4.6), and after any successful `POST`/`PUT`/`DELETE /api/v1/license-policies…` or successful `POST /api/v1/suppressions` (direct create), `POST …/{id}/review`, `PUT` or `DELETE /api/v1/suppressions/{id}` (`ILicenseEvaluationNotifier.Requested()` from Governance, after commit; a full channel is ignored, the schedule catches up).

### 3.10 License fill-in from registries (`SBOM-04`)

1. Runs inside `PH-01`'s `PackageHealthSync`: from the metadata it already downloads for a `(ecosystem, name, version)`, take the license: nuget.org registration leaf `catalogEntry.licenseExpression` (ignore `licenseUrl`-only packages); npm packument `versions[v].license` when it is a string (legacy object/array forms → none). No extra HTTP request, no new source.
2. Write `Packages.License` and `Packages.LicenseSource = 'registry'` only when `Packages.License` is missing: null, or `UNKNOWN`, `NOASSERTION` or `NONE`, which is what the CLI sends when it finds none (`LIC-01`). Never overwrite a license that came from a CLI or an SBOM.
3. Applies to every `nuget`/`npm` package `PH-01` checks, not only imported ones: a CLI dependency already has its own `ProjectDependency.License`, which wins (rule 3.9.2), so this only fills gaps.
4. Ingest's package upsert (`UpsertPackagesAsync`) sets `LicenseSource = NULL` whenever it writes a non-null license, so a later CLI or SBOM license replaces a registry one and the source stays truthful.
5. Read model: the project dependencies DTO (`ProjectDependencyItem`) gains `EffectiveLicense` (`License ?? Package.License`) and `EffectiveLicenseSource` (`LicenseSource` of the dependency, `"registry"` when the package row supplied it). The Dependencies tab shows a "from registry" marker next to such a license. Existing `License` field unchanged.
6. When `PackageHealth` is disabled (global off), no fill-in happens; licenses already filled stay.

## 4. Data Model (claim `migrations`)

EF migration `AddScanSbomImport`, `Scans` only, all nullable, no backfill, no index:

| Column | Type | Note |
| :--- | :--- | :--- |
| `ImportFormat` | `varchar(16)` null | `CycloneDX` \| `SPDX`; null for CLI and active scans |
| `ImportSpecVersion` | `varchar(16)` null | `1.6`, `SPDX-2.3`, … |
| `ImportSha256` | `char(64)` null | lower-case hex of the uploaded bytes |
| `ImportFileName` | `varchar(255)` null | rule 3.3.4 |
| `ImportGenerator` | `varchar(200)` null | rule 3.3.3 |

`ScanSource.SbomImport = 2` needs no migration (`Source` is `varchar(32)` with string conversion). `Down` drops the five columns.

`SBOM-03`: no schema change.

`SBOM-04`: EF migration `AddPackageLicenseSource`: `packages."LicenseSource" varchar(16) null` (`registry` or null). No backfill. `Down` drops it.

## 5. Endpoints

Both read the form by hand (`HttpRequest.ReadFormAsync` with `FormOptions.MultipartBodyLengthLimit = MaxFileBytes + 64 KiB`), like `/api/v1/scans` reads its body, so no implicit antiforgery or binding applies; declare `.Accepts<…>("multipart/form-data")`, `.DisableAntiforgery()` only if the framework adds it anyway (the cookie session is already protected by the existing Origin check, `docs/local-auth.md`). Exactly one `file` part; another count → `400`.

* `POST /api/v1/projects/{id:guid}/sbom-imports` (`RequireAdmin`). Form: `file` (required); `branch` (optional, default the project's `DefaultBranch`, ≤ 200); `commitSha` (optional, ≤ 64); `scannedAt` (optional ISO 8601). Responses: `201 SbomImportResponse`; `400`, `404` (project), `409` (archived, `component_tracked_project`), `413`, `422`.
* `POST /api/v1/sbom-imports` (`RequirePipeline`). Form: `file`, `projectSlug` (required, ≤ 150), `branch` (required), `commitSha` (required), `scannedAt` (optional), `createProject` (optional bool, default `false`), `projectName`, `defaultBranch`, `repositoryUrl` (optional, seed a new project only, same limits and rules as ingest). Responses: `201`; `400`, `403`, `404 project_not_found`, `409` (archived, `component_tracked_project`, duplicate project after one retry as ingest), `413`, `422`.
* `GET /api/v1/projects/{id}/scans` (unchanged route): `ScanListItem` gains `ScanImportInfo? Import` (`Format`, `SpecVersion`, `Sha256`, `FileName`, `Generator`), null for non-imports.

Not idempotent: the same file twice creates two scans; the second resolves nothing new and changes nothing in the inventory.

## 6. Background Jobs

`SBOM-01`: no new job and no new lock key. `ActiveScan` gains trigger value `SbomImport` (`job_runs.Trigger`, telemetry bounded set in `TrombaTelemetry`), queued by rule 3.4.6. Update `plan/specs/background-jobs.md` §3 (the `ActiveScan` row: "also queued after an SBOM import that moved a baseline").

`SBOM-03`: new job `LicenseEvaluation` in `PortalJobs`, advisory lock key **`728391052`** (reserved in the registry by this spec, so it cannot collide with `PH-01` taking `728391051`). Config `BackgroundJobs:LicenseEvaluation:` `Enabled` (`true`), `IntervalHours` (`6`), `RunOnStartup` (`false`), `ProjectBatchSize` (`50`). Manual run: yes (added to the allow-list). Triggers `Scheduled`, `Manual`, `SbomImport`, `PolicyChange` (bounded telemetry set). `job_runs.ItemsProcessed` = projects evaluated. No outbound HTTP, so the whole per-project evaluation may run inside its transaction.

`SBOM-04`: no new job; extends `PackageHealthSync` (rule 3.10.1).

## 7. UI (`SBOM-02`)

* **Create project with an SBOM** (`/admin/projects`, Admin): `ProjectFormModal` in create mode gets an optional **Initial SBOM** file field (`.json`) with the hint "CycloneDX 1.4–1.6 or SPDX 2.2–2.3 JSON". Submit creates the project, then imports into its default branch. Import failure: the modal closes the create step as done and shows the error inline with **Retry import** and **Skip** (project exists).
* **Import SBOM** (project page, Scans tab, Admin only): button opens `SbomImportModal`: file, branch (select from the project's protected branches, default `DefaultBranch`; free text allowed, with the note "Only a protected branch updates the inventory"), optional commit. When the project's latest baseline scan has `source == "CI"`, a confirmation states: "This replaces the inventory last reported by the Tromba CLI. CLI-only data (license evidence, curation, reachability for other commits) is dropped for this baseline; vulnerability findings are re-matched by the portal and license findings are not re-evaluated."
* **Result**: summary of `Counts` (imported, direct/transitive, skipped by reason), `ResolvedFindings`, warnings list, and "Vulnerability match queued" or the rule 3.5.4 text. Link to the Dependencies tab.
* **Scans tab**: source badge `SBOM import` for `SbomImport`; tooltip/expand with format, spec version, generator, file name and the first 12 hex of the SHA-256.
* States: upload in progress (button disabled while its own request runs), `413`/`4xx` mapped to their `detail`; `Dev`/`Auditor` see no import controls.
* `schema.d.ts` regenerated per `plan/specs/openapi-client-regeneration.md` if `SBOM-01` did not.

## 8. Audit, Security & Observability

* `SBOM-03` writes no audit rows (system re-evaluation, like `ActiveScan`); a run's counts (`created`, `reopened`, `resolved`, `suppressed`) go to its `job_runs` summary and an `Information` log per run. `SBOM-04` writes none either.

* Audit `Scan.SbomImported` (entity `Scan`/`<id>`), actor = user name or `apikey:<name>`, details `{ ProjectSlug, Branch, CommitSha, BaselineMoved, Format, SpecVersion, Sha256, FileName, Generator, DocumentTimestamp, Components, Imported, Skipped, ResolvedFindings, ApiKeyId? }`. Written in the ingest transaction, so a failed import writes none. `Project.Created` with `Source: "sbom-import"` for rule 3.8.3.
* The file is untrusted input: content-detected format only, bounded size and component count, `JsonDocument` depth limit, no XML parser, no URL or reference is ever fetched, nothing from the file is rendered as HTML (generator and file name are text in the UI).
* No file content is logged. Logs (`Information`): `SBOM import {ScanId} for {Slug}: {Format} {SpecVersion}, {Imported}/{Components} imported, baseline moved {BaselineMoved}`; parse failures at `Information` with the `code` only.
* Metrics: reuse `RecordIngestDuration` / `RecordIngestFailure` with new bounded values `sbom_unsupported_format`, `sbom_invalid`, `sbom_too_large`, `sbom_empty` and an `ingest_kind` tag `cli|sbom` (bounded).

## 9. Docs to Update

* `SBOM-01`: new `docs/sbom-import.md` (when to use it vs the CLI; formats and limits; purl type table and what is skipped; directness and license reading; what happens to findings: vulnerability match by `ActiveScan`, resolution only for packages that left, no license findings; reachability cleared for other commits; pipeline `curl` example with a project-scoped key and with `createProject`; component-tracked projects), row in `docs/README.md`; a "From an SBOM" section in `docs/project-creation.md`; one line in `docs/scan-upload.md` pointing to it; `plan/ARCHITECTURE.md` §1 diagram line and §3 "Added after Phase 0" (`Scans` import columns, `ScanSource.SbomImport`); `plan/specs/background-jobs.md` §3 `ActiveScan` row; contract note `contracts/YYYY-MM-DD-sbom-import-portal.md` (rule 3.7, compatibility: no CLI change needed; old portals ignore nothing because the CLI never sends the value).
* `SBOM-03`: `docs/sbom-import.md` "License findings" section (which projects, expression rules, ReviewRequired, no tier policy, when it re-runs); `docs/background-jobs.md` job row; `docs/license-compliance.md` one paragraph on who evaluates (CLI vs portal); `plan/specs/background-jobs.md` §3 job row; `plan/ARCHITECTURE.md` (Scanning writes `License` findings for import-fed projects; read of `LicensePolicies`/`Suppressions` documented as a cross-module read like the policy simulation).
* `SBOM-04`: `docs/package-health.md` and `docs/sbom-import.md` (license fill-in, `registry` source); `plan/ARCHITECTURE.md` `Packages.LicenseSource`.
* `SBOM-02`: UI section in `docs/sbom-import.md`; `docs/admin-console.md` one line under "Repositories & Projects".

## 10. Acceptance Criteria

**`SBOM-01` (backend):**

1. `PackageUrlTests` (unit): the six supported types parse to the rule 3.2.3 keys, including scoped npm, Maven `group:artifact`, Go module path, PyPI normalization and percent-encoding; unsupported or malformed purls return `false`.
2. `SbomParserTests` (unit), fixtures under `backend/tests/.../Fixtures/sbom/` (small hand-written files plus one real syft CycloneDX 1.5 and one real SPDX 2.3 output): detection (rule 3.1.1, including CycloneDX 1.3 and XML refused), nested component flattening, subject excluded, directness with and without a graph, scope mapping, license reading (expression, several ids → `AND`, name-only → null, `NOASSERTION` → null), hashes, skip counters.
3. `SbomImportTests` (integration): Admin import into an existing project's default branch → `201`, `BaselineMoved == true`, `ProjectDependencies` equals the imported packages with directness, license (`LicenseSource == "sbom"`) and hashes; `Scans` row has `Source == SbomImport` and the five import columns; one `Scan.SbomImported` audit row.
4. Inventory-only reconciliation: a project with open findings on packages A@1 and B@1 imports an SBOM with A@1 and B@2 → the B@1 finding is `Resolved`, the A@1 finding keeps status, severity and suppression; no finding is created by the import; `ResolvedFindings == 1`.
5. Reachability: a retained finding with a verdict for revision X keeps it when the import's `commitSha == X` and loses it otherwise.
6. `VulnerabilityMatchQueued == true` and a queued `ActiveScan` with trigger `SbomImport` (fake notifier) when the baseline moved; `false` with the rule 3.5.4 warning when ActiveScan is disabled; no queue when the import targets an unprotected branch.
7. Refusals write nothing (no `Scans`, `Packages`, `ProjectDependencies` or audit rows): `sbom_unsupported_format`, `sbom_invalid`, `sbom_too_large` (with a lowered limit), `sbom_too_many_components`, `sbom_empty` (an SBOM whose components are all `pkg:gem`).
8. Pipeline endpoint: project-scoped key into its project → `201`; into another → `403`; global key, unknown slug, no `createProject` → `404 project_not_found`, and with `Ingestion:ImplicitProjectCreation=true` still `404`; `createProject=true` → `201`, `ProjectCreated == true`, `Project.Created` with `Source == "sbom-import"`.
9. Dev and Auditor users get `403` on the user endpoint; an archived project gets `409`.
10. `POST /api/v1/scans` with `source: "SbomImport"` stores `Source == CI` and returns the rule 3.7 warning.
11. NuGet name casing: with an existing `Packages` row `nuget/Newtonsoft.Json/13.0.1`, importing `pkg:nuget/newtonsoft.json@13.0.1` links the existing row (no second catalog row).
12. Migration applies and reverts; `dotnet build` and the affected test classes pass; OpenAPI lists both endpoints with their codes; regenerated `schema.d.ts` diff limited to the new operations, `ScanImportInfo`, `ScanListItem.import` and the enum value; `npm run typecheck` and `npm run build` pass.

**`SBOM-02` (frontend):**

13. Create-with-SBOM from `/admin/projects` creates the project, imports, and shows the result summary; an import error leaves the project and offers Retry/Skip.
14. Scans tab: Admin sees **Import SBOM**, Dev/Auditor do not; the CLI-baseline confirmation appears only when the latest baseline scan is `CI`; `SBOM import` badge and provenance tooltip render for imported scans.
15. `npm run typecheck` and `npm run build` pass.

**`SBOM-03` (license evaluation):**

16. `LicenseExpressionEvaluatorTests` (unit): canonicalisation (`GPL-2.0+`, bare `GPL-3.0`, `WITH`), deny vs allow precedence with `WITH`, `OR`/`AND`/nesting, unknown markers, depth limit; vectors copied from the CLI's tests agree.
17. `LicenseEvaluationTests` (integration): an import-fed project with packages under `GPL-3.0-only` (global `Denied`), `MIT OR GPL-3.0-only`, `LGPL-2.1-only` (project `ReviewRequired`) and `MIT` → one `High` finding (`ExternalId == "GPL-3.0-only"`), one `Medium`, none for the `OR` and `MIT`.
18. A project rule `Approved` for `GPL-3.0-only` then a policy-change run resolves the `High` finding; deleting the rule reopens it.
19. An approved `License` suppression marks the finding `Suppressed`; its expiry and a run make it `Open`.
20. A CLI-fed project (baseline `Source == CI`) with the same packages is untouched: no finding created, resolved or changed.
21. A project switched from CLI to import: CLI license findings that the portal rules do not confirm become `Resolved` on the first run; confirmed ones keep their id and `FirstSeenAt`.
22. `LicenseEvaluation` appears in `GET /api/v1/admin/jobs`, runs manually, writes `job_runs` with lock key `728391052`, and is queued after an import and after a license policy change (fake notifier).

**`SBOM-04` (license fill-in):**

23. `PackageHealthSync` with fake registries: a `nuget` package with `licenseExpression: "MIT"` and null `Packages.License` gets `License == "MIT"`, `LicenseSource == "registry"`; a package with an existing license is unchanged; an npm object-form license writes nothing.
24. A later ingest that sends a license for that package replaces it and clears `LicenseSource`.
25. `LicenseEvaluation` uses the registry license for an import-fed dependency whose SBOM had none.
26. Dependencies endpoint returns `EffectiveLicense`/`EffectiveLicenseSource`; migration applies and reverts; `schema.d.ts` regenerated; `npm run typecheck` and `npm run build` pass.

## 11. Out of Scope / Follow-ups

* A portal license **tier** policy (`fail_on`-style) so unknown or strong-copyleft licenses can be flagged without an explicit `Denied` rule; today tiers exist only in a repository's CLI config.
* License lookups for `pypi`, `maven`, `go`, `cargo` (PyPI JSON API, Maven Central POM, deps.dev): new sources, new spec.
* Portal license evaluation for CLI-fed projects (would replace the CLI as evaluator; needs its own decision).
* Importing CycloneDX VEX / `vulnerabilities[]` as suppression requests.
* XML CycloneDX, SPDX tag-value and SPDX 3.0.
* Components (monorepo) from an SBOM's nested `metadata.component` / sub-BOMs.
* Retaining the original file for download (today only its hash and metadata are kept; the portal's own export regenerates an SBOM from the inventory).
* A project-scoped `ActiveScan` run (today the import queues the global run).
* `ActiveScan` never resolves findings; for an imported project, an advisory that is withdrawn upstream stays open until the package version leaves the inventory. Same as today for CLI projects between scans.

## 12. As Built

- **`SBOM-01` (backend SBOM import):** Built. Added EF migration `AddScanSbomImport` (`scans.ImportFormat`/`ImportSpecVersion`/`ImportSha256`/`ImportFileName`/`ImportGenerator`), `ScanSource.SbomImport`, `PackageUrl` parser (6 ecosystems: `nuget`, `npm`, `pypi`, `maven`, `go` with leading-`v` stripped, `cargo`), `SbomParser` (CycloneDX 1.4–1.6 and SPDX 2.2–2.3 JSON), `FindingsMode.InventoryOnly` in `ScanIngestionService` (with NuGet case-insensitive catalog reuse, component-tracked refusal `409 component_tracked_project`, reachability revision check, and `Scan.SbomImported` audit), `SbomImportService`, `POST /api/v1/projects/{id}/sbom-imports` (`RequireAdmin`) + `POST /api/v1/sbom-imports` (`RequirePipeline`), `ScanListItem.Import` provenance, `IActiveScanNotifier` trigger `SbomImport` in `PortalJobs` + `TrombaTelemetry`, `ScanRequestReader` guard for `source: "SbomImport"`, regenerated `frontend/src/api/schema.d.ts`, `docs/sbom-import.md`, and `contracts/2026-12-22-sbom-import-portal.md`.
- **`SBOM-02` (frontend SBOM import UI):** Built. Added optional Initial SBOM upload with retry/skip recovery in `ProjectFormModal` (`/admin/projects`), Admin-only `Import SBOM` button and `SbomImportModal` (protected-branch selector + custom branch, CLI-baseline replacement confirmation, `SbomImportResultSummary` with Dependencies link) and `SBOM import` provenance badge on `ProjectScansTab`, `?tab=` deep-link support in `ProjectDetailPage`, plus UI documentation in `docs/sbom-import.md` and `docs/admin-console.md`.
- **`SBOM-03` (portal license evaluation job):** Built. Added `AdvisoryLockKeys.LicenseEvaluation` (`728391052`), `ILicenseEvaluationNotifier`, `LicenseExpressionEvaluator` (CLI-equivalent SPDX canonicalisation, `WITH` deny/allow precedence, `OR`/`AND`, depth limit 64, `ReviewRequired`), `LicenseEvaluationCoordinator` (import-fed active projects only, per-project transaction + `SlaRecorder.SaveAsync`, `License` & `Package` suppressions), `PortalJobs` scheduling/manual run/notifiers (`SbomImport` & `PolicyChange` triggers) wired from `SbomImportService`, `LicensePolicyEndpoints`, and `SuppressionEndpoints`, `LicenseExpressionEvaluatorTests`, `LicenseEvaluationTests`, and updated docs.
- **`SBOM-04` (registry license fill-in):** Built. Added EF migration `AddPackageLicenseSource` (`packages.LicenseSource`), NuGet `licenseExpression` & npm string `license` extraction in `HttpPackageRegistryClient`, null-only fill-in (`LicenseSource = "registry"`) in `PackageHealthSyncService`, `LicenseSource` clearing on non-null ingest in `ScanIngestionService.UpsertPackagesAsync`, `EffectiveLicense`/`EffectiveLicenseSource` on `ProjectDependencyItem`, regenerated `frontend/src/api/schema.d.ts`, `"from registry"` marker in `ProjectDependenciesTab`, unit/integration tests (`HttpPackageRegistryClientTests`, `RegistryLicenseFillTests`), and updated docs.
- **`SBOM-05` (concluded license wins):** Built. `SbomParser` reads only the entries marked `concluded` when there are any (rule 3.2.8). No migration: a license that an earlier import joined with `AND` is corrected by importing the file again.
- **`SBOM-06` (Maven purl and fixed version):** Built. `BuildPurl` writes the Maven group as the purl namespace, so an exported SBOM can be imported again, and puts back the leading `v` of Go module versions (not for `stdlib`). `OsvFixedVersion` picks the fix for the installed package and version. `ActiveScan` corrects stored fixed versions of import-fed projects. No migration. A wrong value stays when the feed gives no fixed version.
- **`SBOM-07` (ratings and duplicates):** Built. `HttpVulnerabilityFeedClient` merges OSV records of one vulnerability and reads a missing rating from the GHSA record named in `aliases` (never `related`). `ActiveScan` resolves open duplicates in import-fed projects, and the scan summary counts each vulnerability once. No migration. Left out: ratings for advisories that no GHSA record covers, mainly Go `stdlib`. They need NVD: `plan/specs/nvd-ratings.md` (`SBOM-08`).
