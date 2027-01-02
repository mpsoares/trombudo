# SBOM & VEX Generation, Unified Inventory Scoring, and Continuous Advisory Response (`SBOM-11`..`SBOM-16`)

Status: built
Scope: `[cli]` (`SBOM-11`, `SBOM-13`) `[backend]` (`SBOM-12`..`SBOM-16`) `[frontend]` (`SBOM-12`..`SBOM-16`) `[docs]` (`SBOM-11`..`SBOM-16`)
Depends on: decision `SBOM-VEX` in `plan/DECISIONS.md`; builds on `SBOM-01`..`SBOM-10`, `REP-07`, `REP-08`, `PH-01`, `PH-02`, `CRA-01`..`CRA-07`, `CLI-02` (all built). Task order: `SBOM-11` and `SBOM-12` can run in parallel (sharing the §3.2 VEX mapping contract); `SBOM-13` before `SBOM-16`; `SBOM-14` and `SBOM-15` are independent after `SBOM-13` (or `SBOM-14` can start immediately on `Packages`).
Locks: `SBOM-11`: `cli-flags`, `report-schema`. `SBOM-12`: `openapi-client`, `route:/reports`. `SBOM-13`: `migrations`, `portal-contract`, `cli-flags`, `openapi-client`, `route:/projects`, `route:/admin`. `SBOM-14`: `migrations`, `openapi-client`, `route:/projects`, `route:/packages`, `route:/admin`. `SBOM-15`: `migrations` (including `BackgroundJobs.sql`), `openapi-client`, `route:/admin`. `SBOM-16`: `openapi-client`, `route:/packages`, `route:/war-room`.
Contract impact: yes (`SBOM-13` and `SBOM-12`): `POST /api/v1/sbom-imports` becomes a CLI-facing contract surface in `contracts/README.md` (with `VendorIngest` key support), and `GET /api/v1/projects/{slug}/exports/sbom` + `GET /api/v1/projects/{slug}/exports/vex` are added to `contracts/README.md` for pipeline retrieval. Add notes `contracts/YYYY-MM-DD-vendor-sbom-push.md` (`SBOM-13`) and `contracts/YYYY-MM-DD-pipeline-sbom-vex-export.md` (`SBOM-12`).

**Baseline (2027-01-02, `main` at `85e8284`):**

* **CLI SBOM & VEX (`cli/`):** `CycloneDxRenderer` (`cli/src/Tromba.Core/Render/MachineRenderers.cs`) emits CycloneDX **1.5** JSON with `vulnerabilities[]` embedded inline (containing reachability- and suppression-derived `analysis` blocks via `ComputeVex`). The CLI does **not** emit CycloneDX 1.6, SPDX (2.3 or 3.0.1), or standalone VEX documents (CycloneDX VEX / OpenVEX), and has no command to push an SBOM to `POST /api/v1/sbom-imports`. Native CLI lockfile scanners support NuGet and npm (`cli/src/Tromba.Core/Inventory/`).
* **Portal SBOM & VEX (`backend/`):** `CycloneDxBuilder` (`REP-08`), `ComplianceReportBuilder.BuildSpdxJson`, and `Spdx3Builder` (`REP-07`) export clean (vulnerability-free) CycloneDX 1.6 JSON, SPDX 2.3 JSON, and SPDX 3.0.1 JSON-LD via `GET /api/v1/reports/sbom/{projectId}` (`RequireDev`) and `/reports`. `SbomParser` imports CycloneDX 1.4–1.6 and SPDX 2.2–2.3 JSON (not SPDX 3.0.1). The portal stores reachability verdicts on `Findings` and VEX kinds (`false-positive`, `not-affected`, `mitigated`, `risk-accepted`) on `Suppressions`, but has **no** machine-readable VEX export (only an HTML/CSV suppression register) and no pipeline-authenticated SBOM/VEX export endpoint.
* **Unified inventory & vendors (`backend/`, `frontend/`):** `SBOM-01`..`SBOM-04` import CycloneDX/SPDX SBOMs for 6 ecosystems (`nuget`, `npm`, `pypi`, `maven`, `go`, `cargo`) into `Projects` / `ProjectDependencies` / `Packages`, queued straight into `ActiveScan` and `LicenseEvaluation`. However, `Projects` has no first-party vs. third-party/vendor origin or vendor metadata, and every `ApiKey` grants full `RequirePipeline` access (including reading global `GET /api/v1/policy` and suppressions), making it unsafe to hand a key to an external vendor.
* **Scoring (`backend/`):** `PostureCalculator` computes a 0–100 security health score/grade per project for both CLI-fed and imported projects. `PackageHealthSync` (`PH-01`, lock `728391053`) tracks four non-scored signals (`Deprecated`, `Unlisted`, `Abandoned`, `Typosquat`) for `nuget` and `npm` only. Neither CLI nor Portal computes 4-pillar package/SBOM scores (**security, activity, popularity, quality**).
* **Continuous advisory alerts & search (`backend/`, `frontend/`):** `FeedSync` + `ActiveScan` (`ActiveScanCoordinator`, lock `728391045`) re-evaluate all stored `ProjectDependencies` and CRA `Releases` every 6 hours without re-scanning. `ActiveScan` enqueues `NewCriticalFinding` (Critical/KEV, in-app + AzDO/GitHub ticket), `EpssSpike`, and `KnownExploited` (KEV e-mail via `ExploitationAlerts`, `CRA-07`). Non-KEV Critical/High findings send no e-mail and the alert severity threshold is hardcoded to Critical/KEV. Search spans `/packages` (`GET /api/v1/packages/search`), `/findings`, and Zero-Day War Room (`/war-room`, `POST /api/v1/incidents/preview`), but none filter by first-party vs. vendor, show reachability/VEX status in the CVE pivot, include CRA releases, accept `purl` queries, or export VEX from an incident pivot.

## 1. Objective

Deliver an end-to-end SBOM & VEX workflow across the Tromba CLI and Tromba Portal so teams can: (1) generate clean CycloneDX 1.6 and SPDX 2.3/3.0.1 SBOMs paired with standalone reachability-based VEX documents (CycloneDX 1.6 VEX and OpenVEX v0.2.0) automatically in CI and via API without manual exports; (2) store first-party and third-party (vendor) SBOMs in one inventory using least-privilege push-only vendor CLI ingestion; (3) apply the same 4-pillar scoring (**security, activity, popularity, quality**) to imported and first-party SBOMs across all six supported ecosystems; and (4) receive configurable continuous alerts and pivot from any CVE, package, or `purl` to affected first-party and vendor applications in minutes without re-scanning.

### Requirement Coverage Matrix (Already Built vs. Planned Tasks)

| Requirement | Already Built on `main` (`85e8284`) | Closed By |
| :--- | :--- | :--- |
| CycloneDX & SPDX SBOMs in CI without per-language plugins | Portal exports CycloneDX 1.6, SPDX 2.3, SPDX 3.0.1 (`REP-07`, `REP-08`); CLI emits CycloneDX 1.5 for NuGet & npm | `SBOM-11` (CLI CycloneDX 1.6, SPDX 2.3 & 3.0.1), `SBOM-12` (pipeline export API, SPDX 3.0.1 import) |
| Reachability-based VEX document alongside every SBOM | CLI embeds CycloneDX 1.5 VEX `analysis` inline; Portal stores reachability & VEX suppressions but has no VEX export | `SBOM-11` (CLI standalone CycloneDX 1.6 VEX & OpenVEX v0.2.0), `SBOM-12` (Portal VEX export + `/reports` + releases) |
| Evidence for EO 14028, CRA, FedRAMP, PCI DSS, FDA & buyer questionnaires without manual exports | CRA module (`CRA-01`..`CRA-07`), Company Profile (`ADM-02`), Third-Party Notices, Decision & Suppression Registers | `SBOM-11` (automated CI paired SBOM+VEX), `SBOM-12` (pipeline-accessible SBOM+VEX endpoints & compliance evidence guide) |
| Store first-party & third-party SBOMs in one inventory | `SBOM-01`..`SBOM-04` import CycloneDX/SPDX into `Projects` / `ProjectDependencies` | `SBOM-13` (`FirstParty`/`ThirdParty` origin, vendor metadata, filtering across UI & APIs) |
| Ingest vendor SBOMs via `tromba` CLI in vendor pipeline | `POST /api/v1/sbom-imports` (`RequirePipeline`) via `curl` only | `SBOM-13` (push-only `VendorIngest` API key scope + `tromba sbom push` with `--generate` and file modes) |
| Apply same scoring (security, activity, popularity, quality) to imported & own SBOMs | Project security grade (`PostureCalculator`) + NuGet/npm health flags (`PH-01`) | `SBOM-14` (Portal-owned 4-pillar scoring across all 6 ecosystems via OSV/registries + `deps.dev`/OpenSSF Scorecard) |
| Alert when a new vulnerability affects a stored SBOM without re-scanning | `FeedSync` → `ActiveScan` alerts Critical/KEV in-app/tickets & KEV e-mail (`CRA-07`) | `SBOM-15` (configurable severity threshold + batched e-mail alerts for newly affected first-party & vendor SBOMs) |
| Search hub by component or CVE across own & vendor code; Log4Shell-speed pivot | `/packages`, `/findings`, `/war-room` (`IncidentService`) | `SBOM-16` (origin/vendor filters, `purl` search, War Room reachability/VEX + release visibility + instant OpenVEX/CSV incident export) |

### Task Breakdown

| Task | Scope | Delivers |
| :--- | :--- | :--- |
| **`SBOM-11`** | `[cli]` `[docs]` | CLI CycloneDX 1.6 (with `--sbom-clean`), SPDX 2.3 & 3.0.1 JSON, and standalone CycloneDX 1.6 VEX + OpenVEX v0.2.0 renderers |
| **`SBOM-12`** | `[backend]` `[frontend]` `[docs]` | Portal CycloneDX 1.6 VEX & OpenVEX v0.2.0 export (user, `/reports`, CRA releases, pipeline API) + SPDX 3.0.1 import in `SbomParser` |
| **`SBOM-13`** | `[backend]` `[frontend]` `[cli]` `[docs]` | `FirstParty`/`ThirdParty` project origin, push-only `VendorIngest` API key scope, and CLI `tromba sbom push` (file or `--generate`) |
| **`SBOM-14`** | `[backend]` `[frontend]` `[docs]` | Portal-owned 4-pillar package & SBOM scoring (`Security`, `Activity`, `Popularity`, `Quality`) via `PackageScoreSync` (`deps.dev` / OpenSSF Scorecard + registries + OSV) |
| **`SBOM-15`** | `[backend]` `[frontend]` `[docs]` | Configurable `ActiveScan` advisory alert threshold (`Critical`/`High`/`Medium`/`Low`/`KevOnly`) + batched e-mail notifications for stored SBOMs |
| **`SBOM-16`** | `[backend]` `[frontend]` `[docs]` | First-party vs. vendor search & filtering across `/packages`, `/projects`, `/findings`, and enhanced `/war-room` (reachability/VEX status, `purl`, CRA releases, incident VEX export) |

## 2. Scope

* **Allowed (`SBOM-11`):** `cli/src/Tromba.Core/Render/**` (upgrade `CycloneDxRenderer` to 1.6; add `SpdxRenderer`, `Spdx3Renderer`, `CycloneDxVexRenderer`, `OpenVexRenderer`, shared `VexMapper`), `cli/src/Tromba.Cli/ArgParser.cs`, `CliApp.cs`, `HelpText.cs`, `cli/src/Tromba.Core/Scanning/ScanOptions.cs`, `cli/tests/**`, `cli/docs/**`.
* **Allowed (`SBOM-12`):** `backend/src/Modules/Ingestion/Services/**` (`VexSource`, `VexMapper`, `CycloneDxVexBuilder`, `OpenVexBuilder`), `backend/src/Modules/Ingestion/Sbom/SbomParser.cs` (add SPDX 3.0.1 JSON-LD reader), `backend/src/Modules/Ingestion/Endpoints/ComplianceReportEndpoints.cs`, `ReportWorkspaceEndpoints.cs`, `ReleaseEndpoints.cs`, new `PipelineExportEndpoints.cs`, `backend/src/Modules/Ingestion/Reporting/**`, `frontend/src/features/reports/**`, `frontend/src/features/compliance/**`, `frontend/src/api/schema.d.ts`, `backend/tests/**`, `docs/reporting.md`, `docs/sbom-import.md`, `docs/vex.md` (new), `contracts/YYYY-MM-DD-pipeline-sbom-vex-export.md`.
* **Allowed (`SBOM-13`):** `backend/src/TrombaPortal.Infrastructure/Entities/InventoryEntities.cs` (`Project`), `GovernanceEntities.cs` (`ApiKey`), `Enums.cs`, `Security/AuthConstants.cs`, one EF migration; `backend/src/TrombaPortal.Api/Auth/**` (`ApiKeyAuthenticationHandler`, `ApiKeyEndpoints`, `AuthExtensions`); `backend/src/Modules/Ingestion/Endpoints/ProjectManagementEndpoints.cs`, `IngestionReadEndpoints.cs`, `SbomImportEndpoints.cs`, `Sbom/SbomImportService.cs`; `cli/src/Tromba.Cli/SbomCommand.cs` (new), `CliApp.cs`, `HelpText.cs`, `cli/src/Tromba.Core/Portal/PortalSbomPush.cs` (new); `frontend/src/features/projects/**`, `frontend/src/features/admin/AdminProjectsSection.tsx`, `frontend/src/api/schema.d.ts`; `backend/tests/**`, `cli/tests/**`, `docs/**`, `contracts/README.md`, `contracts/YYYY-MM-DD-vendor-sbom-push.md`.
* **Allowed (`SBOM-14`):** `backend/src/TrombaPortal.Infrastructure/**` (new `PackageScore`, `PackageScoreSettings`, `PackageScoreCalculator`, one EF migration); `backend/src/Modules/Scanning/Services/PackageScoring/**` (new `DepsDevClient`, `RegistryDownloadsClient`, `PackageScoreSyncService`, endpoints); `backend/src/Modules/Ingestion/Endpoints/IngestionReadEndpoints.cs`, `Contracts/IngestionContracts.cs`, `Services/ProjectScoreRollup.cs`; `backend/src/TrombaPortal.Api/PortalJobs.cs`, `appsettings*.json`; `frontend/src/features/packages/**`, `frontend/src/features/projects/**`, `frontend/src/features/admin/AdminFeedsSection.tsx`, `frontend/src/api/schema.d.ts`; `backend/tests/**`, `docs/package-scoring.md` (new), `plan/specs/background-jobs.md`, `plan/ARCHITECTURE.md`.
* **Allowed (`SBOM-15`):** `backend/src/TrombaPortal.Infrastructure/Entities/AdvisoryAlertSettings.cs` (new) + one EF migration; `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql`; `backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs`; `backend/src/Modules/Integrations/Services/AdvisoryAlerts.cs` (new), `Endpoints/NotificationEndpoints.cs`, new settings endpoints; `frontend/src/features/admin/AdminFeedsSection.tsx`, `frontend/src/features/notifications/**`, `frontend/src/api/schema.d.ts`; `backend/tests/**`, `docs/background-jobs.md`, `docs/email.md`.
* **Allowed (`SBOM-16`):** `backend/src/Modules/Ingestion/Endpoints/IngestionReadEndpoints.cs`, `DashboardAndTriageEndpoints.cs`; `backend/src/Modules/Integrations/Services/IncidentQuery.cs`, `IncidentService.cs`, `Endpoints/IncidentEndpoints.cs`, `Contracts/IntegrationsContracts.cs`; `frontend/src/features/packages/**`, `frontend/src/features/war-room/**`, `frontend/src/features/findings/**`, `frontend/src/api/schema.d.ts`; `backend/tests/**`, `docs/war-room.md`.
* **Forbidden:** Referencing `cli/` from `backend/` or `frontend/`, or the reverse (`AGENTS.md`); writing vulnerabilities into Portal CycloneDX/SPDX SBOMs (`REP-07`/`REP-08` and BSI TR-03183-2 require clean SBOMs); letting `VendorIngest` keys read policies, suppressions, AI settings, or other projects; altering SLA clocks, CI build gates, or `PostureCalculator` grades from 4-pillar activity/popularity/quality scores; calling paid or authenticated third-party scoring APIs; sending customer source code, project names, or private package paths to external scoring APIs; claiming legal compliance certification in UI or exported documents.
* **Non-goals:** Native CLI lockfile parsers for Python/Java/Go/Rust (CLI stays NuGet & npm; polyglot/vendor pipelines push SBOMs via `tromba sbom push`); importing third-party VEX statements to auto-suppress findings in the buyer's portal (follow-up §11); CSAF 2.0 export; CycloneDX 1.7; XML SBOMs or SPDX tag-value; denying CI builds on activity/popularity/quality scores; modifying `operator/` or `deploy/`.

## 3. Rules

### 3.1 CLI SBOM & VEX Formats (`SBOM-11`)

1. **CycloneDX 1.6 (`cyclonedx-json` / `cyclonedx`):**
   * Upgrade `CycloneDxRenderer` from `specVersion: "1.5"` (`bom-1.5.schema.json`) to `specVersion: "1.6"` (`http://cyclonedx.org/schema/bom-1.6.schema.json`).
   * Keep deterministic `serialNumber` (`ContentSerial`) and full `dependencies[]` graph, hashes, scopes, licenses (with `acknowledgement: "concluded"` where single entry), and `tromba:` properties.
   * Add `--sbom-clean`: omits `vulnerabilities[]` from the CycloneDX SBOM (so the SBOM stays static and vulnerability-free for CRA / BSI TR-03183-2 / buyer handoff) while standalone VEX outputs carry the vulnerability statements. Default without `--sbom-clean` retains inline `vulnerabilities[]` for backwards compatibility with existing CLI callers.
2. **SPDX 2.3 (`spdx-json` / `spdx`) & SPDX 3.0.1 (`spdx3-json` / `spdx3`):**
   * New `SpdxRenderer` (SPDX 2.3 JSON) and `Spdx3Renderer` (SPDX 3.0.1 JSON-LD with `core`, `software`, `simpleLicensing` profiles) in `cli/src/Tromba.Core/Render/`.
   * Both emit every resolved NuGet and npm dependency (direct and transitive), `purl`, lockfile digests (`SHA-512`, `SHA-384`, `SHA-256`, `SHA-1`), SPDX license expressions (with `LicenseRef-` mappings when non-SPDX), dependency relationships, and `completeness` (`complete` / `incomplete` / `noAssertion` from `AssessmentStatus` and `ReportView`). Neither contains vulnerability data.
3. **Standalone VEX formats (`cdx-vex` / `openvex`):**
   * Supported in both `--format` and `--emit` (for example: `tromba scan . --reachability --sbom-clean --emit cyclonedx-json=sbom.cdx.json --emit spdx3-json=sbom.spdx3.json --emit cdx-vex=vex.cdx.json --emit openvex=vex.openvex.json`).
   * **`cdx-vex` (CycloneDX 1.6 VEX JSON):** valid `bom-1.6.schema.json` document containing `metadata` (tool, timestamp, subject component) and `vulnerabilities[]` only (no `components[]` duplication). Each `affects[].ref` uses a CycloneDX BOM-Link `urn:cdx:<sbom-uuid>/1#<purl>` when a CycloneDX SBOM is emitted in the same run (or `--vex-sbom-serial <urn:uuid:...>` is passed), falling back to the component's `purl` when standalone.
   * **`openvex` (OpenVEX v0.2.0 JSON):** `@context: "https://openvex.dev/ns/v0.2.0"`, `@id` (deterministic URN from content), `author` (`--vex-author` or `Tromba`), `timestamp`, `version: 1`, and `statements[]`. Each statement names `vulnerability` (`name` = CVE/GHSA/OSV ID, `aliases`), `products[]` (root product ID + `subcomponents[]` with `@id` = `purl`), `status`, optional `justification` / `impact_statement` / `action_statement`, and `timestamp`.
   * When zero findings exist, both VEX documents are still valid (empty `vulnerabilities: []` / `statements: []`) so CI pipelines never break on clean builds.

### 3.2 Shared Reachability-to-VEX Mapping (`SBOM-11` & `SBOM-12`)

Both the CLI (`cli/src/Tromba.Core/Render/VexMapper.cs`) and the Portal (`backend/src/Modules/Ingestion/Services/VexMapper.cs`) implement the exact same deterministic mapping table (verified by shared test vectors copied as test data, never a cross-boundary reference):

| Input Condition (highest precedence first) | CycloneDX 1.6 VEX (`state` / `justification` / `response`) | OpenVEX v0.2.0 (`status` / `justification`) | Notes |
| :--- | :--- | :--- | :--- |
| Approved suppression `false-positive` | `false_positive` / — / — | `not_affected` / `vulnerable_code_not_present` | `detail` / `impact_statement` carries justification, author, expiry |
| Approved suppression `mitigated` | `not_affected` / `protected_by_mitigating_control` / `["workaround_available"]` | `not_affected` / `inline_mitigations_already_exist` | Same metadata |
| Approved suppression `not-affected` | `not_affected` / `code_not_reachable` / — | `not_affected` / `vulnerable_code_not_in_execute_path` | Same metadata |
| Approved suppression `risk-accepted` + `Reachability == Unreachable` + `!IsKev` | `not_affected` / `code_not_reachable` / — | `not_affected` / `vulnerable_code_not_in_execute_path` | Static proof backs technical non-impact |
| Approved suppression `risk-accepted` (other) | `in_triage` / — / `["will_not_fix"]` | `under_investigation` / — | Risk acceptance never claims technical non-impact |
| Open finding + `Reachability == Unreachable` + `IsKev == true` | `in_triage` / — / — | `under_investigation` / — | KEV never auto-claims `not_affected` without human approval |
| Open finding + `Reachability == Unreachable` + `IsKev == false` | `not_affected` / `code_not_reachable` / — | `not_affected` / `vulnerable_code_not_in_execute_path` | `detail` / `impact_statement` includes sanitized reachability evidence/reason |
| Open finding + `Reachability == Reachable` | `exploitable` / — / — | `affected` / — | `action_statement` names `FixedVersion` if known |
| Open finding + `Reachability == PackageReachable` | `in_triage` / — / — | `under_investigation` / — | Package code reached; no symbol-level proof |
| Open finding + `Reachability` absent or `Unknown` | `in_triage` / — / — | `under_investigation` / — | Never guesses `not_affected` |
| Resolved finding (only when `includeResolved=true` in Portal) | `resolved` / — / `["update"]` | `fixed` / — | Optional for historical audit packs |

1. Pending, rejected, or expired suppressions **never** affect VEX output (`PORTAL-WINS`).
2. `OwnerEmail`, internal reviewer notes, and private URLs are never written to any VEX file. Organization author comes only from `CompanyProfile` (`ADM-02`), falling back to `"Tromba Portal"` (Portal) or `"Tromba"` / `--vex-author` (CLI).
3. License findings (`FindingType.License`) are never included in VEX documents (VEX covers vulnerabilities only).

### 3.3 Portal VEX Export, SPDX 3.0.1 Import & Pipeline Evidence API (`SBOM-12`)

1. **Portal VEX builders:** `VexSource.LoadAsync` loads the project (or CRA release), `CompanyProfile`, `BaselineScan`, vulnerability `Findings` (active Open + Suppressed; plus Resolved only when `includeResolved=true`), and approved unexpired `Suppressions` matching those findings. `CycloneDxVexBuilder` and `OpenVexBuilder` produce schema-valid JSON using §3.2.
2. **SPDX 3.0.1 JSON-LD import:** Extend `SbomParser` (`backend/src/Modules/Ingestion/Sbom/SbomParser.cs`) to detect and parse SPDX 3.0.1 JSON-LD (`@graph` containing an `SpdxDocument` / `CreationInfo` with `specVersion` starting `"3.0"`): extract `software_Package` nodes with `software_packageUrl` or `purl` `externalIdentifier`, `verifiedUsing` hashes, `dependsOn` direct/transitive graph + shortest-path `DependencyPath`, and `hasConcludedLicense` / `hasDeclaredLicense` expressions. Same size/component/depth limits as `SBOM-01`; round-trips files exported by `Spdx3Builder` and `SBOM-11`.
3. **Automated pipeline export (no manual portal clicks):**
   * `GET /api/v1/projects/{slug}/exports/sbom?format=cyclonedx|spdx|spdx3` and `GET /api/v1/projects/{slug}/exports/vex?format=cdx-vex|openvex&sbomSerialNumber=` require **`RequirePipeline`** (standard CI keys only; `VendorIngest` keys get **`403`**).
   * Scoped keys may export only their own project (`403` for any other slug). Global keys may export any non-archived project.
   * Audited as `Report.Exported` with actor `apikey:<name>`.
4. **Regulatory evidence honesty:** Docs (`docs/vex.md`, `docs/reporting.md`) provide a factual mapping table for EO 14028 / NTIA Minimum Elements, EU CRA / BSI TR-03183-2, FedRAMP, PCI DSS 4.0.1 (6.3.2 / 6.3.3), FDA premarket cybersecurity SBOM/VEX guidance, and customer questionnaires — explicitly listing both supplied fields and non-covered items (binary hashes, conformity declarations, hardware/OS layers). No UI label or export claims automatic legal certification.

### 3.4 Unified First-Party & Third-Party Inventory + Push-Only Vendor Ingest (`SBOM-13`)

1. **Project Origin:**
   * `Project.Origin` (`ProjectOrigin`: `FirstParty` default, `ThirdParty`). All existing rows default to `FirstParty`.
   * Optional vendor metadata on `Project`: `VendorName` (≤ 200 chars; recommended when `Origin == ThirdParty`, cleared or kept null for `FirstParty` unless explicitly set), `VendorContactEmail` (≤ 256 chars, valid e-mail format when given), `VendorProductVersion` (≤ 128 chars, updated optionally on vendor push).
   * `VendorContactEmail` is **never** written into exported SBOMs or VEX files.
   * First-party and third-party projects live in the **exact same** `Projects`, `ProjectDependencies`, `Packages`, and `Findings` tables so `ActiveScan`, `LicenseEvaluation`, `PackageScoreSync`, `/packages`, `/findings`, and `/war-room` treat them uniformly while letting users filter and slice by origin and vendor.
2. **Push-Only `VendorIngest` API Key Scope (Security Boundary):**
   * `ApiKey.Scope` (`ApiKeyScope`: `Full` default, `VendorIngest`). Existing keys default to `Full`.
   * Validation on `POST /api/v1/api-keys`: when `Scope == VendorIngest`, `ProjectId` is **required** (cannot be global → `400`) and the target project **must** have `Origin == ThirdParty` (otherwise `400` with `detail: "VendorIngest keys may only be scoped to ThirdParty projects."`). Changing a project from `ThirdParty` to `FirstParty` is blocked (`409`) while active `VendorIngest` keys exist for it.
   * `ApiKeyAuthenticationHandler` assigns role `AuthRoles.VendorIngest` (instead of `AuthRoles.Pipeline`) when `apiKey.Scope == ApiKeyScope.VendorIngest`.
   * New policy `AuthPolicies.RequireSbomIngest` accepts `AuthRoles.Pipeline` **or** `AuthRoles.VendorIngest`.
   * **Exact allowed surface for `VendorIngest` keys:** ONLY `POST /api/v1/sbom-imports`, strictly for the key's `ScopedProjectId`, with `createProject` forced `false` (sending `createProject=true` → `403`). Every other endpoint (`GET /api/v1/policy`, `POST /api/v1/policy/packages`, `POST /api/v1/policy/sync`, `POST /api/v1/scans`, `POST /api/v1/projects/{slug}/reachability`, `GET/POST .../pr-reviews`, `GET .../exports/*`) returns **`403`** for `VendorIngest` keys.
   * Optional form field `productVersion` (≤ 128 chars) on `POST /api/v1/sbom-imports` updates `Project.VendorProductVersion` on baseline-moving imports for `ThirdParty` projects.
3. **CLI `tromba sbom push` command:**
   * Syntax:
     * Push an existing CycloneDX (1.4–1.6) or SPDX (2.2, 2.3, 3.0.1) JSON file: `tromba sbom push <sbom-file> --portal-url <url> --api-key <key> --portal-project <slug> [--portal-branch <branch>] [--commit-sha <sha>] [--product-version <ver>]`
     * Scan a vendor's NuGet/npm repository and push a freshly generated clean CycloneDX 1.6 SBOM in one step (zero policy reads, works with `VendorIngest` keys): `tromba sbom push --generate [target] --portal-url <url> --api-key <key> --portal-project <slug> [--portal-branch <branch>] [--commit-sha <sha>] [--product-version <ver>]`
   * Never calls `GET /api/v1/policy` or `POST /api/v1/scans`. Sends `multipart/form-data` to `POST /api/v1/sbom-imports` with `X-Api-Key`, respecting `--timeout`, retries on `429`/`5xx`, and never printing or logging the API key.
   * Prints a concise summary (imported/direct/transitive/skipped counts, baseline moved, vulnerability match queued) to `stdout`; returns exit `0` on `201`, exit `2` on auth/format/network failure.

### 3.5 Portal-Owned 4-Pillar Package & SBOM Scoring (`SBOM-14`)

1. **Uniformity across all SBOMs & ecosystems:**
   * Runs inside the portal for every in-use package in `Packages` across all **six** supported ecosystems (`nuget`, `npm`, `pypi`, `maven`, `go`, `cargo`), regardless of whether the package came from a first-party CLI scan or a third-party/vendor SBOM import.
   * Computed identically per package version, then rolled up per project (SBOM).
2. **Free public data sources (zero paid keys, zero private data egress):**
   * **Internal DB:** OSV/GHSA/NVD/KEV/EPSS findings (`Findings` / `FeedSyncService`) and `package_health` (`PH-01` signals for NuGet/npm).
   * **`deps.dev` API v3 (`https://api.deps.dev/v3/`):** unauthenticated GETs using only public `(ecosystem, name, version)` coordinates:
     * `GET /v3/systems/{system}/packages/{name}/versions/{version}` (maps `nuget`→`NUGET`, `npm`→`NPM`, `pypi`→`PYPI`, `maven`→`MAVEN`, `go`→`GO`, `cargo`→`CARGO`) → `publishedAt`, `isDeprecated`, `links` (`SOURCE_REPO`), `relatedProjects`.
     * `GET /v3/systems/{system}/packages/{name}` → recent version list & publish timestamps (for release cadence / `LatestPublishedAt`).
     * `GET /v3/projects/{projectKey}` (for the linked `SOURCE_REPO`, deduplicated per repo key) → `starsCount`, `forksCount`, `openIssuesCount`, and embedded **OpenSSF Scorecard** (`overallScore` + individual check scores such as `Maintained`, `Vulnerabilities`, `Code-Review`, `CI-Tests`, `Pinned-Dependencies`, `Token-Permissions`, `Dangerous-Workflow`, `Signed-Releases`, `Security-Policy`, `License`).
   * **Public registry download counts (optional, configurable toggle `RegistryDownloadsEnabled`):**
     * npm: `GET https://api.npmjs.org/downloads/point/last-month/{pkg}` → `downloads`.
     * NuGet: `GET https://azuresearch-usnc.nuget.org/query?q=packageid:{pkg}&prerelease=false&take=1` → `totalDownloads` (normalized to monthly average using package age when available).
   * **Privacy & private packages:** Never sends project names, slugs, repository URLs, or internal paths. Packages returning `404` on `deps.dev` and public registries are recorded with `Status = NotFound` (private/internal package); only **Security** is scored (from OSV/findings), while **Activity**, **Popularity**, and **Quality** stay `null` ("Not on public registry").
3. **Deterministic 4-Pillar Formulas (`PackageScoreCalculator`, pure unit-tested class in `Infrastructure`):**
   Each pillar is `int?` in `[0, 100]` (`null` when insufficient public data). Every deduction/contribution is recorded in `FactorsJson` so the UI can explain *why* a package got its score.
   * **Security (`0–100`, always computed for every package version):**
     * Starts at `100`.
     * Deductions from current vulnerability data on this exact `(ecosystem, name, version)`: `MAL-` malware finding → immediate `0`; each KEV advisory `-40` (cap `-80`), Critical `-30` (cap `-60`), High `-15` (cap `-45`), Medium `-5` (cap `-20`), Low `-2` (cap `-10`).
     * When OpenSSF Scorecard security checks exist (`Vulnerabilities`, `Dangerous-Workflow`, `Token-Permissions`, `Binary-Artifacts`, `Signed-Releases`, `Security-Policy`), blend `70%` Tromba vulnerability score + `30%` normalized Scorecard security subscore (`0–100`).
   * **Activity (`0–100`, `null` when no publish dates and no Scorecard `Maintained`):**
     * Recency score from `LatestPublishedAt` (days since newest release): `≤ 90d` → `100`, `≤ 180d` → `85`, `≤ 365d` → `70`, `≤ 730d` → `45`, `> AbandonedAfterDays` → `15` (and capped `≤ 20`).
     * Cadence bonus/adjustment from releases in last 24 months (at least 2 releases → `+10`, capped at `100`) and OpenSSF Scorecard `Maintained` (`0–10` scaled to `0–100`, weighted `40%` when present alongside `60%` publish recency).
   * **Popularity (`0–100`, `null` when neither downloads nor repo stars/forks are available):**
     * Log10-scaled signal per ecosystem so ecosystems with different scales compare fairly:
       * Monthly downloads (npm/NuGet): `clamp(round(log10(max(1, downloads)) / 6.0 * 100), 0, 100)` (`1,000/mo` ≈ 50, `100,000/mo` ≈ 83, `1,000,000+/mo` = 100).
       * Repo adoption (`stars + 2*forks` from `deps.dev`): `clamp(round(log10(max(1, stars + 2*forks)) / 4.5 * 100), 0, 100)` (`100` ≈ 44, `1,000` ≈ 67, `30,000+` = 100).
     * When both exist: `60%` downloads + `40%` repo adoption; when only one exists: `100%` of the available signal.
   * **Quality (`0–100`, `null` when `Status == NotFound` and no health/license metadata):**
     * Starts at `80` baseline for a publicly indexed package with a valid SPDX license and source repository link (`-15` if license missing/unknown, `-10` if no source repo link).
     * Health penalties (from `package_health` or `deps.dev` `isDeprecated`): `Deprecated` `-35`, `Unlisted` `-30`, `Typosquat` `-50`.
     * When OpenSSF Scorecard engineering checks exist (`Code-Review`, `CI-Tests`, `Pinned-Dependencies`, `Packaging`, `License`): blend `50%` metadata/health score + `50%` normalized Scorecard engineering subscore (`0–100`).
     * Clamped `[0, 100]`.
   * **Overall Package Score (`0–100`):** Weighted average of the **non-null** pillars using fixed weights (`Security: 0.40`, `Quality: 0.25`, `Activity: 0.20`, `Popularity: 0.15`), re-normalized over available pillars.
4. **Project / SBOM Rollup (`ProjectScoreRollup`):**
   * Computed on read (or cached cleanly) from the project's current `ProjectDependencies` joined to `package_scores`:
     * Per-pillar average across scored dependencies (separately reporting `ScoredPackages` / `TotalPackages` coverage %, and highlighting worst-scoring direct/production packages).
     * `Security` pillar at the project level reflects open vulnerability exposure (never masks a Critical/KEV package behind 500 healthy packages: project Security pillar = `min(average, PostureCalculator.Score)`).
   * **Information & prioritization only:** Never modifies `PostureCalculator`, SLA clocks, CRA signals, or CI build gates.
5. **Settings:** Singleton `package_score_settings` (`Enabled` default `true`, `DepsDevEnabled` default `true`, `RegistryDownloadsEnabled` default `true`). When `Enabled = false`, `PackageScoreSync` records `Skipped` and endpoints return `score: null`.

### 3.6 Continuous Advisory Alerting on Stored SBOMs (`SBOM-15`)

1. **Settings (`advisory_alert_settings` singleton):**
   * `MinAlertSeverity` (`AdvisoryAlertThreshold`: `KevOnly`, `Critical` [default], `High`, `Medium`, `Low`).
   * `AlertOnKev` (`bool`, default `true`).
   * `EmailEnabled` (`bool`, default `false` — opt-in; requires `EmailSettings.State == EmailState.Ready`).
   * `NotifyProjectOwnerEmail` (`bool`, default `true` — sends to `Project.OwnerEmail` in addition to `EmailContacts` when `EmailEnabled == true`).
   * `IncludeThirdPartyProjects` (`bool`, default `true`).
2. **Triggering inside `ActiveScanCoordinator` (zero re-scanning required):**
   * Existing `NewCriticalFinding` (`Critical` or `IsKev`) behavior stays intact for backwards compatibility with existing tickets and notifications.
   * For every **new Open** vulnerability finding created by `ActiveScan` — **and** every existing Open finding whose severity transitions from `Unknown` (or below threshold) to `>= MinAlertSeverity` during `ActiveScan` (superseding the "no alert for now" deferral in decision `NVD` when the Admin enables it) — if the project is included (`Origin == FirstParty || IncludeThirdPartyProjects`) and the finding meets `MinAlertSeverity` (or `AlertOnKev && IsKev`):
     * Enqueue one `NewAdvisoryAlert` outbox row (`Destination = 'Portal'`, deduplication key `NewAdvisoryAlert:{FindingId}:{Severity}`) containing `projectId`, `projectSlug`, `projectOrigin`, `vendorName`, `findingId`, `externalId`, `severity`, `isKev`, `packageName`, `packageVersion`, `ecosystem`, `fixedVersion`.
     * Record the affected finding IDs in a per-run alert batch (`advisory_alert_batches` or `AlertBatchId` on `advisory_alert_items`) so `AdvisoryAlerts` sends **at most one batched e-mail per `ActiveScan` run** per recipient group (global `EmailContacts` get a portfolio summary; each `Project.OwnerEmail` gets only their own projects' newly affected components).
   * Suppressed findings never trigger `NewAdvisoryAlert`.
   * E-mail content names counts, severities, affected project names (tagged `[Vendor]` for `ThirdParty`), and links to `/findings` or `/war-room` — never leaking private CRA case details or secrets.

### 3.7 Unified Hub Search & Zero-Day CVE Pivot (`SBOM-16`)

1. **Origin & Vendor Filtering Everywhere:**
   * `GET /api/v1/projects`, `GET /api/v1/packages/search`, and `GET /api/v1/findings` gain optional query parameters `origin` (`first-party` | `third-party`) and `vendor` (case-insensitive substring match against `Project.VendorName`).
   * `GET /api/v1/packages/search` also accepts optional `purl` (parsed via `PackageUrl.TryParse` to exact `(ecosystem, name, optional version)` filter).
   * `PackageUsageProject` gains `Origin` (`ProjectOrigin`) and `VendorName` (`string?`).
2. **Enhanced Zero-Day War Room (`POST /api/v1/incidents/preview` & `/war-room`):**
   * `IncidentQuery.Parse` gains `purl` support (e.g., `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` or without version) in addition to CVE, GHSA, and `package@range`.
   * `IncidentRequest` gains optional `Origin?` (`FirstParty` | `ThirdParty`), `Vendor?`, and `IncludeReleases` (`bool`, default `false`).
   * Each `IncidentProject` in `IncidentPreview` gains `Origin`, `VendorName`, `VendorContactEmail`, and `VendorProductVersion`.
   * Each `IncidentFinding` gains `Reachability` (`ReachabilityStatus?`), `VexStatus` (OpenVEX status from §3.2: `affected` | `not_affected` | `under_investigation`), and `VexJustification` (`string?`) so responders immediately see which affected apps are proven unreachable vs. reachable/unassessed.
   * When `IncludeReleases == true` (restricted to `RequireAppSecAuditor` / `RequireAuditor` / `RequireAdmin` since releases are CRA records; `Dev` receives `releases: []` with a note or `403` if explicitly requested), `IncidentPreview` also returns `AffectedReleases[]` (product name, release version, project slug, package version, isDevOnly) from `ReleasePackages` / `ReleaseFindings` — read-only, never creates tickets or project findings.
   * **Instant Incident Export:** `POST /api/v1/incidents/export` (`RequireDev`) accepts `{ query, origin?, vendor?, format: "csv" | "json" | "openvex" }` and streams a point-in-time impact report (or OpenVEX document across every matched project) with zero manual compilation, audited as `Report.Exported`.

## 4. Data Model (claim `migrations`)

### 4.1 `SBOM-13` — EF Migration `AddProjectOriginAndVendorApiKeyScope`

* **`projects` (new columns):**
  * `Origin` `varchar(16)` not null default `'FirstParty'` (check `ck_projects_origin` in `('FirstParty', 'ThirdParty')`), index `(Origin)`.
  * `VendorName` `varchar(200)` null.
  * `VendorContactEmail` `varchar(256)` null.
  * `VendorProductVersion` `varchar(128)` null.
* **`api_keys` (new column):**
  * `Scope` `varchar(24)` not null default `'Full'` (check `ck_api_keys_scope` in `('Full', 'VendorIngest')`; check `ck_api_keys_vendor_scoped` ensuring `Scope <> 'VendorIngest' OR ProjectId IS NOT NULL`).

### 4.2 `SBOM-14` — EF Migration `AddPackageScores`

* **`package_scores` (new table, entity `PackageScore`):**

| Column | Type | Null | Notes |
| :--- | :--- | :--- | :--- |
| `PackageId` | `uuid` | no | PK and FK → `packages.Id`, `ON DELETE CASCADE` |
| `Status` | `varchar(24)` | no | `Ok`, `Partial`, `NotFound`, `Error` (`ck_package_scores_status`) |
| `SecurityScore` | `smallint` | yes | `0`–`100` |
| `ActivityScore` | `smallint` | yes | `0`–`100` |
| `PopularityScore` | `smallint` | yes | `0`–`100` |
| `QualityScore` | `smallint` | yes | `0`–`100` |
| `OverallScore` | `smallint` | yes | `0`–`100` |
| `ScorecardScore` | `numeric(4,2)` | yes | OpenSSF Scorecard `0.00`–`10.00` |
| `MonthlyDownloads` | `bigint` | yes | From npm / NuGet when available |
| `StarsCount` | `integer` | yes | From `deps.dev` source repo |
| `ForksCount` | `integer` | yes | From `deps.dev` source repo |
| `LatestPublishedAt` | `timestamptz` | yes | Newest release date across all 6 ecosystems |
| `SourceRepoUrl` | `varchar(500)` | yes | Validated `https://` URL only |
| `SourcesJson` | `jsonb` | no | default `'[]'` — e.g. `["osv","deps.dev","scorecard","npm-downloads"]` |
| `FactorsJson` | `jsonb` | no | default `'{}'` — per-pillar explanation items |
| `CheckedAt` | `timestamptz` | no | Last sync attempt |
| `LastError` | `varchar(500)` | yes | Safe summary (no credentials, no raw bodies) |

Indexes: `(CheckedAt)`, `(OverallScore)`, `(SecurityScore)`. Navigation: `Package.Score` (one-to-zero-or-one).

* **`package_score_settings` (new singleton table, entity `PackageScoreSettings`):**
  * `Id (uuid, PK)`, `Enabled (boolean, default true)`, `DepsDevEnabled (boolean, default true)`, `RegistryDownloadsEnabled (boolean, default true)`, `UpdatedBy (varchar(200), null)`, `UpdatedAtUtc (timestamptz, null)`.

### 4.3 `SBOM-15` — EF Migration `AddAdvisoryAlertSettings` + `BackgroundJobs.sql`

* **`advisory_alert_settings` (new singleton table):**
  * `Id (uuid, PK)`, `MinAlertSeverity (varchar(16), not null, default 'Critical')`, `AlertOnKev (boolean, default true)`, `EmailEnabled (boolean, default false)`, `NotifyProjectOwnerEmail (boolean, default true)`, `IncludeThirdPartyProjects (boolean, default true)`, `UpdatedBy (varchar(200), null)`, `UpdatedAtUtc (timestamptz, null)`.
* **`advisory_alert_batches` (new table, tracks batched e-mail digests per `ActiveScan` run):**
  * `Id (uuid, PK)`, `CreatedAt (timestamptz, not null)`, `RecipientScope (varchar(32), not null: 'GlobalContacts' | 'ProjectOwner')`, `RecipientEmail (varchar(256), null)`, `PayloadJson (jsonb, not null)` (summary counts + project/advisory list, never CRA case text), `SentAt (timestamptz, null)`.
* **`BackgroundJobs.sql` (requires `migrations` lock):** Add `'NewAdvisoryAlert'` to the `'Portal'` branch of `outbox_messages."Destination"` (updating the `DO $$` rebuild guard check so existing DBs rebuild the generated column automatically).

## 5. Endpoints

All errors return `ProblemDetails` (or `ValidationProblem` on `400`).

| Task | Method & Route | Auth Policy | Summary |
| :--- | :--- | :--- | :--- |
| `SBOM-12` | `GET /api/v1/reports/vex/{projectId:guid}` | `RequireDev` | Instant standalone VEX download (`format=cdx-vex\|openvex`, `sbomSerialNumber?`, `includeResolved=false`). `200`, `400`, `404`. |
| `SBOM-12` | `GET /api/v1/releases/{id:guid}/vex` | `RequireAppSecAuditor` | Standalone VEX for a CRA release (`format=cdx-vex\|openvex`). `200`, `400`, `404`. |
| `SBOM-12` | `GET /api/v1/projects/{slug}/exports/sbom` | `RequirePipeline` | Automated CI SBOM export (`format=cyclonedx\|spdx\|spdx3`). Rejects `VendorIngest` keys (`403`). `200`, `400`, `403`, `404`. |
| `SBOM-12` | `GET /api/v1/projects/{slug}/exports/vex` | `RequirePipeline` | Automated CI standalone VEX export (`format=cdx-vex\|openvex`, `sbomSerialNumber?`). Rejects `VendorIngest` keys (`403`). `200`, `400`, `403`, `404`. |
| `SBOM-13` | `POST /api/v1/sbom-imports` (changed) | `RequireSbomIngest` | Now accepts `VendorIngest` keys (scoped to one `ThirdParty` project, `createProject` forbidden) plus optional `productVersion`. `201`, `400`, `403`, `404`, `409`, `413`, `422`. |
| `SBOM-13` | `POST /api/v1/api-keys` (changed) | `RequireAdmin` | Accepts optional `scope: "Full" \| "VendorIngest"` (default `"Full"`). Returns `scope` in list/create/rotate responses. |
| `SBOM-13` | `POST /api/v1/projects`, `PUT /api/v1/projects/{id}` (changed) | `RequireAdmin` | Accept `origin` (`FirstParty`\|`ThirdParty`), `vendorName`, `vendorContactEmail`, `vendorProductVersion`. |
| `SBOM-13` | `GET /api/v1/projects/{id}/onboarding` (changed) | `RequireDev` | For `ThirdParty` projects, includes vendor `tromba sbom push` CLI snippet (file mode and `--generate` mode) alongside standard CI templates. |
| `SBOM-14` | `GET /api/v1/package-scoring/settings` | `RequireDev` | Returns `PackageScoreSettingsResponse`. |
| `SBOM-14` | `PUT /api/v1/package-scoring/settings` | `RequireAdmin` | Updates scoring switches; audited as `PackageScoring.SettingsUpdated`. |
| `SBOM-14` | `GET /api/v1/projects/{id}/score-summary` | `RequireDev` | Returns 4-pillar rollup (`Security`, `Activity`, `Popularity`, `Quality`, `Overall`, `ScoredPackages`, `TotalPackages`, `OldestCheckedAt`, worst-scoring packages). `200`, `404`. |
| `SBOM-14` | `GET /api/v1/projects/{id}/dependencies` & `GET /api/v1/packages/search` (changed) | `RequireDev` | Add optional `PackageScoreInfo? Score` on items + `maxScore` / `sort=score` filters. |
| `SBOM-15` | `GET /api/v1/advisory-alerts/settings` | `RequireDev` | Returns `AdvisoryAlertSettingsResponse`. |
| `SBOM-15` | `PUT /api/v1/advisory-alerts/settings` | `RequireAdmin` | Updates `MinAlertSeverity`, `AlertOnKev`, `EmailEnabled`, `NotifyProjectOwnerEmail`, `IncludeThirdPartyProjects`. Audited as `AdvisoryAlerts.SettingsUpdated`. |
| `SBOM-16` | `POST /api/v1/incidents/preview` (changed) | `RequireDev` | Accepts `purl`, `origin`, `vendor`, `includeReleases` (Auditors/Admins only); returns `origin`, `vendorName`, `reachability`, `vexStatus`, `vexJustification`, `affectedReleases`. |
| `SBOM-16` | `POST /api/v1/incidents/export` | `RequireDev` | Streams CSV, JSON, or OpenVEX v0.2.0 impact pack for any War Room query. Audited as `Report.Exported`. |

## 6. Background Jobs

* **New job `PackageScoreSync` (`SBOM-14`):**
  * **Advisory lock key:** **`728391058`** (reserved as the next free key in `plan/specs/background-jobs.md` §3.1; registered there in the `SBOM-14` PR as `AdvisoryLockKeys.PackageScoreSync`).
  * **Config (`BackgroundJobs:PackageScoreSync:`):** `Enabled` (`true`), `IntervalHours` (`12`), `RunOnStartup` (`false`), `RefreshHours` (`48`), `ErrorRetryHours` (`6`), `MaxPackagesPerRun` (`1000`), `MaxConcurrency` (`4`).
  * **External base URLs (`Scanning:`):** `DepsDevBaseUrl` (`https://api.deps.dev/v3/`), `NpmDownloadsBaseUrl` (`https://api.npmjs.org/downloads/point/last-month/`), `NuGetSearchBaseUrl` (`https://azuresearch-usnc.nuget.org/query`), all overridable for tests.
  * **Manual run:** yes (`POST /api/v1/admin/jobs/PackageScoreSync/run`).
  * **Triggers:** `Scheduled`, `Manual`, `SbomImport`, `ScanUploaded` (woken via new `IPackageScoreNotifier` when a baseline-moving ingest introduces unscored packages).
  * **HTTP discipline:** All `deps.dev` and registry calls run outside DB transactions with 20 s timeout, per-host concurrency cap (`4`), `429 Retry-After` honor once then host circuit-break for the run, and source-repo deduplication (one `/v3/projects/{repo}` call per distinct repo across all packages). Writes batched upserts of 200 rows. `job_runs.ItemsProcessed` = packages scored (`Ok` or `Partial` or `NotFound`).
* **Extended job `ActiveScan` (`SBOM-15`):** No new lock key. Enqueues `NewAdvisoryAlert` outbox rows and calls `AdvisoryAlerts.EnqueueAsync` at the end of the run to queue batched e-mails via `EmailReminders` (`EmailReminder` destination, delivered by `OutboxDispatcher`).

## 7. UI

1. **Reports Center (`/reports`, `SBOM-12`):** Under **SBOM & Interop**, add **CycloneDX 1.6 VEX JSON** and **OpenVEX 0.2.0 JSON** export actions and saved snapshot support next to CycloneDX 1.6, SPDX 2.3, and SPDX 3.0.1. Show a short hint when reachability has not been uploaded for the selected project ("VEX statements will mark unanalyzed vulnerabilities as `under_investigation` / `in_triage`"). Under `/compliance` → Releases, add a **Download VEX** menu (CycloneDX VEX / OpenVEX).
2. **First-Party vs. Vendor Inventory (`SBOM-13`):**
   * `/admin/projects` (`ProjectFormModal`): **Origin** selector (`First-party` / `Third-party (Vendor)`) + optional **Vendor Name** and **Vendor Contact Email** fields.
   * `/projects`: Origin filter tabs/dropdown (`All`, `First-party`, `Third-party / Vendor`), vendor badge on each card/row, and vendor filter.
   * Project **Settings & Onboarding** tab: when `Origin == ThirdParty`, show a **Mint Vendor Push Key** (`VendorIngest` scope) button and copyable `tromba sbom push` CI instructions (`file` and `--generate` variants).
3. **4-Pillar Scoring (`SBOM-14`):**
   * Project Detail header & **SBOM Dependencies** tab: 4 compact score pills (**Security**, **Activity**, **Popularity**, **Quality**, 0–100 or "—") with tooltip/popover showing factor breakdown (`FactorsJson`), Scorecard link when public, and coverage count (`N / M` scored).
   * `/packages`: 4-pillar score column + sort by lowest overall/pillar score.
   * `/admin/feeds`: **Package Scoring (`PackageScoreSync`)** card with `Enabled`, `DepsDevEnabled`, `RegistryDownloadsEnabled` toggles, last run status, and **Run now** button (hidden from non-Admins; all scoring UI hidden when `Enabled = false`).
4. **Continuous Alerting (`/admin/feeds`, `SBOM-15`):**
   * **Continuous SBOM Alerts** card (Admin): `MinAlertSeverity` select (`KEV only`, `Critical`, `High`, `Medium`, `Low`), `EmailEnabled` toggle (shows warning if SMTP is not `Ready`), `NotifyProjectOwnerEmail` toggle, and `IncludeThirdPartyProjects` toggle.
   * Notification bell (`/notifications`): render `NewAdvisoryAlert` grouped per project & day with `[Vendor]` badge when `ThirdParty`.
5. **Hub Search & War Room Pivot (`/packages` & `/war-room`, `SBOM-16`):**
   * `/packages`: Origin filter (`All` / `First-party` / `Vendor`), Vendor filter, `purl` input support, and inline hint/shortcut when the user enters a CVE/GHSA ("Pivot in War Room →").
   * `/war-room`: Origin & Vendor filters, **Include CRA Releases** checkbox (Auditors/Admins), per-project origin/vendor badge, per-finding **Reachability & VEX** pill (`Affected` / `Not affected (unreachable)` / `Under investigation`), and **Export Impact (CSV / JSON / OpenVEX)** dropdown.

## 8. Audit, Security & Observability

* **Audit actions (`AuditLogs`):**
  * Existing `Report.Exported` reused for VEX exports (`ReportType: "vex"`, `Format: "cdx-vex" | "openvex"`), pipeline SBOM/VEX exports (with `ApiKeyId`), and War Room incident exports (`ReportType: "incident-impact"`).
  * Existing `ApiKey.Created` / `ApiKey.Rotated` include `Scope` (`Full` | `VendorIngest`).
  * New `PackageScoring.SettingsUpdated` (old/new toggles).
  * New `AdvisoryAlerts.SettingsUpdated` (old/new threshold & toggles).
* **Security invariants:**
  * `VendorIngest` keys can **only** call `POST /api/v1/sbom-imports` for their single bound `ThirdParty` project. They can never read `GET /api/v1/policy`, suppressions, other projects, exports, or AI routes.
  * API keys are never logged, cached to disk, or written to reports/SBOMs/VEX files.
  * `PackageScoreSync` sends only public `(ecosystem, name, version)` coordinates to `deps.dev` and public registries — never project names, repository URLs, or internal metadata. `SourceRepoUrl` from external APIs is validated to `https://` before storage and rendered with `rel="noopener noreferrer"`.
  * `OwnerEmail` and `VendorContactEmail` are never written into exported SBOMs or VEX documents.
* **Metrics & logs:**
  * Bounded counter `tromba.package_scoring.fetches` with tags `source` (`deps_dev`, `npm_downloads`, `nuget_search`) and `outcome` (`ok`, `not_found`, `error`, `rate_limited`). No package names in metric tags.
  * `Information` summary logs per `PackageScoreSync` run and per `AdvisoryAlerts` batch; per-package `404`s at `Debug` only.

## 9. Docs to Update

* `SBOM-11`: `cli/docs/` (SBOM & VEX guide covering CycloneDX 1.6, SPDX 2.3/3.0.1, `cdx-vex`, `openvex`, `--sbom-clean`, CI examples).
* `SBOM-12`: new `docs/vex.md` (VEX formats, reachability mapping table, pipeline export API, EO 14028 / CRA / FedRAMP / PCI DSS / FDA evidence mapping with honest limits), add row to `docs/README.md`, update `docs/reporting.md` and `docs/sbom-import.md` (SPDX 3.0.1 import), add contract note `contracts/YYYY-MM-DD-pipeline-sbom-vex-export.md` and update `contracts/README.md`.
* `SBOM-13`: update `docs/sbom-import.md` (vendor SBOM push workflow & `tromba sbom push`), `docs/projects.md` (first-party vs. third-party origin), `docs/scan-upload.md` (`VendorIngest` key scope), `plan/ARCHITECTURE.md`, `contracts/README.md`, and add `contracts/YYYY-MM-DD-vendor-sbom-push.md`.
* `SBOM-14`: new `docs/package-scoring.md` (4-pillar methodology, `deps.dev`/Scorecard/registry sources, private package nullability, settings), add row to `docs/README.md`, update `docs/background-jobs.md`, `plan/specs/background-jobs.md` (job row, config, lock key `728391058`), and `plan/ARCHITECTURE.md`.
* `SBOM-15`: update `docs/background-jobs.md`, `docs/email.md`, `docs/notifications.md`, and `plan/ARCHITECTURE.md`.
* `SBOM-16`: update `docs/war-room.md` and `docs/projects.md`.

## 10. Acceptance Criteria

**`SBOM-11` (CLI SBOM & VEX):**
1. `CycloneDxRendererTests`: CLI `cyclonedx-json` output validates against official `bom-1.6.schema.json`; with `--sbom-clean`, `vulnerabilities` is omitted; deterministic `serialNumber` is identical across identical runs.
2. `SpdxRendererTests`: CLI `spdx-json` (2.3) and `spdx3-json` (3.0.1) outputs validate against official SPDX 2.3 and SPDX 3.0.1 JSON schemas for NuGet and npm projects, with hashes, direct/transitive edges, licenses, and zero vulnerability data.
3. `VexRendererTests`: CLI `cdx-vex` validates against `bom-1.6.schema.json` (with `bom-link` referencing the paired CycloneDX SBOM `serialNumber` when emitted together) and `openvex` validates against OpenVEX v0.2.0 schema; every row of the §3.2 reachability/suppression table produces the exact expected state and justification (including KEV + unreachable → `in_triage` / `under_investigation`).
4. A single `tromba scan . --reachability --sbom-clean --emit cyclonedx-json=sbom.cdx.json --emit spdx3-json=sbom.spdx3.json --emit cdx-vex=vex.cdx.json --emit openvex=vex.openvex.json` produces all four valid files with exit code matching policy. `dotnet build -c Release` and affected CLI tests pass.

**`SBOM-12` (Portal VEX, SPDX 3.0.1 import & pipeline export):**
5. `VexExportTests` (unit + integration): `GET /api/v1/reports/vex/{projectId}?format=cdx-vex` and `?format=openvex` validate against CycloneDX 1.6 and OpenVEX v0.2.0 schemas, agree with §3.2 across all reachability & approved-suppression cases, ignore pending/expired suppressions, exclude license findings, and never leak `OwnerEmail` or reviewer notes.
6. `ReportingWorkspaceTests`: `cdx-vex` and `openvex` work in `/reports` workspace for single-project SBOM reports and reject org-wide requests (`400`); `GET /api/v1/releases/{id}/vex` works for `AppSecAuditor`/`Admin` and returns `403` for `Dev`.
7. `PipelineExportTests`: standard project-scoped pipeline key exports SBOM (`cyclonedx`, `spdx`, `spdx3`) and VEX (`cdx-vex`, `openvex`) for its project (`200`, audited) and gets `403` for another project; `VendorIngest` key gets `403`.
8. `SbomParserTests`: `SbomParser` imports an SPDX 3.0.1 JSON-LD file exported by `Spdx3Builder` (and CLI `SBOM-11`) and recovers the same packages, directness, `DependencyPath`, hashes, and SPDX licenses.

**`SBOM-13` (Unified first-party/vendor inventory & `VendorIngest`):**
9. `VendorIngestAuthTests` (integration): creating a `VendorIngest` key without `ProjectId` or for a `FirstParty` project returns `400`; for a `ThirdParty` project returns `201`. Using that key: `POST /api/v1/sbom-imports` for its bound project returns `201` (updates `VendorProductVersion` when passed); `createProject=true` or another project returns `403`; `GET /api/v1/policy`, `POST /api/v1/policy/packages`, `POST /api/v1/policy/sync`, `POST /api/v1/scans`, `GET /api/v1/projects/{slug}/exports/sbom` all return `403`.
10. `SbomPushCommandTests` (CLI): `tromba sbom push <file>` and `tromba sbom push --generate <dir>` post multipart SBOMs to `POST /api/v1/sbom-imports`, never call `/api/v1/policy`, never print the API key, and exit `0` on `201` / `2` on error.
11. Migration `AddProjectOriginAndVendorApiKeyScope` applies and reverts cleanly; existing projects default to `FirstParty` and existing keys to `Full`. UI supports creating/filtering `ThirdParty` projects and minting `VendorIngest` keys.

**`SBOM-14` (4-pillar package & SBOM scoring):**
12. `PackageScoreCalculatorTests` (unit): deterministic 0–100 calculation for Security, Activity, Popularity, Quality, and Overall across all edge cases (KEV, `MAL-` malware = 0, deprecated/typosquat penalties, Scorecard blending, missing downloads/repo producing `null` without penalizing private packages).
13. `PackageScoreSyncTests` (integration with fake `deps.dev` + registry HTTP clients): scores packages across all 6 ecosystems (`nuget`, `npm`, `pypi`, `maven`, `go`, `cargo`) identically for CLI-fed and SBOM-imported projects; `404` private packages get Security score only and `null` for Activity/Popularity/Quality; `429` circuit-breaks the host cleanly; job runs under advisory lock key `728391058` (verified unique in `backend/src`) and never alters findings, SLA, or `PostureCalculator`.
14. `GET /api/v1/projects/{id}/score-summary` returns identical 4-pillar rollup structure for both first-party and imported SBOM projects; disabling scoring via `PUT /api/v1/package-scoring/settings` (`RequireAdmin`, audited) skips the job and hides scoring UI.

**`SBOM-15` (Continuous advisory alerting on stored SBOMs):**
15. `AdvisoryAlertTests` (integration): setting `MinAlertSeverity = High` and `EmailEnabled = true` (`RequireAdmin`, audited), then running `ActiveScan` when a new `High` advisory matches a component already in an imported/vendor SBOM (no new scan upload) enqueues `NewAdvisoryAlert` (`Portal` notification) and one batched e-mail to `EmailContacts` and `Project.OwnerEmail` (if set). Running `ActiveScan` again with no new advisories sends zero duplicates. Suppressed findings send no alert. `BackgroundJobs.sql` updates `outbox_messages."Destination"` cleanly on an existing DB.

**`SBOM-16` (Unified search & War Room CVE pivot):**
16. `IncidentResponseTests` & `IngestionReadEndpointsTests` (integration): `GET /api/v1/packages/search?origin=third-party&vendor=Acme` and `?purl=pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` return only matching applications with origin and vendor metadata.
17. `POST /api/v1/incidents/preview` for a CVE returns both first-party and third-party projects with `Origin`, `VendorName`, per-finding `Reachability`, `VexStatus`, and (when `includeReleases=true` for Auditors/Admins) affected CRA releases. `POST /api/v1/incidents/export` with `format=openvex` returns a schema-valid OpenVEX v0.2.0 document covering the matched applications.
18. Verification: `dotnet build` and affected test classes pass for `backend/` and `cli/`; OpenAPI client regenerated (`frontend/src/api/schema.d.ts`) where endpoints changed; `npm run typecheck`, `npm test`, and `npm run build` pass in `frontend/`.

## 11. Out of Scope / Follow-ups

* **Native CLI scanners for Python, Java, Go, and Rust:** today those ecosystems enter the portal via `tromba sbom push <file>` (or `POST /api/v1/sbom-imports`); native CLI lockfile parsers need their own spec.
* **Importing vendor VEX documents:** storing vendor-supplied VEX statements as *advisory evidence* beside findings (never auto-suppressing buyer risk without Auditor review).
* **CSAF 2.0 VEX export** and **CycloneDX 1.7** once tooling adoption stabilizes.
* **Policy gates on Activity / Popularity / Quality scores** (e.g., blocking packages with Quality < 40): needs a separate governance decision.
* **Cryptographic signing / DSSE attestation** of exported SBOM + VEX bundles (Sigstore/Cosign or org signing key).
* **Automated CRA release creation from CI pipelines** (already tracked as follow-up in `plan/specs/cra.md` §11).

## 12. As Built

**`SBOM-11` (2027-01-02):**

* A clean build gives `statements: []` in OpenVEX as §3.1 asks. The official OpenVEX schema has `minItems: 1`, so a strict validator rejects that one document. Documented in `cli/docs/output-formats.md`.
* The mapping of §3.2 also applies to the `analysis` embedded in the CycloneDX SBOM. A finding without a reachability verdict now has `in_triage` there; before it had no `analysis`.
* `affected` needs an `action_statement` in OpenVEX. When no fixed version is known it says so.
* KEV data is optional in the CLI. "KEV not checked" counts like KEV: an unreachable vulnerability stays `in_triage`. A VEX format with `--reachability` loads KEV by default.
* A VEX document names its gaps (incomplete assessment, excluded advisories or packages) in `tromba:vex-incomplete` or in OpenVEX `tooling`.
* VEX documents always cover every active and suppressed finding. Display filters do not apply.
* `--sbom-clean` also leaves out finding counts, filters and health signals, so a new advisory does not change the SBOM.
* SPDX 2.3 has no completeness field. An incomplete SBOM says so in the document comment and in a `DEPENDS_ON NOASSERTION` relationship.
* The acceptance tests are in one class, `SbomVexTests`. The site sample `cli/site/samples/sbom.cdx.json` is still 1.5 until the next capture.

**`SBOM-12` (2027-01-02):**

* `VexMapper`, `VexDocument` and `PackageUrl` are in `backend/src/TrombaPortal.Infrastructure/` (`Vex/`, `Packages/`), because Integrations and Ingestion both need them and do not reference each other. `VexDocument` writes both formats; there are no separate builder classes.
* The details carry the kind, reason and end date of a suppression, but not who asked or reviewed (§3.2 table says "author"; invariant 2 forbids reviewer data). Links and e-mail addresses in free text are removed.
* A finding counts as compared with KEV only after a completed Active Scan run that checked its project after the finding appeared. Until then an unreachable one stays `in_triage`. An `ExploitationSignal` counts as KEV too.
* Documents say when the scan or the release was incomplete, as the CLI does.
* A release judges a vulnerability with reachability from the project only when the verdict is for the released commit.
* Acceptance 8: `DependencyPath` survives for files from the CLI. Files from `Spdx3Builder` have no links between indirect packages, because the portal does not store them.
* The reachability hint in `/reports` is always shown, because the page does not know whether a verdict was uploaded.
* Acceptance 7, `VendorIngest` keys: that scope comes with `SBOM-13`, which has to add the test.

**`SBOM-14` (2027-01-02):**

* The names of private packages do go to deps.dev and the registries: only a `404` tells that a package is private. §3.5 "zero private data egress" holds for project data only. `docs/package-scoring.md` says so, and the sources can be turned off.
* The security part of every scored package is recalculated in each run, also when its public data is not due. A new vulnerability therefore shows in the score after at most one interval. Public data waits for `RefreshHours`.
* `PackageScoreSync` has a queue of its own, so that it does not hold up the Active Scan after an import.
* One advisory that two projects name by different IDs counts once. Suppressions do not count, because they are about one project.
* NuGet only gives the total of all downloads. Without a known first release there is no monthly number.
* A package that deps.dev does not know but package health does is not `NotFound`. It gets the scores that its data allows.
* `ScorecardSecurity` in `FactorsJson` keeps the Scorecard part, so that the recalculation needs no lookup.

**`SBOM-13` (2027-01-02):**

* A vendor key gets the same `403` for another project and for one that does not exist. `projectName`, `defaultBranch` and `repositoryUrl` from a vendor are ignored. The origin of the project is checked at every import, so a key that outlives a change of origin is useless.
* Changing a project to first-party removes the vendor data. A `PUT` without `origin` keeps all of it.
* Going back to the schema before revokes the vendor keys, because without the scope column they would be full pipeline keys.
* The `origin` and `vendor` filters of `GET /api/v1/projects` (§3.7.1) are here, because the project list needs them. Packages and findings get theirs with `SBOM-16`.
* `tromba sbom push` needs the project name from the flag or `TROMBA_PORTAL_PROJECT` and never guesses it. `--generate` sends nothing when the inventory is incomplete.
* A license that an SBOM of a third-party project names is kept on that project only, not on the package that other projects share.
* Retries cover `429`, `502`, `503`, `504` and connection errors, as for scans, and not `500`.
* Acceptance 7 of `SBOM-12` for vendor keys is covered by `VendorIngestAuthTests`.

**`SBOM-15` (2027-01-02):**

* E-mails give counts and a link and name no project, vendor, package or vulnerability (owner decision 2027-01-02). §3.6 asked for project names, which the rule of `plan/specs/email.md` for all portal e-mail forbids.
* `advisory_alert_batches` has `Id`, `CreatedAt`, `RecipientEmail` (null for the contacts) and `FindingIds`. The text is made from the findings when the e-mail is sent, so solved findings are left out. The outbox row already says whether and when it was sent, so there is no `SentAt`.
* A stored finding alerts when its severity rises from below the limit. One that becomes KEV-listed does not alert here, because `KnownExploited` tells about it already.
* `KevOnly` alerts on KEV also when `AlertOnKev` is off.
* `/notifications` leaves out a `NewAdvisoryAlert` when the same run raised `NewCriticalFinding` for the finding. The outbox has both.
* An alert is mailed by the first run that can send e-mail, if it is newer than the last e-mail and the last change of the settings. A failed run therefore loses nothing.
* E-mail can only be switched on while the mail server is set up (`400` otherwise).

**`SBOM-16` (2027-01-02):**

* The War Room page stays in `frontend/src/features/findings/`. `IncidentPivotTests` and `IncidentTests` cover acceptance 16 and 17, including the OpenVEX schema.
* Explicitly asked releases give `403` to everyone below AppSec Auditor, and to personal access tokens. Without the request `affectedReleases` is null.
* `GET /packages/search` needs one of `name`, `purl`, `origin`, `vendor`, or a health or score filter. With `origin` or `vendor` it lists only the projects that match.
* A search by Package URL covers all six ecosystems and compares versions of PyPI, Maven, Go and Cargo as text. Ranges stay npm and NuGet only.
* An advisory search finds packages of other ecosystems through recorded findings. Provider ranges are still npm and NuGet only.
* The export is not stored. An OpenVEX export without a statement is refused, because the OpenVEX schema needs one.
* `VexFacts` (Infrastructure) holds what reports and the War Room both need to judge a finding. `CsvText` and `ProjectOriginFilter` moved to Infrastructure for the same reason.
