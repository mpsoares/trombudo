# Monorepo Components — CLI Upload Contract (`CLI-04`)

* **Change:** Updated `PortalClient.BuildUploadRequest` and `PortalContext.Resolve` (`cli/src/Tromba.Core/Portal/PortalClient.cs`, `cli/src/Tromba.Core/Discovery/ComponentDiscovery.cs`, `cli/src/Tromba.Core/Engine/TestProjectDetector.cs`):
  * `POST /api/v1/scans` payload now sends top-level `scanRoot` (Git work-tree relative path, `""` at root), `components[]` (`path`, `kind`, `ecosystem`, `name`, `solutions[]` from `.sln`/`.slnx` in target + ancestors up to Git root, `workspaceRoot` for npm workspaces, `classification`, `classificationReason`), and `packages[].components[]` (`path`, `isTransitive`, `isDev`).
  * `packages[]` now also populates derived `isDev` and `isTestProject` fields for compatibility with portals before `COMP-01`.
  * Local slug fallback uses the repository root directory name (`ProjectSlugSource = "repository directory name"`) when the scan target is inside a Git work tree (unchanged for root scans and outside Git).
  * No new CLI flags, env vars, or exit codes; report and config schemas (`cli/schemas/`) unchanged.
* **Side:** CLI (`CLI-04`, spec: `plan/specs/monorepo-components.md`).
* **Compatibility:**
  * **New CLI (`CLI-04`) → Old Portal (before `COMP-01`):** All new fields are optional; older portals ignore unknown JSON properties and continue using `packages[]` (which now also carry `isDev`/`isTestProject`).
  * **New CLI (`CLI-04`) → New Portal (`COMP-01`+):** Portal tracks components, solution groupings, and partial-scan coverage under `scanRoot`.
