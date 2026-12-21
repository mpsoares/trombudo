# Monorepo Components — Portal Ingest Contract (`COMP-01`)

* **Change:** Extended `POST /api/v1/scans`:
  * Request (`CreateScanRequest`): added optional `scanRoot` (repository-relative path, `""` for root, max 1024 chars) and `components[]` (`path`, `kind`, `ecosystem`, `name`, `solutions[]`, `workspaceRoot`, `classification`, `classificationReason`; max 5000 entries).
  * Request (`ScanPackageInput`): added optional `components[]` (`path`, `isTransitive`, `isDev`; max 5000 entries per package).
  * Response (`CreateScanResponse`): added optional `components` (`ComponentOutcome`: `scanRoot`, `reported`, `created`, `reactivated`, `removed`, `outOfCoverage`, `baselineMoved`; `null` for legacy scans).
  * Baseline rule: once a project has any active component other than `Unattributed`, a legacy scan without `components` is recorded (`201`, `defaultBranchUpdated: false`) with a warning and does not change the baseline. Partial scans (`scanRoot != ""`) update only components under `scanRoot` (and reported components), leaving out-of-coverage components and findings untouched.
  * Unknown `components[].kind` (`Other`) and `components[].classification` (`Production`), invalid paths, and unmatched `packages[].components[].path` references are handled tolerantly with aggregated `warnings[]` (never `400`).
* **Side:** Portal (`COMP-01`, spec: `plan/specs/monorepo-components.md`).
* **Compatibility:**
  * **Old CLI → New Portal:** On projects with no active components other than `Unattributed`, behaves identically to before (full replace, keeping `Unattributed` in sync). On projects tracked by real components, the scan is recorded (`201`) with a warning and leaves the baseline unchanged so an older CLI's sub-folder scan cannot overwrite the repository.
  * **New CLI (`CLI-04`) → Old Portal:** All new fields are optional; older portals ignore unknown JSON properties and continue using flat `packages[]` and package-level scope flags.
