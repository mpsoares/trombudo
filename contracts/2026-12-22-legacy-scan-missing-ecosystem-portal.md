# Contract Note: Legacy Scans and Missing Ecosystems (`ING-04`)

- **Date:** 2026-12-22
- **Task:** `ING-04` (`plan/specs/monorepo-components.md` §3.4.8, decision `MONO-COMP-ECO`)
- **Side changed:** Portal (`backend/`)

## Surface Affected

- `POST /api/v1/scans`: no change to the request or response shape. Behavior changes for scans without `components` on projects that are not tracked by component:
  - An ecosystem the scan reports is replaced as before.
  - An ecosystem the baseline has and the scan reports no package for keeps its packages. Its unlisted findings stay open with `isUnconfirmed: true` and count in `summary.unconfirmedFindings` instead of `summary.resolvedFindings`.
  - The response `warnings` names the ecosystems that were kept.
- This replaces "behaves identically to before (full replace)" in `2026-12-21-monorepo-components-portal.md` for old CLIs.
- SBOM imports, `GET /api/v1/policy`, `POST /api/v1/projects/{slug}/reachability` and `cli/schemas/*.json` are unchanged.

## Compatibility

- **CLI impact:** None. Scans with `components` (`CLI-04` and later) are unaffected.
- **Old CLIs:** uploads still return `201`. An old CLI can no longer clear a whole ecosystem; a component-aware scan from the repository root does.
