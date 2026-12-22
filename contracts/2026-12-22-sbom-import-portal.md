# Contract Note: SBOM Import (`SBOM-01`)

- **Date:** 2026-12-22
- **Task:** `SBOM-01` (`plan/specs/sbom-import.md` §3.7)
- **Side changed:** Portal (`backend/`)

## Surface Affected

- `POST /api/v1/scans` (`CreateScanRequest.source` OpenAPI enum `ScanSource`):
  - Added enum value `SbomImport` (`2`).
  - Clients are not expected to send `source: "SbomImport"` to `POST /api/v1/scans`. If a client does, `ScanRequestReader` normalizes it to `CI` and adds the warning: `"source 'SbomImport' is set only by the portal's SBOM import; read as CI."`
- The two new multipart endpoints (`POST /api/v1/projects/{id}/sbom-imports` and `POST /api/v1/sbom-imports`) are portal/general-pipeline endpoints and are **not** CLI-facing (not added to `contracts/README.md`).
- `GET /api/v1/policy`, `POST /api/v1/projects/{slug}/reachability`, and `cli/schemas/*.json` are unchanged.

## Compatibility

- **CLI impact:** None. No CLI change is needed; the CLI only sends `source: "CI"` (or omits `source`).
- **Backwards compatibility:** Existing CLIs and older portals remain fully compatible because the CLI never sends `SbomImport`.
