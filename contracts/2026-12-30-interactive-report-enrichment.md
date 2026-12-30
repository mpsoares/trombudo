# 2026-12-30 — Interactive Report Enrichment Fields on `POST /api/v1/scans`

- **Change:** Added optional enrichment fields to `POST /api/v1/scans`:
  - `packages[].dependencyPath` (`string[]?`) and `packages[].components[].dependencyPath` (`string[]?`): shortest transitive introduction chain from the component manifest to the package (max 16 hops × 200 chars).
  - `findings[].summary` (`string?`): short advisory summary (max 500 chars).
  - `findings[].cvssScore` (`decimal?`): numeric CVSS base score in `0.0..10.0`.
- **Side:** Both Portal (`backend/src/Modules/Ingestion/Contracts/IngestionContracts.cs`, `ScanIngestionService.cs`, `ComponentIngestion.cs`) and CLI (`cli/src/Tromba.Core/Portal/PortalClient.cs`), under task `REP-09` (`plan/specs/interactive-reports.md`).
- **Compatibility:**
  - **Old CLI with new Portal:** All new fields are optional and default to `null`. Existing scans continue to ingest unchanged; `ActiveScan` backfills `summary` and `cvssScore` from OSV/NVD hydration.
  - **New CLI with old Portal:** ASP.NET Core `System.Text.Json` ignores unknown JSON properties by default, so older portals accept payloads from the updated CLI without error.
  - **Tolerant reader:** Out-of-range `cvssScore` values are ignored with a `warnings[]` entry rather than failing the scan upload; `summary` and `dependencyPath` entries are sanitized and truncated to their bounds.
