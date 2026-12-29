# Reporting Workspace (`REP-01`)

Status: built
Owner: backend / frontend / worker
Scope: Dedicated `/reports` section with CLI-level report parity, normalized `ReportModel`, and async generation/cleanup jobs integrated with `BG-01`.

## Bug sprint 2 (`BUG-02`)

- Report selectors must reach every active project, distinguish failed lookups from empty lists and identify unavailable selections. All finding severities must be selectable.
- History must page consistently, recover when filters shrink the last page, and reflect download expiry before storage cleanup. Reads must leave cleanup work intact.
- Admins must be able to edit a loaded retention value and save only whole days from 1 through 365. A failed read must never substitute a writable default.
- Verify with tied sort keys and expired artifacts in PostgreSQL, plus a browser portfolio beyond one page, failed requests, history changes and retention edits.

## Original scope

**Baseline (2026-12-18):** `/reports` already exists (`ReportsCenterPage`, any signed-in role) over synchronous endpoints in `ComplianceReportEndpoints` (`RequireDev`): `GET /api/v1/reports/sbom/{projectId}` (`cyclonedx-json`, `spdx-json`, `csv`), `.../third-party-notices/{projectId}` (`html`, `markdown`), `.../executive` (`html`, `markdown`, `json`), `.../findings/export` (`csv`, `sarif`, `json`) and `.../suppressions/register` (`html`, `csv`). There is no `ReportModel`, no PDF, no stored `ReportArtifacts`, and no `ReportGenerator` / `ReportCleanup` job. `REP-01` extends this surface; it does not replace it, and the existing endpoints must keep working.

**Wiring `ReportGenerator` / `ReportCleanup` into `BG-01`:**
- Add `BackgroundJobs:ReportGenerator` and `BackgroundJobs:ReportCleanup` settings (`Enabled`, plus `PollSeconds` or `IntervalHours`) in `PortalJobs`.
- Add both to the manual-run allow-list of `POST /api/v1/admin/jobs/{jobName}/run`, which today accepts only `FeedSync`, `ActiveScan` and `ReportsDigest`.
- Both must appear in `GET /api/v1/admin/jobs` and write `JobRuns`, each under its own advisory lock.

## 1. Goals & Non-Goals

### Goals
- Provide a dedicated `/reports` workspace with parity to the Tromba CLI's richer reporting capabilities.
- Use a single normalized `ReportModel` shared across renderers (HTML, PDF, JSON, CSV, SARIF, CycloneDX/SPDX, `NOTICE.txt`).
- Run heavy/multi-project report generation and expired-artifact cleanup as two distinct jobs reusing the `BG-01` scheduler (`JobRuns` + `pg_try_advisory_lock`).

### Non-Goals
- Building a custom drag-and-drop BI/query builder.
- Duplicating report business logic across separate UI export handlers.

## 2. Report Types (`/reports`)
1. **Executive Summary:** Security posture by project or `ProjectGroup`, trend (new vs. resolved), SLA/MTTR, top risks (KEV/EPSS + reachable), remediation coverage. Links to Executive Digest (`P3-09`).
2. **Technical / Vulnerabilities (CLI Parity):** Severity, reachability (`reachable` / `unreachable` / `unknown`), CVSS/EPSS/KEV, `fixedVersion`, `isDev` / `isTestProject` / `excluded`, VEX status (`kind`, justification, expiration).
3. **License & Compliance:** License inventory, `licenseSource`, `obligations`, `curation`, policy violations, and `NOTICE` / attribution file generation.
4. **SBOM & Interop:** CycloneDX / SPDX (when available) and SARIF exports.
5. **History & Snapshots:** Previously generated on-demand and scheduled reports with applied filters, `sourceRevision` / `assessmentId`, author, and download link.

## 3. Supported Formats
- **HTML** (self-contained / printable, matching CLI styling)
- **PDF** (rendered from the same HTML template)
- **JSON / CSV** (automation / spreadsheets)
- **SARIF / CycloneDX / NOTICE.txt** (security & compliance tooling)

## 4. Background Jobs (`BG-01` Integration)
Keep execution logically separated into **two named jobs** inside the existing `BG-01` scheduler (no extra `BackgroundService` boilerplate):
- **`ReportGenerator` (`report-generation`):** Generates heavy/multi-project PDFs, HTML snapshots, and scheduled reports asynchronously (`Pending` → `Running` → `Completed` | `Failed`). Small single-project CSV/JSON exports stream synchronously.
- **`ReportCleanup` (`report-cleanup`):** Runs on a low cadence (e.g., daily) to delete expired artifacts beyond configured TTL (e.g., 30/90 days). Deletes the file from storage **first** (idempotently ignoring `NotFound`), then removes/marks the DB row.

## 5. Data Model (Coordinate `migrations` Lock)
Table: `ReportArtifacts`
- `Id` (`uuid`, PK)
- `ReportType` (`text`)
- `Format` (`text`: `html` | `pdf` | `json` | `csv` | `sarif` | `cyclonedx` | `notice`)
- `ScopeJson` (`jsonb` — project/group IDs, branch, filters)
- `SourceRevision` / `AssessmentId` (`text`, nullable)
- `Status` (`text`: `Pending` | `Running` | `Completed` | `Failed` | `Expired`)
- `StoragePath` (`text`, nullable)
- `FileSizeBytes` (`bigint`, nullable)
- `RequestedByUserId` (`uuid`, nullable)
- `ExpiresAtUtc` (`timestamptz`)
- `CreatedAtUtc` / `CompletedAtUtc` (`timestamptz`)

## 6. Permissions & Audit
- `Dev`: generate/download reports for assigned projects.
- `Auditor`: global access + compliance, license, VEX, and historical snapshots.
- `Admin`: global template, retention TTL, and delivery settings.
- Record global report exports/downloads in `AuditLogs` with zero leaked secrets.

## 7. Acceptance Criteria
1. Single `ReportModel` feeds HTML, PDF, JSON, and CSV renderers consistently.
2. Small single-project JSON/CSV exports stream synchronously; heavy/PDF/multi-project reports execute via `report-generation`.
3. `report-cleanup` removes expired files idempotently before clearing/marking DB rows and logs its run in `JobRuns`.
4. Unauthorized users cannot download another team's `ReportArtifact`.

## 8. As Built (`REP-01`)

- **Bug sprint 2 (`BUG-02`)** — Report selectors load all active projects, offer retries and block missing selections. Technical reports support `Unknown` severity. Tied project and history rows use slug and artifact ID respectively as final sort keys. History recovers from shrinking results and uses the download expiry cutoff for lists, filters and detail. Cleanup still owns file deletion and stored expiry. Admin retention editing requires a successful read and a changed whole-day value within range.

- **Normalized `ReportModel` & renderers:** `ReportModelBuilder` produces a single normalized `ReportModel` feeding HTML, pure-.NET PDF 1.4 (`ReportPdfRenderer`, zero Chromium container dependency), JSON, CSV (with formula neutralization), SARIF 2.1.0, CycloneDX 1.6 (`REP-08`), SPDX 2.3, SPDX 3.0.1 (`REP-07`, `plan/specs/spdx3-export.md`), and `NOTICE.txt`. All existing synchronous `ComplianceReportEndpoints` remain intact and working.
- **Storage & data model:** EF Core migration `AddReportArtifacts` adds `report_artifacts` and `report_settings` (single-row Admin retention TTL, default 30 days). Artifact files are stored on disk under `Reports:StorageDirectory` (`/var/lib/tromba/reports` via Docker volume `tromba_reports`) with path-traversal protection.
- **Background jobs (`BG-01`):** `ReportGenerator` (advisory lock `728391049`) and `ReportCleanup` (advisory lock `728391050`) are wired into `PortalJobs` / `PortalWorker`, exposed in `GET /api/v1/admin/jobs`, write `JobRuns`, and are manually triggerable via `POST /api/v1/admin/jobs/{jobName}/run` (and Admin Console → Operations). `ReportCleanup` deletes storage files idempotently before marking DB rows `Expired`.
- **Authorization & audit:** Because the portal does not yet have a per-user project/team assignment table, `Dev` users can generate, list, and download single-project `technical` and `sbom` artifacts, while global, multi-project, `executive`, and `license-compliance` artifacts return `403 Forbidden` for `Dev` and are restricted to `Auditor` and `Admin`. `Report.Exported`, `Report.ArtifactRequested`, `Report.ArtifactDownloaded`, and `Report.SettingsUpdated` are written to `AuditLogs` with zero secrets.
- **Frontend `/reports` workspace:** Extended `ReportsCenterPage` into a 5-tab workspace (`Executive Summary`, `Technical & Vulnerabilities`, `License & Compliance`, `SBOM & Interop`, `History & Snapshots`) with auto-polling artifact status and Admin retention TTL settings.
- **Operator docs:** Added `docs/reporting.md`.
