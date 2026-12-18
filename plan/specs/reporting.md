# Reporting Workspace (`REP-01`)

Status: planned
Owner: backend / frontend / worker
Scope: Dedicated `/reports` section with CLI-level report parity, normalized `ReportModel`, and async generation/cleanup jobs integrated with `BG-01`.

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
