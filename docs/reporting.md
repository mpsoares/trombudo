# Reporting Workspace

Shared HTML, interactive HTML and PDF reports use the [tenant regional defaults](operator.md#regional-defaults-and-verified-regions)
for their generation time and header labels. Personal date preferences apply
in the portal. They do not change a downloaded report or a UTC filter.

The Reporting Workspace (`/reports`) provides normalized security, vulnerability, license compliance, and SBOM reporting with both instant single-project downloads and asynchronous saved snapshots (including server-generated PDFs).

The evidence report for the Cyber Resilience Act is not here, because its text is confidential and no copy is kept. See [Download the evidence report](cra.md#download-the-evidence-report).

## Report types and formats

All new exports and snapshots are generated from a single normalized `ReportModel`:

| Tab | Report Type | Supported Formats | Notes |
| --- | --- | --- | --- |
| **Executive Summary** | `executive` | `interactive-html`, `pdf`, `html`, `json`, `csv` | Posture by org/group/tier/team, burn-down trend, SLA/MTTR, blast-radius hotspots, quick wins, plus Weekly Executive Digest settings. |
| **Technical & Vulnerabilities** | `technical` | `interactive-html`, `pdf`, `html`, `json`, `csv`, `sarif` | CLI-parity findings: severity, CVSS/summary, reachability (`reachable` / `unreachable` / `unknown`), EPSS/KEV, `fixedVersion`, `Introduced By` chains, `isDev` / `isTestProject` / `isExcluded`, and VEX status. |
| **License & Compliance** | `license-compliance` | `interactive-html`, `pdf`, `html`, `notice` (`NOTICE.txt`), `csv`, `json` | License inventory with `licenseSource`, `obligations`, curation status, policy violations, risk-acceptance / VEX register, upstream attribution notices, and the **Decision register** for License Auditors, Auditors and Admins (HTML/CSV/JSON). |
| **SBOM & Interop** | `sbom` | `cyclonedx`, `spdx`, `spdx3`, `cdx-vex`, `openvex`, `csv`, `json`, `html`, `pdf` | CycloneDX 1.6 JSON, SPDX 2.3 JSON, SPDX 3.0.1 JSON, [VEX documents](vex.md), CSV, or printable HTML/PDF snapshots with lockfile hashes and dependency scope. |
| **History & Snapshots** | — | Download / Preview | Lists queued, completed, failed, and expired `ReportArtifacts` with `sourceRevision`, `assessmentId`, author, size, and expiration. |

Project selectors load every page of active projects. If a project or group lookup fails, retry it from the affected tab. If a selected project or group disappears after a refresh, choose a new scope before generating the report. The technical report's **Unknown** severity filter selects findings without a known severity.

History returns to the last available page when the result set shrinks. At the expiration time, the report moves out of **Completed** and into **Expired**. Downloads and previews stop then, even if the cleanup job has yet to delete the file.

Every report lists all rows that match its scope and filters, in every format. The executive report lists all advisories, upgrades and projects without a recent scan, where the dashboard shows only the first ones. A PDF continues long text on the next line, so a report with thousands of rows has hundreds of pages; use CSV or JSON to work with the data. HTML and PDF reports have the Tromba logo in the header.

The health grade in every report is the [dashboard's](dashboard.md) grade for the projects in scope: open findings only, development and test findings only when the project's SLA settings include them, and several projects averaged by tier. Status, severity, KEV and dependency filters change which findings are listed and counted, not the grade. HTML and PDF reports print the filters and say this next to the figures. A saved snapshot keeps the grade it was generated with.

A technical report gives a finding a VEX status when an approved, unexpired suppression covers it, using the same [matching rules](suppression-taxonomy.md#how-a-rule-is-matched) as the finding itself. If several approvals cover it, the one that lasts longest is shown. Requests awaiting review and rejected or expired rules give no VEX status.

### Interactive Reports (`interactive-html`)

Alongside the static, script-free **HTML** export, the **Executive Summary**, **Technical & Vulnerabilities**, and **License & Compliance** tabs offer a separate **Interactive Report** (`interactive-html`, `.interactive.html`):

- **Self-contained & offline:** Zero external CDN, script, or font links; works directly from disk or via the **Preview** button in `/reports` and **History & Snapshots** (`GET /api/v1/reports/artifacts/{id}/download?inline=true`).
- **Compact data island:** Embeds a deduplicated JSON string-table payload so multi-project organization reports stay compact and fast to filter.
- **Interactive filtering & sorting:** Live text search, clickable KPI cards, URL-hash filter persistence, sortable tables, **Expand all / Collapse all**, and dynamic facet dropdowns (Project, Component, Classification, Severity, KEV, Upgrade type, Ecosystem, Reachability, Status, SLA, Policy Decision, Obligation, and more).
- **Package-grouped Remediation Queue (Technical):** Groups vulnerabilities by package, ranked `P0`–`P3` with CVSS scores, advisory summaries, clickable **GitHub (GHSA) / NVD (CVE) / OSV** links, `Introduced By` transitive chains (from CLI scans and SBOM imports that carry a dependency graph), Package Health badges, starter fix guidance, and collapsible License Summary / Package Health / Suppressions sections.
- **Print-ready:** Printing automatically expands collapsed sections and hides idle filter controls. For email attachments or script-stripped viewers, continue using the standard **HTML** or **PDF** format.

### In-App Interactive Remediation Plan

The same package-grouped remediation projection is also available directly inside the Portal UI:

- **Project Detail → Remediation Plan** (`/projects/{id}?tab=remediation`, all signed-in roles, backed by `GET /api/v1/projects/{projectId}/remediation-plan`): clickable KPI cards, component and classification filters, sortable queue, expandable package cards with `Introduced By` chains, copyable starter commands, clickable OSV / GHSA / NVD links, and live Portal actions (**Details** drawer, **Create Ticket**, **Suppress**, and filtered **Interactive Report** export).
- **Findings → Remediation Plan** (`/findings?view=remediation`, Auditors and Admins, backed by `GET /api/v1/remediation-plan`): cross-project package rollup with Project, Product Group, Criticality Tier, and attribute filters.

### Which SPDX version to choose

| Format | Version | Use it when |
| --- | --- | --- |
| `spdx` | 2.3 | You are not sure. Most tools read it, and [SBOM import](sbom-import.md) does too |
| `spdx3` | 3.0.1 (JSON-LD) | Somebody asks for SPDX 3, for example because of the German guideline BSI TR-03183-2 |

[SBOM import](sbom-import.md) reads both. The [VEX formats](vex.md) also describe one project, and always cover all of its packages: the development, test and excluded filters do not apply to them.

### What CycloneDX and SPDX 3 files say

CycloneDX files are version 1.6. A `cyclonedx` or `spdx3` file describes one project, so a request without a project is refused with `400`. Both formats say these things, which the SPDX 2.3 file does not:

- **Creator:** your company, from the [company details](admin-console.md#1-company). Without them it is "Tromba Portal". The e-mail address of the project owner is never in the file.
- **Two licenses per package:** *concluded* is the license the portal works with, after [curations and identification rules](license-compliance.md). *Declared* is what the package itself says. If only one of your rules or another project's scan knows the license, declared stays open. CycloneDX 1.6 has no room for two license expressions, so `licenses` holds the concluded one and the property `tromba:license-declared` the other.
- **Hashes** from the lockfile, and whether a direct dependency is used at runtime, in development or in tests.
- **Completeness:** `complete` only when the CLI reported a complete assessment with a full view. `incomplete` when the assessment was partial, failed or filtered, or when you left packages out of the export. Otherwise "not known": `noAssertion` in SPDX, `unknown` in CycloneDX.
- **Indirect dependencies** are listed, but not linked, because the portal does not store which package brings them in.

**Neither file fulfils BSI TR-03183-2.** The guideline also asks for data that the portal does not have: the file name of each component, who publishes it, whether it is executable or an archive, the SHA-512 of the delivered file, and the links between all packages.

### Licenses in SBOM files

**SPDX 2.3**

- **Unknown license:** written as `NOASSERTION`, SPDX's value for "not known".
- **License that is not on the SPDX License List** (for example `MS-NET-LIBRARY` or `SEE LICENSE IN LICENSE.txt`): written as a `LicenseRef-` ID and listed under `hasExtractedLicensingInfos` with the value the package gave. The license text itself is not included. `UNLICENSED` and `SEE LICENSE IN ...` get one ID per package version, because each package has its own terms.
- **Repository address:** `downloadLocation` is filled only for an `http(s)` address; anything else becomes `NOASSERTION`.

**SPDX 3.0.1**

- **Unknown license:** a link to `NoAssertionLicense`.
- **License that is not on the SPDX License List:** the same `LicenseRef-` IDs and wording as in 2.3, as a `simplelicensing_SimpleLicensingText`.
- **Repository address:** only an `http(s)` address, without a user name.

**CycloneDX**

- **Unknown license:** the component has no `licenses`.
- **License on the SPDX License List:** `license.id`. The list inside CycloneDX 1.6 is older than ours; newer IDs are written as `expression`.
- **Combined license** (for example `MIT OR CC0-1.0`) or a `LicenseRef-` ID: `expression`.
- **Anything else** (for example `MS-NET-LIBRARY`): `license.name` with the value the package gave. [SBOM import](sbom-import.md) reads a name as an unknown license.

The license list is a file in the backend (`spdx-license-list.txt`, version 3.29.0). A license added to SPDX later is exported as one that is not on the list until that file is updated.

### SARIF for code scanning tools

- **Location:** the manifests of the affected [components](monorepo-components.md), direct dependencies first, relative to the repository root. The portal does not store line numbers, so results point at line 1. GitHub shows only the first location. For exact lines, use the [CLI's SARIF](../cli/docs/output-formats.md#sarif-locations). A finding without a known component names its package instead of a file, which GitHub may not accept.
- **Fingerprint:** stays the same for one advisory, package version and project, so a later upload updates the alert instead of adding one.
- **`security-severity`:** a fixed score for the worst rating among the rule's findings (Critical 9.5, High 7.5, Medium 5.0, Low 2.5), not a CVSS score. License findings and unknown ratings have none.

Export one project at a time for upload, because paths are relative to that project's repository. Filter by status **Open** first: a file without that filter also lists resolved and suppressed findings as results.

PDF artifacts are rendered server-side in pure .NET directly from `ReportModel` without requiring a headless browser in the backend container.

## Synchronous vs. asynchronous generation

- **Synchronous (`POST /api/v1/reports/export` and legacy `GET /api/v1/reports/*`):** Small single-project exports (`csv`, `json`, `html`, `sarif`, `cyclonedx`, `spdx`, `spdx3`, `cdx-vex`, `openvex`, `notice`) stream directly in the HTTP response.
- **Asynchronous (`POST /api/v1/reports/artifacts`):** PDF reports, multi-project reports, Executive/Compliance snapshots, and explicitly saved snapshots return `202 Accepted` with a `Pending` artifact row and are processed in the background by **`ReportGenerator`**.
- **E-mail notice:** When e-mail is set up, the signed-in user who requested an asynchronous report receives a plain-text [e-mail](email.md#tell-requesters) with a link to `/reports` if the report fails or takes more than two minutes to finish. Reports that finish sooner are not e-mailed, and the e-mail never attaches the file or includes the report title or error text. Users can switch this off under **E-mails** at the top of the portal.

## Background jobs and retention

Two background jobs run inside the existing `BG-01` host scheduler (each with its own PostgreSQL advisory lock and `JobRuns` history, manageable from **Admin Console → Operations**):

| Job | Default Schedule | Setting Prefix | Purpose |
| --- | --- | --- | --- |
| `ReportGenerator` | Every 15s (plus immediate nudge on request) | `BackgroundJobs:ReportGenerator` (`Enabled`, `PollSeconds`) | Claims `Pending` artifacts (`Pending → Running → Completed \| Failed`), renders files to disk, records `SourceRevision`, `AssessmentId`, and `FileSizeBytes`. A report cut off by a normal shutdown starts again on the next run. One left `Running` by a crash becomes `Failed` with `Interrupted`, so request it again. |
| `ReportCleanup` | Every 24h | `BackgroundJobs:ReportCleanup` (`Enabled`, `IntervalHours`) | Finds expired artifacts (`ExpiresAtUtc <= now`), deletes the file from storage **first** (idempotently ignoring missing files), then marks the DB row `Expired`. |

Both jobs support manual **Run now** triggering via `POST /api/v1/admin/jobs/{jobName}/run`.

### Storage and TTL configuration

- `Reports:StorageDirectory` (Docker Compose default: `/var/lib/tromba/reports`, backed by volume `tromba_reports`). Filenames are sanitized relative artifact IDs; path traversal is rejected.
- `Reports:DefaultRetentionDays` (default `30`, range `1–365`). Admins can update the active retention TTL at runtime from **Reports → History & Snapshots** (`GET/PUT /api/v1/reports/settings`).

Wait for the current setting to load, then enter a whole number of days. If loading fails, use **Retry settings**. Saving changes the expiry of future snapshots only.

## Role permissions and audit trail

| Role | Access |
| --- | --- |
| `Dev` | Can generate, list, and download **single-project** `technical` and `sbom` exports and artifacts. Requests for global, multi-project, `executive`, `license-compliance`, or the **Decision register** return `403 Forbidden`. |
| `LicenseAuditor` | Every report type for one project, several or all of them, their snapshots, and the **Decision register**. |
| `AppSecAuditor` | `technical`, `sbom` and `executive` for one project, several or all of them, and their snapshots. `license-compliance` and the **Decision register** return `403 Forbidden`. |
| `Auditor` | Full access to all report types, global/multi-project scopes, historical snapshots, and the **Decision register**. |
| `Admin` | Everything `Auditor` can, plus retention TTL settings (`GET/PUT /api/v1/reports/settings`) and manual job triggers (`ReportGenerator`, `ReportCleanup`). |

Audit actions recorded in `AuditLogs` (with zero secrets):

- `Report.Exported` — synchronous export streamed
- `Report.ArtifactRequested` — async artifact queued
- `Report.ArtifactDownloaded` — completed artifact downloaded/previewed
- `Report.SettingsUpdated` — Admin changed artifact retention TTL

## API reference

Existing synchronous endpoints in `ComplianceReportEndpoints` keep their addresses (`GET /api/v1/reports/sbom/{projectId}`, `.../third-party-notices/{projectId}`, `.../executive`, `.../findings/export`, `.../suppressions/register`, `.../decisions/register`). New workspace and register endpoints:

| Endpoint | Role | Description |
| --- | --- | --- |
| `GET /api/v1/reports/decisions/register` | `LicenseAuditor`, `Auditor`, `Admin` | Complete register of package decisions, license policies, and license identification rules (in force and ended) in `html` (default), `csv`, or `json`, read in one `REPEATABLE READ` transaction. Supports repeatable `type` (`PackageDecision`, `LicensePolicy`, `IdentificationRule`), `state` (`InForce`, `Ended`, `All`), `projectId` (includes Global), and inclusive UTC `from`/`to` dates (`YYYY-MM-DD`). Suppressions stay in `.../suppressions/register`. |
| `POST /api/v1/reports/export` | `Dev`+ (single-project `technical`/`sbom`), the auditor roles and `Admin` (single-project, any non-PDF type of [their role](#role-permissions-and-audit-trail)) | Synchronous single-project export from `ReportModel`. |
| `POST /api/v1/reports/artifacts` | `Dev`+ (single-project `technical`/`sbom`), the auditor roles and `Admin` (all types of [their role](#role-permissions-and-audit-trail)) | Queue async generation (`202 Accepted`). |
| `GET /api/v1/reports/artifacts` | `Dev`+ (filtered by role) | Paginated history of report artifacts. |
| `GET /api/v1/reports/artifacts/{id}` | `Dev`+ (authorized scope) | Metadata and status for one artifact (`403` if outside role scope). |
| `GET /api/v1/reports/artifacts/{id}/download` | `Dev`+ (authorized scope) | Stream completed file (`?inline=true` previews HTML; `403` unauthorized, `409` not ready, `410` expired). |
| `GET /api/v1/reports/settings` | `Admin` | Current retention TTL in days. |
| `PUT /api/v1/reports/settings` | `Admin` | Update retention TTL (`1–365` days). |
| `GET /api/v1/projects/{projectId}/remediation-plan` | `Dev`+ | Single-project package-grouped interactive remediation plan with component, classification, severity, KEV, upgrade type, reachability, status, and search filters. |
| `GET /api/v1/remediation-plan` | `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin` | Cross-project package-grouped interactive remediation plan with project, group, tier, team, and finding filters. |
