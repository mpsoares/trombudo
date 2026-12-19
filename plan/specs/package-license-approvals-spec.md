# Spec: Package License Approvals & Audit Queue (`B3-APP`)

Status: planned
Scope: `[backend]` `[frontend]` (Portal half). The CLI half (enforcing `blacklistedPackages[]`) is a separate `[cli]` task.
Depends on: decision `B3`; the CLI reading `blacklistedPackages[]` and the per-project license fix (`plan/TODO.md`, `B3-APP` row).
Locks: `migrations`, `openapi-client`, `portal-contract` (extends `GET /api/v1/policy`).
Contract impact: yes. `GET /api/v1/policy` gains `blacklistedPackages[]`; add a `contracts/` note (optional field, old CLIs ignore it).

**Open before build:**
* **Scope of `AuditStatus`.** As written it sits on the shared `Packages` row, so a decision is global across projects. Decision `B2` puts portal license enrichment on that same row while the CLI-reported license stays on the project dependency row. Decide which license "effective license" (section 2, re-review rule) refers to, and confirm a decision is global rather than per project (the list endpoint filters by `projectId` only for display).
* **Terminology.** Use `Blacklisted` / `blacklistedPackages[]` consistently in enum, DTO and UI (decision `B3` wording); do not mix in "deny-list".

## 1. Objective

Decouple **automatic license policies** (non-blocking CI defaults such as allowing `MIT`) from **formal package audit approvals**. Every new package version entering the portal through CI scans—even if allowed by default or by a license policy—must enter a review queue so Auditors can formally record it as `Approved` or `Blacklisted`, individually or in bulk, creating an immutable audit trail for compliance (ISO 27001 / SOC 2).

## 2. Business Rules

* **Non-blocking default preserved:** New packages with an allowed license (e.g., `MIT`) or default-allow policy **do not break CI builds**. They enter the portal with `AuditStatus = PendingReview`.
* **Immutable audit record:** Each audit decision records:
  * Package coordinate: `(Ecosystem, Name, Version)`.
  * Decision: `Approved` or `Blacklisted`.
  * `ReviewedBy` (actor) and `ReviewedAt` (UTC timestamp).
  * Optional `Notes` / `EvidenceRef` (e.g., ticket ID or legal review reference).
  * Snapshot of the effective `LicenseSpdxId` and `PolicySource` (`DefaultAllow` | `LicensePolicy` | `CurationOverride`) at the time of review.
* **Blacklist overrides License Policy:** If a package version is marked `Blacklisted`, it takes precedence over any `Approved` license policy (e.g., even if its license is `MIT`).
* **Policy Sync (`GET /api/v1/policy`):** Include active `Blacklisted` packages in the policy payload so the Tromba CLI fails the next CI gate when a blacklisted package is present.
* **Re-review on license change:** If a subsequent scan detects a **different effective license** for an already `Approved` package version, flag it for re-review (`PendingReview`) and record the previous decision in `AuditLogs`.
* **Version granularity:** Approvals are tied to the exact `(Ecosystem, Name, Version)`. A new version (e.g., `ABC@1.1` after `ABC@1.0`) enters the queue as `PendingReview`.

## 3. Data Model (PostgreSQL)

* **`Packages` (new or updated columns):**
  * `AuditStatus (PendingReview | Approved | Blacklisted)` — default `PendingReview`.
  * `FirstSeenAt (datetime)` — timestamp when the package first appeared in any scan.
  * `LastAuditedAt (datetime, nullable)`.
  * `LastAuditedBy (string, nullable)`.
* **`PackageApprovals` (audit history table):**
  * `Id (uuid)`
  * `PackageId (fk -> Packages)`
  * `Decision (Approved | Blacklisted)`
  * `LicenseSpdxId (string)` — snapshot at decision time.
  * `PolicySource (DefaultAllow | LicensePolicy | CurationOverride)`
  * `Notes (string, nullable)`
  * `EvidenceRef (string, nullable)`
  * `ReviewedBy (string)`
  * `ReviewedAt (datetime)`
  * *Index:* `(PackageId, ReviewedAt desc)`
* **`AuditLogs`:** Every single or bulk approval/blacklist action appends an entry (`PackageApproval.Approved` / `PackageApproval.Blacklisted`).

## 4. Endpoints & Integrations

* `GET /api/v1/package-approvals` (`RequireDev`)
  * Paginated list of packages with filters: `auditStatus` (`PendingReview|Approved|Blacklisted`), `ecosystem`, `license`, `policySource`, `projectId`, `firstSeenFrom`/`firstSeenTo`, `search` (package name/version).
* `POST /api/v1/package-approvals/review` (`RequireAuditor`)
  * Single package decision (`packageId`, `decision`, `notes`, `evidenceRef`).
  * Updates `Packages.AuditStatus`, inserts `PackageApprovals` record, writes `AuditLogs`, and invalidates policy cache if `Blacklisted`.
* `POST /api/v1/package-approvals/bulk-review` (`RequireAuditor`)
  * Bulk decision either by explicit `packageIds[]` **or** by current active filter criteria (e.g., `ecosystem=npm&license=MIT&auditStatus=PendingReview`).
  * Requires explicit confirmation flag/count when matching by filter to prevent accidental mass changes.
  * Returns count of updated packages and skipped items.
* `GET /api/v1/package-approvals/{packageId}/history` (`RequireDev`)
  * Returns chronological approval/blacklist history for a package version.
* `GET /api/v1/reports/package-approvals/export?format=csv|json` (`RequireAuditor`)
  * Exports the formal audit register (`Package`, `Version`, `Ecosystem`, `License`, `Decision`, `ReviewedBy`, `ReviewedAt`, `Notes`, `EvidenceRef`).
* **`GET /api/v1/policy` (extended):**
  * Add `blacklistedPackages[]` (`ecosystem`, `name`, `version`, `reason`) so Tromba CLI enforces blacklisted package versions during gate evaluation.

## 5. UI / Frontend Requirements

### 5.1 New Packages / Package Audit Queue (under `/licenses` or `/packages/audit`)

* Dedicated tab/view showing three clear sub-views:
  * **Pending Review (New Packages)** — default view with badge counter.
  * **Approved** — formally audited and accepted packages.
  * **Blacklisted** — blocked packages overriding license policies.
* **Filter Bar:**
  * `Ecosystem` (`nuget`, `npm`, etc.), `License / SPDX ID`, `Project`, `Policy Source` (`DefaultAllow`, `LicensePolicy`), `First Seen` date range, and free-text search.
* **Bulk Actions Toolbar:**
  * Multi-select checkboxes across rows plus *"Select all matching current filter"*.
  * Buttons: **Bulk Approve** and **Bulk Blacklist** (opening a confirmation modal showing the exact package count, optional `Notes` / `EvidenceRef`, and a warning for `Blacklisted` that it will fail CI gates).
* **Row Actions & Audit Details:**
  * Inline **Approve** / **Blacklist** buttons (visible only to `Auditor` / `Admin`; `Dev` sees read-only status).
  * Show clearly: `Package@Version`, `Ecosystem`, `License` (with SPDX link), `Policy Source`, `# Projects using it`, `First Seen`, and (once reviewed) `ReviewedBy` + `ReviewedAt`.
  * Expandable drawer/modal showing the package's full `PackageApprovals` history.

### 5.2 Export & Compliance

* **Export Register** button (`CSV` / `JSON`) directly on the Package Audit view and linked from `/reports`.

## 6. Acceptance Criteria

* Ingesting a scan containing a new `MIT`-licensed package creates a `Packages` record with `AuditStatus = PendingReview` without failing the CI gate.
* An `Auditor` can filter `PendingReview` packages (e.g., `ecosystem=npm`, `license=MIT`) and execute a **Bulk Approve**, stamping `ReviewedBy`, `ReviewedAt`, and a `PackageApprovals` record for every matched package.
* Marking a package `Blacklisted` adds it to `GET /api/v1/policy` (`blacklistedPackages[]`), invalidates the policy cache, and causes subsequent CI scans to treat it as blocked.
* A `Dev` user can view the queue and history in read-only mode, but receives `403 Forbidden` on review/bulk-review endpoints.
* If a previously `Approved` package version changes its effective license in a later scan, it returns to `PendingReview`.
* Exporting the register produces a valid CSV/JSON containing package coordinates, license snapshot, decision, auditor, date, and notes.