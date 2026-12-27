# Admin Console (`ADM-01`)

Status: partial
Owner: backend / frontend
Scope: Centralized `/admin` area strictly restricted to `Admin` role, reusing existing API endpoints.

**Baseline (2026-12-18):** there is no unified `/admin` shell yet. Admin-only navigation today is `Integrations` (`/integrations`) and `User Accounts` (`/admin/users`, only when local sign-in is on, `AUTH-01`). `GET /api/v1/admin/jobs`, `.../jobs/runs`, `POST .../jobs/{jobName}/run` and the `admin/outbox` dead-letter endpoints (`BG-01`) exist but have no UI. Reuse them as they are.

## 1. Goals & Non-Goals

### Goals
- Consolidate scattered administrative screens into a single structured `/admin` section.
- Enforce strict authorization: `Admin` role required on backend (`403` otherwise) and route guard/nav hiding on frontend.
- Reuse existing APIs (`api-keys`, `projects`, `advisory-feeds`, `azure-devops`, `admin/jobs`, `executive-digest`) without duplicating business logic.

### Non-Goals
- Moving `Auditor` workflows (license policy, suppressions, SLA policies) into `/admin` — Auditors must operate without full `Admin` privileges.
- Daily engineering triage (Findings, War Room, Watchlist triage, Campaigns).

## 2. Information Architecture (`/admin`)

Use a sidebar/tab layout organized into 5 sections:

1. **Access & Identity**
   - **Users & Roles:** Manage local accounts (`AUTH-01` / `local-auth.md`) and future Entra ID group mappings (`B6`). In `Dev` mode, display a loopback-only warning.
   - **API Keys:** Global and project-scoped keys (`GET/POST/DELETE /api/v1/api-keys`), show `LastUsedAt`, expiration, and display secret only once on creation.
2. **Repositories & Projects**
   - **Projects & Groups:** Create, edit, archive, delete projects; manage `ProjectGroups`, `CriticalityTier`, `OwnerTeam`, `OwnerEmail`, and protected branches (`A4`).
   - **README Badges:** Overview of active badges (`P4-04`), token rotation, and disable toggle.
3. **Data Sources & Feeds**
   - **Vulnerability & Enrichment Feeds:** Sync status for OSV/GHSA, CISA KEV, FIRST EPSS.
   - **Feed Credentials (`P4-00b`):** Write-only GitHub token configuration, connection test button, configured/anonymous indicator.
   - **Infra Watchlist Rules (`P4-10`):** Manage monitoring rules (`keycloak`, `iis`, `postgres`, etc.).
4. **Operations & Background Jobs (`BG-01`)**
   - **Jobs & Cadences:** `JobRuns` table (`FeedSync`, `ActiveScan`, `OutboxDispatcher`, `ReportsDigest`, `ReportGenerator`, `ReportCleanup`) with duration, status, last error, and **Run now** button.
   - **Outbox & Dead Letters (`A6`):** Inspect `DeadLetter` rows, error details, and **Retry** button (AzDO only — no Teams per `A6`).
5. **Integrations & System**
   - **Azure DevOps (`A7`):** Encrypted PAT (write-only), HTTPS-only validation, connection test, auto-creation thresholds.
   - **Executive Digest & Notifications:** Schedule configuration and **Send now** (`P3-09`).
   - **Audit & Diagnostics (`OBS-01`):** Quick filter to admin audit events, `/healthz` & `/readyz` summary, portal version, retention settings, and external observability deep links.

## 3. Security & Audit Requirements
- All mutations performed in `/admin` must emit an entry in `AuditLogs` (never log secrets, PATs, or API keys).
- Write-only secret fields (`PAT`, `GITHUB_TOKEN`, API key secret) must never be echoed back on `GET`.
- Claim `openapi-client` lock in `plan/TODO.md` before regenerating `frontend/src/api/schema.d.ts` if new endpoints are added.

## 4. Acceptance Criteria
1. Non-`Admin` users receive `403` on `/api/v1/admin/*` and cannot access `/admin` routes in the UI.
2. Existing management workflows work through `/admin` without duplicating backend logic.
3. Manual job trigger and `DeadLetter` retry work end-to-end and write `AuditLogs` entries.
4. No secret values appear in API `GET` responses, DOM state, or audit logs.

## 5. As Built (`ADM-01`)

Implemented as a five-section `/admin` workspace (`access`, `projects`, `feeds`, `operations`, `integrations`) behind an Admin-only nav item and route guard, with `/admin/users` and `/integrations` kept working as compatibility routes:

- **Access & Identity:** Reuses `UsersPage` (with a loopback-only warning banner in `Dev` auth mode) and adds global + project-scoped pipeline API key management (create with optional expiry, one-time secret display, revoke).
- **Repositories & Projects:** Reuses `ProjectFormModal`, `ProjectGroupsModal`, `ProjectBadgesCard`, and links to `/projects` and `/projects/{id}` with a compact overview showing protected branches.
- **Data Sources & Feeds:** Reuses `AdvisoryFeedsCard` (write-only GitHub token + connection test) alongside live `FeedSync` status and quick manual trigger from `GET /api/v1/admin/jobs`.
- **Operations:** Displays the live background jobs table (every job in `GET /api/v1/admin/jobs`), manual trigger buttons (enabled for the jobs on the manual-run allow-list in `plan/specs/background-jobs.md` section 3; disabled with reason for the rest), filtered run history, and paginated outbox dead-letter inspection with Retry.
- **Integrations & System:** Extracts reusable `AzureDevOpsCard` (HTTPS-only, write-only PAT) and `ExecutiveDigestCard` (also reused by Reports Center), plus a link to `/audit`.
- **Backend auditing & tests:** Added `Admin.JobRunRequested` and `Admin.OutboxRetried` audit log entries (without secrets) and integration tests covering those entries plus `403 Forbidden` for `Dev` and `Auditor` across `/api/v1/admin/*`.

**Added later:** a sixth section, **Company** (`ADM-02`, `plan/specs/company-profile.md`).

### Left out (tracked separately or cut)
- **Microsoft Teams UI:** Omitted per decision `A6` (incoming webhooks being retired).
- **Entra ID group mappings:** Deferred (`B6`).
- **Infra Watchlist rules:** Left out at `ADM-01` time; added by `P4-10` (`watchlist.md`) as the **Watchlist rules** card in **Data Sources & Feeds**.
- **`ReportGenerator` and `ReportCleanup` job rows:** Left out at `ADM-01` time; added by `REP-01` (rows and manual run now shown in Operations).
- **`/healthz`, `/readyz`, portal version, retention settings, observability deep links:** Deferred to `OBS-01`.
