# Admin Console (`ADM-01`)

Status: planned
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
