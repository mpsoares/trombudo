# Executive Dashboard Assessment & Scope Declutter (`DASH-09`)

Status: built
Scope: `[frontend]` `[docs]`
Depends on: none
Locks: `route:/dashboard`
Contract impact: none

**Baseline (2026-12-30, `main` at `66032ac`):** `frontend/src/features/dashboard/ExecutiveDashboardPage.tsx` renders five rows. Row 5 contains two informational cards backed by `GET /api/v1/dashboard/overview`: `AssessmentHealthCard` (`data-tour="dashboard.assessment"`) and `ScopeBreakdownCard` (`data-tour="dashboard.scope"`), both exported from `frontend/src/features/assessment/Assessment.tsx`. `GET /api/v1/dashboard/overview` already supplies `assessmentHealth` (`incompleteProjects`, `unconfirmedFindings`, `incomplete[]`) and `scope` (`dependencies` and `openFindings` counts by `production`, `dev`, `test`, `excluded`).

## 1. Objective

Remove low-signal clutter from the Executive Security Posture dashboard (`/dashboard`) by eliminating the permanent Row 5 cards (*Assessment health* and *Production vs dev & test*) while surfacing incomplete scan warnings right where they prevent misreading a project's posture and folding the dependency scope breakdown into *Org License & SBOM Posture*.

## 2. Scope

* **Allowed:** `frontend/src/features/dashboard/**`, `frontend/src/features/assessment/Assessment.tsx`, `docs/dashboard.md`, `docs/assessment-metadata.md`, `plan/specs/dashboard-declutter.md`, `plan/TODO.md`.
* **Forbidden:** backend code, database migrations, OpenAPI schema (`frontend/src/api/schema.d.ts`), `cli/`, `operator/`, project detail / findings / SBOM assessment components (`ProjectAssessmentCard`, `ScanAssessmentLine`, `AssessmentBadge`, `ScopeBadges`, `UnconfirmedBadge`, `ScopeFilterSelect`, `HashList`).
* **Non-goals:** Changing how `GET /api/v1/dashboard/overview` calculates scores, grades, `assessmentHealth`, or `scope`; adding new dashboard KPIs (CRA, package health, AI reviews).

## 3. Rules

1. **No permanent `Assessment health` card on `/dashboard`.** `notReported` counts are intentionally omitted from the Executive Dashboard because SBOM-imported and legacy CLI scans legitimately omit assessment completeness metadata.
2. **Exception-only incomplete banner:** When `assessmentHealth.incompleteProjects > 0`, render a compact amber alert banner directly below the dashboard filter bar naming the affected count, unconfirmed finding count (when > 0), up to 3 direct project links, and an action to jump to the **Scan Gaps** tab. When `incompleteProjects === 0`, render nothing.
3. **Inline incomplete indicator on At-Risk rows:** In the **Highest-Risk Projects** (`At-Risk`) table, any project present in `assessmentHealth.incomplete` displays its `<AssessmentBadge>` inline alongside its name/tier so a high grade (e.g. `A · 100`) cannot be misread as fully verified.
4. **Unified `Scan Gaps` tab in the radar card:** Replace the `Stale (N)` tab with `Scan Gaps (N)` combining incomplete assessments (`assessmentHealth.incomplete`) and stale/unscanned projects (`staleProjects`), deduplicated by `projectId` (incomplete projects ordered first; a project that is both incomplete and stale shows both signals in one row). `N` is the unique project count.
5. **Compact scope summary in `Org License & SBOM Posture`:** Render the `scope.dependencies` and `scope.openFindings` production/dev/test/excluded breakdown as a compact summary block inside the existing *Org License & SBOM Posture* card, eliminating Row 5 completely.
6. **Governance & Radar KPI alignment:** Update the 3rd row of the *Governance & Radar* hero card to surface `Scan gaps` (unique count of stale + incomplete projects, clicking focuses the `Scan Gaps` tab) instead of stale-only.
7. **Project-level assessment UI stays intact:** `/projects`, Project Overview (`ProjectAssessmentCard`), Scan History (`ScanAssessmentLine`), Findings, and SBOM views remain unchanged.

## 4. Data Model (claim `migrations`)

None.

## 5. Endpoints

None. Reuses existing `GET /api/v1/dashboard/overview` payload (`assessmentHealth`, `scope`, `atRiskProjects`, `staleProjects`).

## 6. Background Jobs

None.

## 7. UI

* **Route:** `/dashboard` (all signed-in roles).
* **Removed:** Row 5 (`AssessmentHealthCard`, `ScopeBreakdownCard`) from `ExecutiveDashboardPage.tsx`, and those two unused dashboard-only exports from `Assessment.tsx`.
* **Added / Updated:**
  * Pure helpers in `frontend/src/features/dashboard/dashboard-posture.ts` with unit tests in `dashboard-posture.test.ts`.
  * Exception-only amber banner below the filter bar in `ExecutiveDashboardPage.tsx` (absent when `incompleteProjects === 0`).
  * Inline `<AssessmentBadge>` in `At-Risk` project rows and unified `Scan Gaps` tab in `dashboard.radar`.
  * Compact scope summary strip inside `dashboard.licenses` (*Org License & SBOM Posture*).
  * Updated `dashboard.tour.ts` removing `dashboard.assessment` and `dashboard.scope` steps and updating `dashboard.governance`, `dashboard.licenses`, and `dashboard.radar` copy.

## 8. Audit, Security & Observability

None. Read-only UI reorganization over existing authorized dashboard overview data.

## 9. Docs to Update

* `docs/dashboard.md` — reflect the exception-only incomplete assessment banner, unified **Scan Gaps** tab, inline incomplete badges, and scope summary under **Org License & SBOM Posture**.
* `docs/assessment-metadata.md` — update the Executive Dashboard bullet under *Where it shows → UI*.

## 10. Acceptance Criteria

1. When `assessmentHealth.incompleteProjects === 0` (even if `notReported > 0`), no incomplete-assessment banner is rendered and Row 5 does not exist.
2. When `assessmentHealth.incompleteProjects > 0`, the amber banner renders with project links and unconfirmed counts, affected projects in `At-Risk` display `<AssessmentBadge>`, and the `Scan Gaps` tab lists incomplete and stale projects deduplicated by `projectId`.
3. `Org License & SBOM Posture` displays the compact production/dev/test/excluded summary from `data.scope`.
4. Unit tests in `frontend/src/features/dashboard/dashboard-posture.test.ts` cover banner visibility, deduplicated scan-gap merging/ordering, and scope formatting.
5. `npm run typecheck`, `npm test` (including `tours.test.ts`), and `npm run build` pass in `frontend/`.

## 11. Out of Scope / Follow-ups

* Adding new executive cards (e.g., CRA exploitation deadlines, package health, AI review backlog) to `/dashboard`.
* Changing the backend `GET /api/v1/dashboard/overview` DTO or removing `assessmentHealth` / `scope` from the API response.

## 12. As Built

Implemented as specified with no backend or OpenAPI changes:

* Removed Row 5 (`AssessmentHealthCard` and `ScopeBreakdownCard`) from `ExecutiveDashboardPage.tsx` and removed those two dashboard-only exports from `Assessment.tsx`.
* Added `dashboard-posture.ts` and `dashboard-posture.test.ts` covering exception-only banner visibility, deduplicated incomplete + stale Scan Gaps merging, and scope formatting.
* Added the exception-only amber incomplete-assessment banner below the filter bar, inline `<AssessmentBadge>` pills in `At-Risk`, unified `Scan Gaps` tab and `Governance & Radar` link, and the compact dependency/finding scope breakdown inside `Org License & SBOM Posture`.
* Updated `dashboard.tour.ts`, `docs/dashboard.md`, and `docs/assessment-metadata.md`.
