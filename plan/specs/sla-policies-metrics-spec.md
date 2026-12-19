# Spec: SLA Policies, Tracking & MTTR

Status: built

## 1. Objective

Allow security and management teams to configure SLA policies by severity, CISA KEV status, and project criticality tier, with consistent `SlaDueAt` calculation, real **MTTR** tracking, a dedicated SLA analytics view, and breach / at-risk alerts — removing hardcoded thresholds from `PostureCalculator`.

## 2. Business Rules & Precedence

* **Rule precedence:** `Project Override` → `Criticality Tier (Tier1|Tier2|Tier3|Experimental)` → `Org Default`.
* **Priority trigger:** If a finding has `IsKev == true`, the `KEV` deadline always applies (shorter window), even if its base severity is `High` or `Medium`.
* **Clock start (`SlaStartedAt`):**
  * Defaults to the finding's `FirstSeenAt`.
  * If a finding is escalated (e.g., `Medium` → `Critical` or added to `CISA KEV`), recalculate `SlaDueAt` from the escalation timestamp using `min(existing SlaDueAt, new deadline)` so an escalation never extends the due date.
* **Clock pause:**
  * Findings with an `Approved` suppression are paused and excluded from `Breached` / `Overdue` counts while the suppression is valid.
  * When the final matching approval expires or is revoked, the clock resumes. CLI-only suppression does not pause it.
  * Only a baseline scan that confirms absence can resolve an episode. Separate reachability uploads can update an open deadline but never create a resolution or change historical MTTR.
* **Reachability (aligned with `P4-05`):**
  * `unreachable` findings may use an optional separate rule (longer deadline or excluded from `Breached`), **except `KEV`**, which is never exempt.

## 3. Initial Defaults (Seed)

| Condition | Tier 1 (Critical) | Tier 2 (Standard) | Tier 3 / Experimental |
| :--- | :--- | :--- | :--- |
| **CISA KEV** | 48 hours | 72 hours | 7 days |
| **Critical** | 7 days | 14 days | 30 days |
| **High** | 30 days | 45 days | 60 days |
| **Medium** | 90 days | 120 days | No SLA |
| **Low** | No SLA | No SLA | No SLA |

## 4. Data Model (PostgreSQL)

* **`SlaPolicies`:**
  * `Id (uuid)`
  * `ScopeType (OrgDefault | CriticalityTier | Project)`
  * `ScopeValue (nullable: Tier1..3 / ProjectId)`
  * `Condition (Kev | Critical | High | Medium | Low)`
  * `RemediationHours (int, nullable = no SLA)`
  * `WarningBeforePercent (int, e.g., 80)`
  * `UnreachableBehavior (Default | Extend | Exclude)` — ignored for `KEV`.
  * `UpdatedBy`, `UpdatedAt`
* **`sla_checkpoints`** stores the clock, policy and transitions for each finding. Read APIs derive the following values at the requested time.
  * `SlaStartedAt (datetime)`
  * `SlaDueAt (datetime, nullable)`
  * `SlaStatus (OnTrack | AtRisk | Breached | Paused | NotApplicable | FixedWithinSla | FixedAfterSla)`
  * `ResolvedAt (datetime, nullable)` — used to calculate actual MTTR and classify `FixedWithinSla` vs `FixedAfterSla`.

## 5. Endpoints & Integrations

* `GET /api/v1/sla-policies` (`RequireDev`) — returns effective policies and defaults.
* `PUT /api/v1/sla-policies` (`RequireAuditor`; `Admin` passes it) — updates rules, logs changes to `AuditLogs`, and recalculates affected open deadlines in the same transaction.
* `GET /api/v1/sla/metrics` (`RequireDev`) — returns aggregated SLA counters and time-series data supporting filters: `range` (`30d|90d|180d|365d|custom`), `from`/`to`, `issueScope` (`all|new`), `severity`, and `projectId`.
* **Outbox / Notifications (reuses Phase 2):**
  * The `SlaAlerts` job records `SlaAtRisk` and `SlaBreached` once per finding, state and UTC day. Both use the Portal destination and stay out of external connectors.

## 6. UI / Frontend Requirements

### 6.1 SLA Policy Configuration (`/settings/sla`)

* Dedicated route under `/settings/sla` (prepared to host future Settings sections).
* Editable matrix covering:
  * **Org Default** rules.
  * **Criticality Tier** overrides (`Tier1`, `Tier2`, `Tier3`, `Experimental`).
  * **Project** overrides (with project selector).
* Per-condition inputs (`KEV`, `Critical`, `High`, `Medium`, `Low`):
  * Remediation window in hours/days (or toggle for *"No SLA"*).
  * `WarningBeforePercent` threshold (default `80%`).
  * Optional `unreachable` handling (disabled/locked for `KEV`).
* **RBAC:** `Admin` and `Auditor` can edit and save; `Dev` sees the configuration in read-only mode.

### 6.2 Dedicated SLA Analytics View (`/sla`)

* **Interactive Filter Bar:**
  * **Date Range:** `Last 30 days`, `Last 90 days`, `Last 180 days`, `Last 365 days`, or `Custom` date range picker.
  * **Issue Scope:** `New & Existing Issues` vs `New Only (within selected window / last 30 days)`.
  * **Severity:** Multi-select (`KEV`, `Critical`, `High`, `Medium`, `Low`).
  * **Project / Repo:** Searchable dropdown (single or multi-select).
* **KPI Summary Cards (color-coded & clickable to drill down into findings):**
  * **Issues Outside SLA (`Breached`):** Red icon / accent.
  * **Approaching SLA (`AtRisk`):** Yellow / amber icon / accent.
  * **Fixed Within SLA (`FixedWithinSla`):** Green icon / accent.
  * **Fixed After SLA (`FixedAfterSla`):** Red icon / accent.
* **Filterable SLA Chart:**
  * Time-series chart (stacked bar or trend line) displaying `Outside SLA`, `Approaching SLA`, `Fixed Within SLA`, and `Fixed After SLA` over the selected period, dynamically updating with all filter changes.
  * Optional secondary breakdown by **Severity** and **MTTR** per severity.
* **Drill-down Table:**
  * Clicking any KPI card or chart segment filters an inline findings list (or navigates to `/findings` with pre-applied SLA filters).

### 6.3 Findings & Drawer Indicators

* Standardized `SlaStatus` badges across **Project Findings**, **Global Findings Triage Inbox**, and the **Executive Dashboard**.
* Human-readable countdown/overdue text (e.g., *"Due in 14h"*, *"Overdue by 3d"*).
* In the **Finding Detail Drawer**, display the exact applied policy rule (e.g., *"Tier 1 · KEV (48h)"* or *"Project Override"*), `SlaStartedAt`, `SlaDueAt`, and `ResolvedAt` (if resolved).

## 7. Acceptance Criteria

* Updating an SLA policy in `/settings/sla` updates `SlaStatus` and `SlaDueAt` on affected open findings and reflects across `/sla`, the Dashboard, Triage Inbox, and Finding Detail Drawer.
* The `/sla` view accurately filters metrics, charts, and counters by date range (`30/90/180/365/custom`), `New & Existing` vs `New Only`, `Severity`, and `Project/Repo`.
* KPI cards visually distinguish **Outside SLA (red)**, **Approaching SLA (yellow)**, **Fixed Within SLA (green)**, and **Fixed After SLA (red)**.
* A `KEV` finding in a `Tier1` project with a `48h` policy transitions to `Breached` after 49h and emits exactly 1 `SlaBreached` event in the Outbox.
* Findings with an `Approved` suppression do not count as `Breached`.
* Unit tests cover precedence (`Project > Tier > OrgDefault`), `KEV` escalation, suppression pause/resume, `FixedWithinSla` vs `FixedAfterSla` classification, and `MTTR` calculation.