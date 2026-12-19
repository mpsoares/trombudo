# Spec: CLI & Portal Architecture Alignment

Status: partial
Scope: `[backend]` `[cli]` (reference spec; implementation tasks cite it)
Portal side built by `ING-01` (protected branches, tolerant reader with `warnings[]`, persistent reachability). Package health in the Portal (`P4-09`, decision `B5`) is not built. External alerts go to Azure DevOps only (`A6`).

## 1. Objective

Establish clear, pragmatic responsibilities between the **Tromba CLI/TUI** and **Tromba Portal** without breaking existing standalone CLI workflows. The CLI stays lightweight and fast in CI pipelines while the Portal acts as the centralized continuous intelligence engine over the `main`/production SBOM.

## 2. Division of Responsibilities

| Concern | Tromba CLI / TUI | Tromba Portal |
| :--- | :--- | :--- |
| **Dependency Discovery & SBOM** | Primary owner (reads lockfiles, `.csproj`, `package.json`, produces normalized package coordinates & hashes). | Stores latest SBOM for `DefaultBranch` (`ProjectDependencies`) and scan snapshots. |
| **PR Gate Evaluation** | Evaluates PR gate locally using fetched Portal policy (`GET /api/v1/policy`), with cache/fallback if Portal is unreachable. | Serves effective license policies, active suppressions, and `blacklistedPackages[]` via `ETag`-cached endpoint. |
| **CVEs / GHSA / KEV / EPSS** | Runs locally when invoked standalone or for PR gating; can skip redundant checks when configured for Portal-first mode. | Primary owner for `main`: continuously syncs feeds and re-evaluates `ProjectDependencies` without waiting for a new PR. |
| **Package Health (`tromba/health/*`)** | Optional in CI / TUI; can be skipped in Portal mode to keep PRs fast. | Primary owner for `main`: evaluates health signals directly from the stored SBOM and registry metadata. |
| **Static Reachability (IL / imports)** | Executes on CI/CD runner (post-merge / nightly / on-demand) where build outputs and sources exist. | Exposes target finding lists for surgical analysis, ingests verdicts & call chains, and displays them across UI and reports. |
| **Governance, SLAs & Alerts** | Surfaces local results and links to Portal. | Single source of truth for approvals, suppressions, SLAs, MTTR, Audit Logs, portal alerts, and Azure DevOps Work Items. |

## 3. Operational Modes

### 3.1 PR Mode (Fast & Synchronous)

1. CLI fetches active policy (`GET /api/v1/policy?project={slug}` with `If-None-Match`).
2. CLI discovers dependencies, skips heavy/redundant steps when configured (e.g., no reachability, optional no health), evaluates the gate, and exits `0` or `1`.
3. Optionally pushes scan metadata & findings to Portal; falls back gracefully using local cache if Portal is unavailable.

### 3.2 Post-Merge / `main` Mode (Continuous Intelligence)

1. CLI uploads the resolved SBOM (`POST /api/v1/scans`) for a protected branch. Only a scan of one of the project's **protected branches** (set in project setup; `DefaultBranch` is always one) moves the baseline. A client-sent `DefaultBranch` only seeds a new project; a differing value on an existing one is ignored and reported in the response `warnings[]`. Enum values the portal does not know (`source`, finding `severity`/`type`, local suppression `targetType`) are read as the safest value or left out, never a `400`, and are reported in `warnings[]` too.
2. Portal replaces `ProjectDependencies` and runs background updates for:
   * Vulnerabilities (OSV/GHSA)
   * Risk enrichment (CISA KEV, FIRST EPSS)
   * Package Health signals
   * SLA due dates, portal SLA events and `Outbox` work items (Azure DevOps)

### 3.3 Surgical Reachability Mode (Async CI Job)

1. Triggered on `main` (post-merge, nightly, or on-demand pipeline run).
2. CLI queries Portal for open, high-priority vulnerable packages on that project (no need to analyze clean packages).
3. CLI runs static IL / import analysis using existing CI build outputs and uploads verdicts back to Portal.

## 4. Non-Goals / Guardrails

* Do not remove standalone CLI/TUI capabilities (offline scanning, local HTML/SARIF exports, local policy gates).
* Do not require the Portal to clone repositories or execute arbitrary builds in this phase.
* Never fail CI builds silently when the Portal is unreachable unless `--portal-strict` is explicitly enabled.

## 5. Acceptance Criteria

* Architecture documentation clearly separates PR-time gating from continuous `main` intelligence.
* Portal mode allows skipping redundant CLI checks (such as package health) while keeping `main` health, CVE, EPSS, and KEV up to date via the Portal.
* Fallback behavior remains intact when the Portal is unreachable in non-strict mode.