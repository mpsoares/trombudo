# Spec: Reachability Analysis (Surgical Async Workflow)

Status: partial
`POST /api/v1/projects/{slug}/reachability` and persistence across scans are built (`ING-01`, decision `B1`). `GET /api/v1/projects/{slug}/reachability-targets` is not implemented. It is CLI-facing, so building it is a contract change: hold `portal-contract`, add its row to `contracts/README.md` and a `contracts/` note.

## 1. Objective

Bring Tromba CLI's static reachability verdicts (`reachable`, `package-reachable`, `unreachable`, `unknown`) and call chains into the Portal without slowing down PR gates or requiring the Portal to clone and build repositories.

## 2. Design Principles

* **Never block PRs with IL analysis:** Reachability runs asynchronously on `main` (nightly, post-merge, or on-demand) inside the existing CI/CD pipeline where SDKs, private feeds, and build outputs already live.
* **Surgical scope:** Only analyze packages that have **open relevant vulnerabilities** (e.g., `Critical`, `High`, `KEV`, or high `EPSS`), avoiding wasted compute on clean packages.
* **Safety invariant:** An `unreachable` verdict means *"no static path found"*, not *"not exploitable"*. **`KEV` findings are never exempt** from SLAs, alerts, or policy gates even when marked `unreachable`.

## 3. Workflow

1. **Fetch targets (optional optimization):** The CI job calls `GET /api/v1/projects/{slug}/reachability-targets` to retrieve open vulnerability findings requiring reachability evaluation (filtered by severity/KEV/EPSS or stale verdict).
2. **Analyze locally in CI:** After `dotnet build` (or with JS/TS sources available), the pipeline runs Tromba CLI with `--reachability`.
3. **Upload verdicts:** CLI pushes reachability results via `POST /api/v1/projects/{slug}/reachability` (or as part of a `POST /api/v1/scans` payload).
4. **Update Portal state:** Portal updates the matching `Findings`, recalculates applicable SLA/risk indicators (respecting the `KEV` invariant), and records the analysis timestamp.

## 4. Data Model (PostgreSQL)

Add fields to **`Findings`** (or a child table **`FindingReachability`** keyed by `(FindingId, Location)`):

* `ReachabilityStatus (Unknown | Unreachable | PackageReachable | Reachable)` — default `Unknown`.
* `ReachabilityReason (string, nullable)` — e.g., symbol map version or reason for `Unknown` (not built, analyzer package, missing assemblies).
* `CallChainJson (jsonb, nullable)` — static call path / import chain evidence when `Reachable`.
* `ReachabilityAnalyzedAt (datetime, nullable)`.
* `ReachabilitySourceRevision (string, nullable)` — commit SHA analyzed.

## 5. Endpoints

* `GET /api/v1/projects/{slug}/reachability-targets` (`RequirePipeline` / `RequireDev`)
  * Returns open findings on `DefaultBranch` that match configurable thresholds (default: `Critical`, `High`, `IsKev`, or `EPSS >= 0.5`) and lack a fresh reachability verdict for the current package version.
* `POST /api/v1/projects/{slug}/reachability` (`RequirePipeline`)
  * Accepts an array of `{ externalId, ecosystem, packageName, version, status, reason, callChain, sourceRevision }`.
  * Updates matching findings idempotently without overwriting SBOM inventory.
  * Validates `ScopedProjectId` for project-scoped API keys.
  * **Built (ING-01):** `sourceRevision` is required. `callChain` is stored as the existing `ReachabilityEvidence`; optional `level` and `symbols` are accepted like in a scan. The status/level rules, bounding and duplicate merge are the scan's (`ReachabilityRollup`). Responds `200 { received, updated, unmatched, stale, warnings[] }`; an unknown project is `404`, a mismatched scoped key `403`, bad input `400`. A verdict whose revision is not the project's current baseline commit is refused as `stale`; one that names no finding is `unmatched`.
  * **Persistence (ING-01):** a verdict is kept until the analysed revision changes. A baseline scan without a verdict keeps one reached on the same commit and clears any other; a scan that brings a verdict replaces it and records its own commit.

## 6. UI / Frontend Requirements

### 6.1 Filters & Badges

* Add standardized **Reachability** badges across **Project Findings**, **Global Findings Triage Inbox**, and **Executive Dashboard** summaries:
  * `Reachable` (red/high-priority indicator)
  * `Package Reachable` (amber indicator)
  * `Unreachable` (muted/gray indicator with tooltip: *"No static path found — verify before dismissing"*)
  * `Unknown` (neutral outline badge)
* Add a `reachability` filter (`Reachable`, `PackageReachable`, `Unreachable`, `Unknown`) in **Project Findings** and **Global Findings Triage Inbox**.

### 6.2 Finding Detail Drawer

* Dedicated **Reachability** section showing:
  * Current status badge and reason (e.g., *"Symbol-level hit via built-in .NET map"* or *"Project not built"*).
  * Expandable **Call Chain** / import path evidence when `Reachable`.
  * Analyzed commit SHA and timestamp (`ReachabilityAnalyzedAt`).
  * Clear notice if `IsKev == true` and `ReachabilityStatus == Unreachable`: *"KEV findings remain enforced regardless of static reachability."*

### 6.3 SLA Integration (Aligned with `plan/specs/sla-policies-metrics-spec.md`)

* Respect the project/tier `UnreachableBehavior` policy setting (`Default | Extend | Exclude`) — automatically ignored for `KEV`.

## 7. Acceptance Criteria

* Running the surgical reachability job only evaluates findings returned by `GET /api/v1/projects/{slug}/reachability-targets` (or matching open vulnerabilities).
* `POST /api/v1/projects/{slug}/reachability` persists status, reason, call chain, and commit SHA without altering `ProjectDependencies`.
* Project Findings, Global Findings Triage Inbox, and the Finding Detail Drawer display badges, filters, and call-chain evidence accurately.
* A `KEV` finding marked `Unreachable` remains active in SLA breach calculations and alerts.