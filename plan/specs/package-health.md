# Portal Package Health (`PH-01`, `PH-02`; replaces `P4-09`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: decisions `B5` and `PKG-HEALTH` in `plan/DECISIONS.md`. Order: `PH-01` (backend) → `PH-02` (frontend). `PH-02` and `COMP-03` both hold `route:/projects`, so they run one after the other, never in parallel.
Locks: `PH-01`: `migrations`. `PH-02`: `openapi-client`, `route:/projects` (`frontend/src/features/projects/**`), `route:/packages` (`frontend/src/features/packages/**`), `route:/admin` (`frontend/src/features/admin/**`, the feeds section only).
Contract impact: none. No CLI-facing surface in `contracts/README.md` changes. The portal ignores any health data a CLI might send; it fetches everything itself from the stored SBOM.

**Baseline (2026-12-20, `main` at `836bed9`):**

* **Inventory.** `packages` (`Package`: `Ecosystem`, `Name`, `Version`, unique on the three) is shared by every project; `project_dependencies` (`ProjectDependency`: `ProjectId`, `PackageId`, `IsTransitive`, scope flags) is each project's current protected-branch SBOM (`backend/src/TrombaPortal.Infrastructure/Entities/InventoryEntities.cs`). Ecosystem values the portal handles today are `nuget` and `npm` (`HttpVulnerabilityFeedClient.cs`, `AdvisoryService.cs`).
* **No health anywhere in the portal.** Scan ingest (`ScanIngestionService`, `ScanRequestReader`) reads no health fields, and no table, endpoint or UI shows deprecation, unlisting, abandonment or typosquats. `ActiveScan` (`plan/specs/background-jobs.md` §3) says it updates "package health when enabled", but `ActiveScanCoordinator` (`backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs`) implements nothing for it. This spec moves that responsibility to its own job (§6) and corrects the row.
* **Malware is already covered.** OSV `MAL-` advisories reach the portal as vulnerability findings through `FeedSync` / `ActiveScan`, with SLA and alerts. This spec does not add a malware signal.
* **The CLI has its own health checks** (`cli/src/Tromba.Core/Health/`: `RegistryMetadata.cs`, `PackageHealth.cs`, `Typosquat.cs`, `PopularPackages.cs`). They are a **behavioural reference only**: the backend must not reference `cli/` (`AGENTS.md`, repo boundaries), and decision `PKG-HEALTH` says to write a small, independent implementation. Where this spec differs from the CLI, the difference is deliberate and noted.
* **Jobs.** `PortalJobs` (`backend/src/TrombaPortal.Api/PortalJobs.cs`) schedules jobs from `BackgroundJobs:<Name>` config and holds the manual-run allow-list; `JobRunner.RunAsync` takes the advisory lock and writes `job_runs` (including `Skipped`). Next free advisory lock key in the registry is `728391051`.
* **Read APIs.** `GET /api/v1/projects/{id}/dependencies` (`IngestionReadEndpoints.GetProjectDependenciesAsync`, `ProjectDependencyItem`) has filters `ecosystem`, `license`, `isTransitive`, `vulnerableOnly`, `search`, `scope`, `excluded`. `GET /api/v1/packages/search` (`SearchPackagesAsync`, `PackageSearchResultItem`) requires `name`.
* **Settings pattern.** `report_settings` (`ReportSettings`, singleton row, `GET`/`PUT /api/v1/reports/settings`, audit `Report.SettingsUpdated`) is the model for the new settings row.
* **UI.** `ProjectDependenciesTab.tsx` (project page, Dependencies tab) and `PackageSearchPage.tsx` (`/packages`) list packages; `AdminFeedsSection.tsx` (`/admin/feeds`) shows `FeedSync` status with a "Run now" button.

## 1. Objective

In portal mode the CLI may skip its own health checks and only uploads the SBOM (and reachability). A package can become deprecated, unlisted or abandoned long after the last scan, and nothing in the portal would show it. Supply-chain risks that CVE feeds miss stay invisible.

Outcome: the portal checks the health of every `nuget` and `npm` package in the stored SBOMs by itself, from free public sources (the nuget.org registration API, the npm registry, and an offline list of popular names). It stores the result in its own `package_health` table, separate from findings, and refreshes it on a schedule. Users see health badges on a project's Dependencies tab and on the package list, and can filter by signal (for example "deprecated only"). An Admin can turn the feature off and set the abandoned threshold. Health is **information only**: it creates no findings, does not affect SLA, metrics, the health score, alerts or work items, and never denies a package.

## 2. Scope

* **Allowed (`PH-01`, backend):**
  * `backend/src/TrombaPortal.Infrastructure/**`: entities `PackageHealth`, `PackageHealthSettings`, their configurations, one EF migration and the model snapshot, the shared helper `PackageHealthRules` (§3.3).
  * `backend/src/Modules/Scanning/**`: new folder `Services/PackageHealth/` (registry client, typosquat matcher, embedded popular-names list, `PackageHealthSyncService`), new endpoints file for settings, `ScanningOptions` / `ScanningModule` registration.
  * `backend/src/Modules/Ingestion/Endpoints/IngestionReadEndpoints.cs` and `Contracts/IngestionContracts.cs`: health fields and filters on the two read endpoints (§5.2, §5.3).
  * `backend/src/TrombaPortal.Api/PortalJobs.cs` (schedule and manual-run allow-list) and `appsettings.json` (job defaults).
  * `backend/tests/**`, `docs/package-health.md` (new), `docs/README.md`, `docs/background-jobs.md`, `plan/ARCHITECTURE.md`, `plan/specs/background-jobs.md` (job row, config block, lock key), its `plan/TODO.md` row and lock.
* **Allowed (`PH-02`, frontend):** `frontend/src/api/schema.d.ts` (regenerated with `npm run gen:api`, never hand-edited), `frontend/src/features/projects/ProjectDependenciesTab.tsx`, `frontend/src/features/packages/PackageSearchPage.tsx`, `frontend/src/features/admin/AdminFeedsSection.tsx`, a new shared component `frontend/src/features/packages/PackageHealthBadges.tsx`, `docs/package-health.md` (UI section), its row and locks.
* **Forbidden:** `cli/**` (no reference, no change); any project reference from `backend/` to `cli/`; the findings model, SLA (`SlaRecorder`, `SlaMetrics`), the health score (`PostureCalculator`), alerts, the outbox and Azure DevOps work items; `GET /api/v1/policy` and every surface in `contracts/README.md`; `ActiveScanCoordinator` logic (only its comment/row in the spec changes); calls to any registry other than nuget.org and registry.npmjs.org; any authenticated or paid API.
* **Non-goals:** a malware signal (covered by OSV `MAL-` findings); denying, blocking or failing anything on health (`B5` "later", decision `PKG-HEALTH`); per-project health settings; private or mirrored feeds (skipped silently, §3.4); ecosystems other than `nuget` and `npm`; scorecard-style metrics (maintainer count, downloads, OpenSSF Scorecard); remediation classification (§11).

## 3. Rules

### 3.1 Signals

Four signals. Each is evaluated per stored package version (`packages.Id`) unless noted.

| Signal | Source | Fires when | Per |
| :--- | :--- | :--- | :--- |
| `Deprecated` | nuget.org registration leaf `catalogEntry.deprecation`; npm packument `versions[v].deprecated` (non-empty string) | the publisher deprecated **this version** | version |
| `Unlisted` | nuget.org leaf `catalogEntry.listed == false`; npm: the version appears in `time` but not in `versions`, or the packument has `time.unpublished` | **this version** was unlisted (NuGet) or unpublished (npm) | version |
| `Abandoned` | nuget.org: newest `published` among **listed** versions; npm: `time[dist-tags.latest]` | that date is more than `AbandonedAfterDays` days before now | package name (applied to every stored version) |
| `Typosquat` | offline embedded list of popular names (§3.5) | the name is not on the list and is one edit from, or a separator/case variant of, a popular name | package name |

1. A version can carry several signals at once. `Signals` in the API is the list of those that fire, in the order of the table.
2. `Deprecated` keeps the publisher's message (truncated to 500 characters), NuGet `reasons[]` (`Legacy`, `CriticalBugs`, `Other`), and the suggested alternative package when the registry gives one (NuGet `alternatePackage.id`; npm has none). The portal does not rank or score them.
3. `Abandoned` applies to direct **and** transitive dependencies. The CLI flags only direct ones; the portal flags both and lets the user narrow with the existing `isTransitive` filter, which is simpler and keeps one answer per package. *(Deliberate difference from the CLI.)*
4. `Abandoned` is computed **at read time** from the stored `LatestPublishedAt` and the current `AbandonedAfterDays`, so changing the threshold takes effect immediately, without a refetch. It is never stored as a boolean.
5. `Typosquat` is computed by the job from the embedded list and stored (`TyposquatOf`), so a new list shipped with a new build applies on the next run.
6. A version whose registry lookup did not succeed (`RegistryStatus` other than `Ok`) has no registry-based signal (`Deprecated`, `Unlisted`, `Abandoned`); it can still be `Typosquat`.

### 3.2 Registry status

`RegistryStatus` on each row says what the last lookup of the package name returned:

| Value | Meaning | Shown as |
| :--- | :--- | :--- |
| `Ok` | the registry returned metadata for the name | signals, if any |
| `NotFound` | `404` (or npm `{"error":"Not found"}`): the package is not on the public registry, typically a private feed | "Not on public registry" (muted), no signals except `Typosquat` |
| `VersionNotFound` | the name exists but the stored version does not (NuGet) and is not unpublished (npm) | "Version not on public registry" (muted) |
| `Error` | timeout, `5xx`, `429` after retries, oversized or unparsable body | "Health check failed" with `CheckedAt`; retried on the next run |

A package with **no row** yet has not been checked; the API returns `health: null` for it and the UI shows "Not checked yet".

### 3.3 Freshness, cache and rate limits

1. The unit of fetching is the package **name** `(Ecosystem, Name)` (NuGet names compared case-insensitively, npm case-sensitively). One fetch updates every stored version row of that name.
2. A name is **due** when any of its in-use versions has no row, or the oldest `CheckedAt` among them is older than `RefreshHours` (default `24`). Rows with `RegistryStatus = Error` are due after `ErrorRetryHours` (default `6`).
3. "In use" means referenced by at least one `project_dependencies` row of a non-archived project. Packages no project uses are not fetched; their rows are kept (they cost nothing) and deleted with the package by cascade.
4. Each run takes at most `MaxNamesPerRun` due names (default `2000`), never-checked names first, then oldest `CheckedAt`. The rest wait for the next run.
5. At most `MaxConcurrency` requests in flight per registry host (default `4`). On `429` the client honours `Retry-After` (capped at 60 s) once; a second `429` from the same host stops all further requests to that host for this run, and the remaining names of that host are left due (not marked `Error`).
6. Timeouts: 20 s per request. NuGet registration pages: at most 64 pages per name, and every page URL must be on the same origin as the index (as the CLI does). npm packument: at most `NpmMaxBytes` (default 64 MiB) read; larger is `Error` ("packument too large"). Requests use `User-Agent: TrombaPortal/1.0` and HTTP compression.
7. Fetching happens **outside** any database transaction (`background-jobs.md` §2). Results are written per batch of 200 names in one short transaction (upsert on `PackageId`).
8. `PackageHealthRules` (Infrastructure, no I/O) holds the read-time logic shared by the job and the read endpoints: `IsAbandoned(latestPublishedAt, now, days)` and `Signals(row, now, days)`.

### 3.4 Private feeds and unsupported ecosystems

1. The portal knows no private feed and sends no credentials. A name that is not on nuget.org / registry.npmjs.org is `NotFound`: no signal, not an error, not counted as a failed item in `job_runs`, logged at `Debug` only.
2. Ecosystems other than `nuget` and `npm` are never fetched and get no row (`health: null`, "Not checked").
3. A private package whose name **also exists** on the public registry will be checked against the public one. That is accepted for now (it is also the dependency-confusion case). Documented in `docs/package-health.md`; no mitigation in this spec.

### 3.5 Typosquat

1. The embedded list lives in `backend/src/Modules/Scanning/Services/PackageHealth/popular-packages.json` (`{ "nuget": [...], "npm": [...] }`, `EmbeddedResource`). Its first version may be a one-time copy of the names in the CLI's `PopularPackages.cs`; after that the portal list is maintained here. No runtime reference to `cli/`.
2. Match rule (same intent as the CLI, written independently): a name on the list never matches. Otherwise it matches popular name `p` when (a) both fold to the same string after lower-casing and removing `-`, `_`, `.`, or (b) both are at least 5 characters long and exactly one Damerau-Levenshtein edit apart (insert, delete, substitute, adjacent swap), comparing lower-case for NuGet and exact for npm. A one-edit match is dropped when either name ends in a digit. npm scope imitation (`@x/react`) is not flagged. The first match in ordinal order of the list wins and is stored in `TyposquatOf`.
3. Typosquat is evaluated for every in-use `nuget` / `npm` name on every run, whatever its `RegistryStatus`, because it needs no network.

### 3.6 Settings

1. One global settings row (`package_health_settings`): `Enabled` (default `true`) and `AbandonedAfterDays` (default `730`, allowed `90`–`3650`). No per-project override (follow-up §11).
2. `Enabled = false`: the job records a `Skipped` run and fetches nothing; stored rows are kept; the read endpoints return `health: null` on every item and reject the `health` filter with `400` (§5). Turning it on again shows the stored data immediately (with its `CheckedAt`) and the next run refreshes what is due.
3. The job's scheduling config (`BackgroundJobs:PackageHealthSync:Enabled`) is the operator switch for the loop; the settings row is the product switch. Both must be on for fetching to happen.

### 3.7 What health never does

Health creates no `findings` row, no `sla_checkpoints`, no outbox event and no audit entry per signal. It does not change `PostureCalculator`, SLA metrics, badges, reports or the policy returned to the CLI. A later "deny on health" needs its own decision and spec.

## 4. Data Model (`PH-01`, claim `migrations`)

One EF migration `AddPackageHealth` (not `BackgroundJobs.sql`).

### 4.1 `package_health` (new, entity `PackageHealth`)

| Column | Type | Null | Notes |
| :--- | :--- | :--- | :--- |
| `PackageId` | `uuid` | no | PK and FK → `packages.Id`, `ON DELETE CASCADE` |
| `RegistryStatus` | `varchar(24)` | no | `Ok`, `NotFound`, `VersionNotFound`, `Error` (check constraint `ck_package_health_registry_status`) |
| `IsDeprecated` | `boolean` | no | default `false` |
| `DeprecationMessage` | `varchar(500)` | yes | publisher text, truncated |
| `DeprecationReasons` | `text[]` | yes | NuGet reasons; null for npm |
| `AlternativePackage` | `varchar(256)` | yes | NuGet `alternatePackage.id` |
| `IsUnlisted` | `boolean` | no | default `false` |
| `LatestVersion` | `varchar(128)` | yes | newest listed (NuGet) / `dist-tags.latest` (npm) |
| `LatestPublishedAt` | `timestamptz` | yes | input to `Abandoned` |
| `TyposquatOf` | `varchar(256)` | yes | matched popular name |
| `CheckedAt` | `timestamptz` | no | last registry lookup attempt (or typosquat-only evaluation for a never-fetched row) |
| `LastError` | `varchar(500)` | yes | safe summary when `Error` (no URLs with credentials, no bodies) |

Indexes: `(CheckedAt)`; partial indexes `(PackageId) WHERE "IsDeprecated"`, `WHERE "IsUnlisted"`, `WHERE "TyposquatOf" IS NOT NULL` for the filters; `(LatestPublishedAt)`.

Navigation: `Package.Health` (one-to-zero-or-one). No column is added to `packages` or `project_dependencies`.

### 4.2 `package_health_settings` (new, entity `PackageHealthSettings`)

`Id (uuid, PK)`, `Enabled (boolean, default true)`, `AbandonedAfterDays (int, default 730, check 90–3650 as ck_package_health_settings_abandoned_days)`, `UpdatedBy (varchar(200), null)`, `UpdatedAtUtc (timestamptz, null)`. Singleton: read the first row, create it with defaults on first `PUT` or first job run if missing (same as `ReportSettings`).

### 4.3 Enums (Infrastructure)

`PackageHealthSignal { Deprecated, Unlisted, Abandoned, Typosquat }` and `PackageRegistryStatus { Ok, NotFound, VersionNotFound, Error }`, stored as strings.

## 5. Endpoints

### 5.1 Settings (`PH-01`)

* `GET /api/v1/package-health/settings` (`RequireDev`) → `PackageHealthSettingsResponse(bool Enabled, int AbandonedAfterDays, string? UpdatedBy, DateTimeOffset? UpdatedAtUtc)`. Dev may read it because the UI needs `Enabled` to show or hide health; it holds no secret.
* `PUT /api/v1/package-health/settings` (`RequireAdmin`), body `UpdatePackageHealthSettingsRequest(bool Enabled, int AbandonedAfterDays)` → `200` with the response above; `400 ValidationProblem` when `AbandonedAfterDays` is outside `90`–`3650`. Audited (§8). Idempotent.

### 5.2 `GET /api/v1/projects/{id}/dependencies` (changed, `PH-01`)

* New query parameter `health` (comma list of `deprecated`, `unlisted`, `abandoned`, `typosquat`, or the single value `any`), case-insensitive. Semantics: a dependency matches when its package carries **any** of the listed signals. Unknown values → `400 ValidationProblem` (`health`). When health is disabled (§3.6) → `400 ValidationProblem` ("Package health is disabled").
* `ProjectDependencyItem` gains `PackageHealthInfo? Health = null` (optional, last parameter; existing clients unaffected).
* `PackageHealthInfo(IReadOnlyList<PackageHealthSignal> Signals, PackageRegistryStatus RegistryStatus, bool IsDeprecated, string? DeprecationMessage, IReadOnlyList<string>? DeprecationReasons, string? AlternativePackage, bool IsUnlisted, bool IsAbandoned, string? LatestVersion, DateTimeOffset? LatestPublishedAt, string? TyposquatOf, DateTimeOffset CheckedAt)`. `null` when there is no row, the ecosystem is unsupported, or health is disabled.
* Filtering and the abandoned cut-off run in SQL (`LatestPublishedAt < now - AbandonedAfterDays`), before pagination, so `totalCount` is correct.

### 5.3 `GET /api/v1/projects/{id}/package-health` (new, `PH-01`)

`RequireDev`. Project-level summary for the chips above the Dependencies tab: `ProjectPackageHealthSummary(bool Enabled, int Deprecated, int Unlisted, int Abandoned, int Typosquat, int AnySignal, int NotChecked, int NotOnPublicRegistry, DateTimeOffset? OldestCheckedAt)`. Counts are distinct packages in the project's current `project_dependencies`. `404 ProblemDetails` for an unknown project. When disabled: `Enabled = false`, all counts `0`.

### 5.4 `GET /api/v1/packages/search` (changed, `PH-01`)

* `PackageSearchResultItem` gains `PackageHealthInfo? Health = null`.
* New `health` parameter, same values and errors as §5.2.
* `name` becomes optional **when `health` is given** (org-wide "which deprecated packages are in use?"). Without both, the existing `400` for missing `name` stays. With `health` and no `name`, `includeUnused` is forced to `false`.

### 5.5 Manual run

`POST /api/v1/admin/jobs/{jobName}/run` accepts `PackageHealthSync` (add to the allow-list in `PortalJobs.Map` and the "Manual run" column in `background-jobs.md` §3).

## 6. Background Jobs

* **Name:** `PackageHealthSync`, own job (not inside `ActiveScan`: different cadence, different external hosts, and a slow registry must not delay vulnerability re-evaluation).
* **Config (`BackgroundJobs:PackageHealthSync:`):** `Enabled` (default `true`), `IntervalHours` (default `6`), `RunOnStartup` (default `false`), `RefreshHours` (`24`), `ErrorRetryHours` (`6`), `MaxNamesPerRun` (`2000`), `MaxConcurrency` (`4`), `NpmMaxBytes` (`67108864`). Registry base URLs under `Scanning:` like the other feeds: `NuGetRegistrationBaseUrl` (default `https://api.nuget.org/v3/registration5-gz-semver2/`) and `NpmRegistryBaseUrl` (default `https://registry.npmjs.org/`), overridable for tests.
* **Advisory lock key:** take the **next free key in the registry** (`plan/specs/background-jobs.md` §3.1) at implementation time and register it in the same PR. Today that is `728391051`; if `BG-02` has merged first and taken it, use the next one. Define it as `PackageHealthSyncService.AdvisoryLockKey`.
* **Manual run:** yes.
* **Flow:** read settings → `Skipped` with reason when disabled → select due names (§3.3) → evaluate typosquat for all in-use names → fetch due names from the registry with bounded concurrency → upsert rows in batches → finish.
* **`job_runs`:** `ItemsProcessed` = names fetched with `Ok`, `NotFound` or `VersionNotFound`. `Error` names don't count. The run is `Succeeded` even when some names errored. It is `Failed` only when the job itself throws (database unavailable, for example). `ErrorMessage` on success stays empty; per-name errors live in `package_health.LastError`.
* **HTTP:** a named `HttpClient` `PackageRegistry` registered in `ScanningModule` with automatic gzip/deflate decompression, behind an `IPackageRegistryClient` interface so tests can fake it (as `IVulnerabilityFeedClient` is faked today).
* Correct the `ActiveScan` row in `background-jobs.md` §3: remove "and package health when enabled" and add the `PackageHealthSync` row and its config block (§4 there).

## 7. UI (`PH-02`)

All views read `GET /api/v1/package-health/settings`. When `Enabled = false` they hide health columns, chips and filters entirely (no empty column).

1. **Shared `PackageHealthBadges`** (`frontend/src/features/packages/PackageHealthBadges.tsx`): one small badge per signal: `Deprecated` (amber; red when `DeprecationReasons` contains `CriticalBugs`), `Unlisted` (amber), `Abandoned` (muted), `Typosquat` (red). Tooltip shows the message, alternative, latest version and date, "similar to `<TyposquatOf>`", and "checked `<CheckedAt>`". Muted text for `NotFound` / `VersionNotFound` / `Error` / not checked (§3.2). Uses existing shadcn `Badge` and tooltip components; no new dependency.
2. **Project → Dependencies tab** (`ProjectDependenciesTab.tsx`):
   * A row of chips above the table from `GET /api/v1/projects/{id}/package-health`: "Deprecated N · Unlisted N · Abandoned N · Typosquat N", plus a muted "N not on public registry" and "checked as of `<OldestCheckedAt>`". Clicking a chip sets the health filter to that signal. Chips with `0` are shown disabled.
   * A **Health** filter (`Select`: All, Any issue, Deprecated, Unlisted, Abandoned, Typosquat) next to the existing filters, sent as `health`. It combines with the other filters and resets `page` to 1.
   * A **Health** column with `PackageHealthBadges`.
3. **Package list** (`/packages`, `PackageSearchPage.tsx`): a **Health** column with `PackageHealthBadges`, and the same Health filter. With a health filter selected the name box may be empty (org-wide list, §5.4); the search button is enabled when either is set.
4. **Admin → Data Sources & Feeds** (`/admin/feeds`, `AdminFeedsSection.tsx`): a "Package Health (PackageHealthSync)" card. Admin sees and edits `Enabled` and `AbandonedAfterDays` (number input, 90–3650, server errors shown inline), last run status/time from `GET /api/v1/admin/jobs`, and "Run now" (`POST /api/v1/admin/jobs/PackageHealthSync/run`), with the same feedback pattern as the FeedSync card.
5. Loading: skeleton or "Loading…" as the surrounding table does. Error from the summary endpoint: hide the chips and keep the table usable.

## 8. Audit, Security & Observability

* Audit action **`PackageHealth.SettingsUpdated`** (`EntityType = PackageHealthSettings`, `DetailsJson` with old and new `Enabled` and `AbandonedAfterDays`) on every `PUT`. Signal changes are **not** audited (they come from public data and change often).
* Only public, unauthenticated GETs to the two configured hosts. No credentials, tokens or private feed URLs are configured, sent, stored or logged. `LastError` and logs never contain response bodies.
* Registry text (deprecation message, alternative name) is untrusted: stored truncated, returned as JSON strings, rendered as text (never HTML, never a link unless it is the package's own registry page built by the UI).
* Metrics: increment the existing job-run metric through `JobRunner` (nothing new required). Optional counter `tromba.package_health.fetches` with bounded tags `registry` (`nuget`, `npm`) and `outcome` (`ok`, `not_found`, `error`, `rate_limited`). No package names in metric tags.
* Logs: one `Information` line per run (names due, fetched, not found, errors, hosts rate-limited); per-name failures at `Debug`.

## 9. Docs to Update

* `PH-01`: `docs/package-health.md` (new: what each signal means, sources, freshness, private feeds, settings, that it is information only), link in `docs/README.md`; `docs/background-jobs.md` (new job and config); `plan/ARCHITECTURE.md` (tables `package_health`, `package_health_settings`, job `PackageHealthSync` in "Added after Phase 0"); `plan/specs/background-jobs.md` (job row, config block, lock key row, `ActiveScan` row corrected); this spec's `Status:`.
* `PH-02`: `docs/package-health.md` UI section (Dependencies tab chips and filter, package list, admin card); this spec's `Status:`.
* No `contracts/` note (no contract surface changes).

## 10. Acceptance Criteria

`PH-01` (backend):

1. Migration `AddPackageHealth` creates both tables with the columns, constraints and indexes in §4; deleting a `packages` row deletes its `package_health` row. (`SchemaConstraintTests`)
2. With a fake `IPackageRegistryClient`: a NuGet version with `deprecation` (reasons `CriticalBugs`, alternate `X`) yields `IsDeprecated`, the reasons and `AlternativePackage = X`; a `listed: false` version yields `IsUnlisted`; an npm version with a `deprecated` string yields `IsDeprecated`; an npm version present in `time` but absent from `versions` yields `IsUnlisted`. (`PackageHealthSyncTests`, integration)
3. `Abandoned` fires when `LatestPublishedAt` is older than `AbandonedAfterDays` and stops firing right after the threshold is raised via `PUT`, with no job run in between. (`PackageHealthSyncTests`, `PackageHealthRulesTests` unit)
4. A `404` from the registry stores `RegistryStatus = NotFound`, no registry signal, and the run is `Succeeded`; a `5xx` stores `Error` with `LastError` and the name is due again after `ErrorRetryHours`. A second `429` from a host stops further calls to that host in the run and leaves those names due. (`PackageHealthSyncTests`)
5. Typosquat: `lodahs` / `Newtonsoft.Jsno` match (`lodash`, `Newtonsoft.Json`); `lodash`, `react-dom`, `lodash4` (trailing digit) and a 4-character name do not; separator/case variants (`Newtonsoft_Json`) match. (`TyposquatMatcherTests`, unit)
6. Due selection: never-checked names first, then oldest `CheckedAt`; names checked within `RefreshHours` are not fetched; archived-only and unused packages are not fetched; at most `MaxNamesPerRun` names per run. (`PackageHealthSyncTests`)
7. With settings `Enabled = false` the run is `Skipped` and makes no HTTP call; the read endpoints return `health: null` and `health=deprecated` returns `400`. (`PackageHealthSyncTests`, `IngestionReadEndpointsTests`)
8. `GET /api/v1/projects/{id}/dependencies?health=deprecated,typosquat` returns only matching dependencies with correct `totalCount`; `health=bogus` returns `400 ValidationProblem`; items carry `health` when a row exists. (`IngestionReadEndpointsTests`)
9. `GET /api/v1/projects/{id}/package-health` returns per-signal distinct-package counts for the project and `404` for an unknown project. (`IngestionReadEndpointsTests`)
10. `GET /api/v1/packages/search?health=any` works without `name` and returns only packages in use; without `name` and `health` it still returns `400`. (`IngestionReadEndpointsTests`)
11. `PUT /api/v1/package-health/settings` is `403` for Dev and Auditor, `400` for `AbandonedAfterDays = 30`, and writes one `PackageHealth.SettingsUpdated` audit row. `GET` works for Dev. (`PackageHealthSettingsTests`)
12. `POST /api/v1/admin/jobs/PackageHealthSync/run` returns `202`; the job holds its own advisory lock key, registered in `background-jobs.md` §3.1 and unique in the codebase (`grep -rn "7283910" backend/src` shows no duplicate). (`BackgroundJobsTests`)
13. No finding, SLA checkpoint, outbox message or posture change results from a health signal: a project with only deprecated packages has the same findings, SLA metrics and health score before and after a run. (`PackageHealthSyncTests`)
14. `dotnet build` passes; no `backend` project references `cli/`.

`PH-02` (frontend):

15. `schema.d.ts` regenerated by `npm run gen:api` contains `PackageHealthInfo`, the `health` parameters, `/api/v1/projects/{id}/package-health` and `/api/v1/package-health/settings`; the diff is additive.
16. Dependencies tab shows the chips, Health filter and Health column; clicking "Deprecated" chip filters the table to deprecated packages.
17. `/packages` shows the Health column and can list all in-use packages with a selected signal without a name.
18. `/admin/feeds` shows the Package Health card; an Admin can change the threshold and run the job; a Dev or Auditor does not see the edit controls.
19. With health disabled, no health column, chip or filter appears anywhere.
20. `npm run typecheck` and `npm run build` pass.

## 11. Out of Scope / Follow-ups

* **Deny or fail on health** (`B5` "later"): needs a decision and its own spec; it would extend `GET /api/v1/policy` and is a contract change.
* **Per-project health settings** (threshold, on/off per project): not now; global only.
* **Private feeds** (authenticated registries, dependency-confusion detection for private names that also exist publicly).
* **More ecosystems** (PyPI, Maven, Go) when the portal ingests them.
* **Health on the project list or dashboard** (for example a "deprecated packages" count per project or a dashboard tile).
* **Remediation classification** from the original `P4-09` (upgrade type `patch` / `minor` / `major`, transitive `pin`, `no fix`, fix target/command, shown in Quick-Win Remediation and the Finding drawer) is **not covered by this spec and is not covered anywhere else today**. State on `main` (`836bed9`): the CLI report schema has `upgradeType` (`patch|minor|major`), `isFixable` and `recommendedFix` per finding (`cli/schemas/report.v1.schema.json`), but the portal upload contract does not carry them, `findings` stores only `FixedVersion`, and the Quick-Win leaderboard (`QuickWinRemediationItem`, `DashboardContracts.cs`) ranks packages by `FixedVersion` alone. The archived `CLI-02` text mentioned `UpgradeType`; the live `CLI-02` row does not. It needs its own task and spec (portal-side classification from `FixedVersion` vs. the stored version, or a contract change to receive the CLI's values).

## 12. As Built

- **`PH-01` (backend):** Built. Added EF migration `AddPackageHealth` (`package_health`, `package_health_settings`), `PackageHealthRules`, embedded `popular-packages.json` + `TyposquatMatcher`, `HttpPackageRegistryClient` (`PackageRegistry` HTTP client), `PackageHealthSyncService` (advisory lock key `728391053`, registered in `plan/specs/background-jobs.md` §3.1 — leaving `728391051` for `BG-02` and `728391052` for `SBOM-03`), settings endpoints (`GET`/`PUT /api/v1/package-health/settings` with `PackageHealth.SettingsUpdated` audit), `GET /api/v1/projects/{id}/package-health`, `health` filter + `Health` field on `GET /api/v1/projects/{id}/dependencies` and `GET /api/v1/packages/search`, optional `tromba.package_health.fetches` metric, and `docs/package-health.md`.
- **`PH-02` (frontend):** Built. Regenerated `frontend/src/api/schema.d.ts` via `npm run gen:api`, added shared `PackageHealthBadges` + `HealthFilterSelect` + `usePackageHealthSettings` (`frontend/src/features/packages/PackageHealthBadges.tsx`), wired summary chips, Health filter, and Health column in `ProjectDependenciesTab.tsx`, added Health filter (optional name for org-wide search) and Health display in `PackageSearchPage.tsx`, added the **Package Health (`PackageHealthSync`)** card with settings edit and manual run in `AdminFeedsSection.tsx` (all health UI hidden when disabled), and documented the UI in `docs/package-health.md`.
