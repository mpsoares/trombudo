# Watchlist Rule Refinement: Vendor, Product & Version Scope (`WL-01`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: `P4-10` (`plan/specs/watchlist.md`), `WATCHLIST-ENRICH`
Locks: `migrations`, `openapi-client`, `route:/watchlist`, `route:/admin`
Contract impact: none. The CLI does not use these endpoints.

**Baseline (2026-12-28, `main` at `6fbf47e`):** `P4-10` (`plan/specs/watchlist.md`) is built. `WatchlistRule` (`backend/src/TrombaPortal.Infrastructure/Entities/WatchlistEntities.cs`) holds a single normalized unique `Keyword` matched via `WatchlistMatcher` (`backend/src/TrombaPortal.Infrastructure/Watchlist/WatchlistMatcher.cs`) against `Vendor + Product + Title + Summary`. `NvdRatings.SearchKeywordAsync` (`backend/src/Modules/Scanning/Services/NvdRatings.cs`) does not parse `cve.configurations` (so NVD records have `Vendor = null`, `Product = null`, and no version ranges). `EuvdClient.ParseItem` (`backend/src/Modules/Scanning/Services/Watchlist/EuvdClient.cs`) reads `enisaIdVendor` and `enisaIdProduct[].product.name` but ignores `product_version` and keeps placeholder strings. Endpoints live in `WatchlistEndpoints.cs` / `WatchlistContracts.cs`; UI lives in `frontend/src/features/watchlist/WatchlistRulesCard.tsx` and `WatchlistPage.tsx`.

## 1. Objective

Reduce false-positive noise on `/watchlist` and automatic Azure DevOps work items by letting Admins optionally refine a keyword rule with `Vendor`, `Product`, and `VersionScope`. Refinements are evaluated locally after merging source records so upstream recall stays intact and exact installed versions are never sent to external APIs.

## 2. Scope

* **Allowed:** `backend/src/TrombaPortal.Infrastructure/Entities/WatchlistEntities.cs`, `backend/src/TrombaPortal.Infrastructure/Persistence/Configurations/WatchlistConfigurations.cs`, EF migration (`migrations`), `backend/src/TrombaPortal.Infrastructure/Watchlist/`, `backend/src/Modules/Scanning/` (watchlist sources, merger, sync service, contracts, endpoints), `backend/src/Modules/Integrations/` (work item description formatting if affected versions are shown), `frontend/src/api/schema.d.ts`, `frontend/src/features/watchlist/`, `frontend/src/features/admin/admin.tour.ts`, unit/integration tests, and `docs/watchlist.md`.
* **Forbidden:** findings, SLA, health scores, `Finding.IsKev`, CRA signals, `BackgroundJobs.sql`, and `cli/`.
* **Non-goals:** multiple rules for the same keyword (keyword stays globally unique), removing `Keyword`, sending `vendor=`, `product=`, or version strings to NVD/EUVD query endpoints, retroactively deleting stored advisories when a rule is tightened, or a CPE dictionary/autocomplete picker.

## 3. Rules

### 3.1 Rule fields, normalization & start-over

1. **`Keyword` stays required, normalized, unique, and immutable** (3–100 characters, `WatchlistMatcher.NormalizeKeyword`), unchanged from `P4-10`.
2. **Optional `Vendor` and `Product`:** nullable strings, normalized with `WatchlistMatcher.NormalizeKeyword` (lower-case, collapsed whitespace). Blank/whitespace saves as `null`. When set, each must be 2–100 characters (`400` naming `vendor` or `product`). Both are editable via `PUT /api/v1/watchlist-rules/{id}`.
3. **Optional `VersionScope`:** nullable string, trimmed, max 100 characters, editable via `PUT /api/v1/watchlist-rules/{id}`. Blank/whitespace saves as `null`. Leading `v`/`V` is stripped and `.*` is normalized to `.x`. Accepted forms:
   * **Branch wildcard:** `<major>.x` or `<major>.<minor>.x` (e.g., `16.x`, `16.4.x`), interpreted as the half-open interval `[16, 17)` or `[16.4, 16.5)`.
   * **Exact version:** 2 to 4 dot-separated non-negative integers (e.g., `16.4`, `16.4.2`, `10.0.19045.1`), interpreted as `[v, v]` with trailing-zero equivalence (`16.4` equals `16.4.0`). A bare single integer such as `16` is rejected (`400`) to avoid ambiguity — use `16.x` instead.
   * **Comparator range:** 1 or 2 comma-separated bounds using `<`, `<=`, `>`, `>=`, or `=` with an exact version (e.g., `>=16.0, <17.0`, `>=26.0.0`). Lower bound must not exceed upper bound (otherwise `400`).
   * Invalid syntax returns `400` naming `versionScope`.
4. **Starting over:** extends `P4-10` §3.1 rule 5. Editing a rule also resets `StartedAt` to now, clears its `watchlist_sync_states`, and queues `WatchlistSync` (`WatchlistRuleChanged`) when `Vendor`, `Product`, or `VersionScope` is **cleared or changed to a different value** (e.g., `16.x` → `17.x`, or `postgresql` → `null`). Pure tightening (`null` → non-null) does not start over. Existing stored advisories are never deleted on rule edit.

### 3.2 Fetching & structured metadata extraction

1. **Outbound queries do not change.** NVD still uses `keywordSearch=<keyword>` and EUVD still uses `text=<keyword>`. `Vendor`, `Product`, and `VersionScope` are **never** sent to NVD or ENISA (avoids EUVD `product=` recall gaps noted in `plan/specs/watchlist.md` §3.2 and keeps installed versions private).
2. **NVD API 2.0 (`NvdRatings.SearchKeywordAsync`):** parse `cve.configurations[].nodes[].cpeMatch[]` entries where `vulnerable` is `true`:
   * Parse CPE 2.3 `criteria` (`cpe:2.3:<part>:<vendor>:<product>:<version>:...`): normalize underscores to spaces for human/word matching; skip wildcard `*` / `-` vendor or product tokens.
   * Build an affected version interval from `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`, or the 5th CPE component (`version`) when it is neither `*` nor `-`. A `*` / `-` version with no start/end bounds represents all versions `(-∞, +∞)`.
   * Record each parsed `(Vendor, Product, VersionRange)` tuple on `WatchlistRawRecord`, and populate `WatchlistRawRecord.Vendor` / `Product` from the distinct extracted CPE vendors and products.
3. **ENISA EUVD (`EuvdClient.ParseItem`):**
   * Treat CNA placeholder tokens (`n/a`, `unknown`, `unspecified`, `none`, `-`) as missing (`null`) rather than real vendor or product names.
   * Parse `product_version` on each `enisaIdProduct` entry (tolerant of both `enisaIdProduct[].product.product_version` and `enisaIdProduct[].product_version`):
     * Parse deterministic forms into intervals: exact versions (`16.4.2`), wildcards (`16.x`, `16.*`), single bounds (`< 16.4`, `<= 16.4`, `> 15.0`, `>= 15.0`, `before 16.4`, `prior to 16.4`, `through 16.4`), and compound ranges (`15.0 < 16.4`, `>= 15.0, < 16.4`, `15.0 - 15.7`, `15.0 through 15.7`).
     * Treat placeholders (`n/a`, `unspecified`, `unknown`, `0`, `*`, empty) and unparseable strings as `UnknownVersion` (never as an empty range).
4. **CISA KEV:** continues to supply `Vendor` (`vendorProject`) and `Product` (`product`) with placeholder stripping; has no version data (`UnknownVersion`).

### 3.3 Merging (`WatchlistMerger`)

1. All `P4-10` merging rules remain unchanged (canonical ID `CVE > GHSA > EUVD`, never merge distinct CVEs, severity precedence `NVD > EUVD > Unknown`, KEV union).
2. Keep extracted `AffectedEntries` with their source (`Nvd` or `Euvd`) on `AdvisoryCandidate` so version evaluation can apply source precedence (`NVD > EUVD`).
3. Format a concise, deduplicated human-readable `AffectedVersions` summary (max 500 chars) from the authoritative parsed entries (preferring NVD CPE bounds, falling back to EUVD `product_version` values).

### 3.4 Matching (`WatchlistMatcher`)

Evaluated in order after merging:

1. **Enabled & Keyword:** unchanged (`rule.IsEnabled`; every word of `rule.Keyword` appears as a whole word in `Vendor + Product + Title + Summary`).
2. **Optional `Vendor` refinement:** when `rule.Vendor` is set and the candidate has non-empty structured `Vendor` metadata (placeholders already stripped), every word of `rule.Vendor` must appear as a whole word in `candidate.Vendor`. When the candidate has **no** structured `Vendor` metadata (e.g., an unanalyzed NVD CVE with no CPEs yet), fail open and continue.
3. **Optional `Product` refinement:** when `rule.Product` is set and the candidate has non-empty structured `Product` metadata, every word of `rule.Product` must appear as a whole word in `candidate.Product`. When the candidate has **no** structured `Product` metadata, fail open and continue.
4. **Severity & KEV (unchanged):** if `rule.RequireKev` and `!candidate.IsKev`, reject. An exploited advisory (`candidate.IsKev`) always bypasses `rule.MinSeverity`. Unrated non-exploited advisories never match.
5. **Optional `VersionScope` refinement (drop out-of-scope when defined):**
   * If `rule.VersionScope` is `null`: match passes with `VersionMatch = NotScoped`.
   * If `rule.VersionScope` is set:
     * Select authoritative version entries: use **NVD** entries if NVD produced at least one parseable entry; otherwise fall back to **EUVD** entries. When `rule.Vendor` or `rule.Product` is set and at least one entry from the selected source matches those fields, scope version evaluation to those matching entries only (so multi-product CVEs check the right product's bounds).
     * If the selected entries contain **no** parseable version ranges, or contain an unparseable non-placeholder version string on a matching product entry: **fail open** — match passes with `VersionMatch = Unconfirmed`.
     * Otherwise, test interval intersection between `rule.VersionScope` and each parsed affected range:
       * If **at least one** affected range intersects `rule.VersionScope` (including unbounded all-versions `*`): match passes with `VersionMatch = Confirmed`.
       * If **none** intersect: **drop the advisory** (no row stored, no notification, no work item). This applies to all advisories whose version is provably out of scope; KEVs without version data (such as CISA KEV before NVD CPEs exist) still pass via fail-open above.
6. **Age window (unchanged):** published or known exploited no earlier than 30 days before `rule.StartedAt`.
7. **Multi-rule precedence (unchanged):** oldest matching rule is recorded (`MatchedRuleId`, `MatchedKeyword`), and its `VersionMatch` is stored on the advisory.

### 3.5 Re-sync updates on existing advisories

When a later sync re-observes an already-stored advisory (for example, after NVD adds CPEs to a previously unanalyzed CVE), `WatchlistSyncService` updates `Vendor`, `Product`, `AffectedVersions`, and `VersionMatch` (evaluated against its `MatchedRuleId` if the rule still exists) without deleting the row or altering its triaged status, notes, or work item (except the existing KEV reopening rule in `P4-10` §3.5.3).

## 4. Data Model (claim `migrations`)

EF migration `AddWatchlistRuleRefinements` (no changes to `BackgroundJobs.sql`):

* `watchlist_rules`:
  * `Vendor varchar(100) null`
  * `Product varchar(100) null`
  * `VersionScope varchar(100) null`
* `system_advisories`:
  * `AffectedVersions varchar(500) null`
  * `VersionMatch varchar(20) not null default 'NotScoped'` (enum `SystemAdvisoryVersionMatch`: `NotScoped`, `Confirmed`, `Unconfirmed`)

Existing rows require no data backfill: existing rules keep `null` refinements and behave identically to `P4-10`; existing advisories default to `VersionMatch = 'NotScoped'`.

## 5. Endpoints

All auth policies stay as in `P4-10` / `AUTH-03`:

* `GET /api/v1/watchlist-rules` (`RequireDev`): `WatchlistRuleResponse` adds `vendor`, `product`, and `versionScope` (`string?`).
* `POST /api/v1/watchlist-rules` (`RequireAdmin`): `CreateWatchlistRuleRequest` adds optional `vendor`, `product`, and `versionScope` (all default `null`). Returns `400` (`ValidationProblem`) naming invalid fields (`vendor`, `product`, `versionScope`).
* `PUT /api/v1/watchlist-rules/{id}` (`RequireAdmin`): `UpdateWatchlistRuleRequest` adds optional `vendor`, `product`, and `versionScope` (all default `null`). Same `400` validation; triggers start-over per §3.1 rule 4.
* `GET /api/v1/system-advisories` (`RequireDev`): `SystemAdvisoryResponse` adds `affectedVersions` (`string?`) and `versionMatch` (`NotScoped | Confirmed | Unconfirmed`). Adds optional query parameter `versionMatch`.
* `PATCH /api/v1/system-advisories/{id}` (`RequireAuditor`, or `RequireAppSecAuditor` once `AUTH-03` lands): unchanged request; returns updated `SystemAdvisoryResponse`.

## 6. Background Jobs

None added. `WatchlistSync` (advisory lock `728391055`, trigger `WatchlistRuleChanged`) continues to run on its existing schedule and manual-run hooks using the enriched parsing, merging, and matching rules.

## 7. UI

* **`/admin/feeds` (`WatchlistRulesCard.tsx`):**
  * Add optional **Vendor**, **Product**, and **Version scope** fields to the Add/Edit watchlist rule dialog (under a clear "Optional refinements" group).
  * Show inline syntax hints for **Version scope** (`16.x`, `16.4.2`, `>=16.0, <17.0`) and a note that refinements are evaluated locally and never sent to NVD or ENISA.
  * Display active refinements compactly in the rule row alongside the keyword.
  * Update `admin.tour.ts` step copy for the Watchlist rules card.
* **`/watchlist` (`WatchlistPage.tsx`):**
  * Show `AffectedVersions` (when present) and a subtle `VersionMatch` badge (`In scope` for `Confirmed`, `Version unconfirmed` for `Unconfirmed`; none for `NotScoped`).
  * Add optional **Version match** filter alongside existing Status/Severity/Exploited/Rule filters.
  * Update the top informational notice to explain that rules with a version scope automatically exclude advisories whose affected ranges do not overlap the configured scope, while keeping advisories with unconfirmed version data.
  * Update `watchlist.tour.ts` copy.

## 8. Audit, Security & Observability

* **Audit:** `WatchlistRule.Created` and `WatchlistRule.Updated` payloads include `Vendor`, `Product`, and `VersionScope` (previous and current on update, alongside `StartedOver`).
* **Privacy:** Only `Keyword` leaves the portal in NVD and ENISA HTTP requests. `Vendor`, `Product`, and `VersionScope` are never sent externally, so upstream services never learn the exact software versions a company runs.
* **Untrusted text:** `AffectedVersions` from NVD/EUVD is truncated to 500 characters, rendered as plain text in React, and HTML-encoded if included in Azure DevOps work item bodies.
* **No new metrics** required; existing `tromba.feeds.failures` and `job_runs` telemetry remain unchanged.

## 9. Docs to Update

* `docs/watchlist.md`: document optional Vendor, Product, and Version scope refinements, supported version scope syntax, local-only privacy behavior, fail-open on missing metadata, and start-over rules.
* `plan/ARCHITECTURE.md`: note optional vendor/product/version scope fields on `WatchlistRules` in the schema summary if listed.
* `plan/specs/watchlist.md`: add a short cross-reference in §11 ("Out of Scope / Follow-ups") pointing to `watchlist-enrichment.md` (`WL-01`).

## 10. Acceptance Criteria

Tests use recorded answers; no test calls a real source.

`WatchlistUnitTests` (including version-scope parser & matcher tests):

1. `VersionScope` parser accepts `16.x`, `16.4.x`, `16.*` (normalized to `16.x`), `v16.4.2` (normalized to `16.4.2`), `16.4`, `>=16.0, <17.0`, and rejects `16` (bare single segment), `>=17.0, <16.0` (inverted), and arbitrary prose.
2. Interval intersection correctly evaluates exact vs. range (`16.4.2` inside `[16.0, 16.5)` → true; `16.5.0` inside `[16.0, 16.5)` → false), branch vs. range (`16.x` vs. `< 15.8` → false; `16.x` vs. `>= 15.0, < 16.2` → true), and trailing-zero equivalence (`16.4` equals `16.4.0`).
3. EUVD `product_version` parser handles exact versions, wildcards, `<`/`<=`/`>`/`>=`, `before X`, `prior to X`, `through X`, `X - Y`, and treats `n/a`, `unspecified`, `0`, and prose as `UnknownVersion`.
4. `Vendor` and `Product` refinements reject an advisory whose structured `Vendor`/`Product` is present and does not match (e.g., keyword `postgresql`, product `postgresql` drops `Product = "WP Postgres Backup"`), and fail open when structured `Vendor`/`Product` is missing or placeholder (`n/a`).
5. Exploited advisories (`IsKev = true`) still bypass `MinSeverity`, while provably out-of-scope versions are dropped when `VersionScope` is defined; KEVs with no version data (e.g., CISA KEV only) fail open with `VersionMatch = Unconfirmed`.

`WatchlistSyncTests`:

6. NVD CPE `configurations` parsing extracts vendor, product, and version bounds: a rule `keyword = postgresql`, `versionScope = 16.x` drops an NVD CVE affecting only `< 15.8` and stores one affecting `>= 16.0, < 16.4` with `VersionMatch = Confirmed` and populated `AffectedVersions`.
7. When NVD provides authoritative out-of-scope CPE bounds (`< 15.8`) and EUVD has `product_version = "n/a"` (or CISA KEV has no version), NVD takes precedence and the advisory is dropped.
8. When an advisory has no NVD CPEs yet (brand-new `Awaiting Analysis`) and no parseable EUVD versions, it is stored with `VersionMatch = Unconfirmed` rather than silently dropped; on a later sync after CPEs arrive, `Vendor`, `Product`, `AffectedVersions`, and `VersionMatch` are updated in place.
9. Outbound HTTP requests recorded in tests confirm NVD receives only `keywordSearch=<keyword>` and EUVD receives only `text=<keyword>` — `Vendor`, `Product`, and `VersionScope` are never sent in request URLs.

`WatchlistEndpointTests`:

10. `POST` and `PUT /api/v1/watchlist-rules` validate `vendor`, `product`, and `versionScope` (`400` naming the invalid field) and persist normalized values; audit logs record them.
11. Editing `versionScope` from `16.x` to `17.x` (or clearing `product`) resets `StartedAt` and clears `watchlist_sync_states`; tightening from `null` to `16.x` does not reset `StartedAt`.
12. `GET /api/v1/system-advisories` returns `affectedVersions` and `versionMatch`, and filters correctly by `versionMatch`.

Frontend verification:

13. `npm run typecheck`, `npm test`, and `npm run build` pass after regenerating `frontend/src/api/schema.d.ts`.

## 11. Out of Scope / Follow-ups

* Allowing multiple rules for the same keyword (e.g., tracking two major versions of the same product with different Azure DevOps area paths, while deduplicating upstream NVD/EUVD searches).
* Stale-version reminders (nudging Admins when a pinned `VersionScope` hasn't been reviewed in N months).
* Optional CPE dictionary lookup / autocomplete when creating a rule.

## 12. As Built

- **Bug sprint 4 (`BUG-04`)** — A bare EUVD `*` is missing evidence. NVD wildcards without bounds and explicit EUVD all-version statements still cover all versions. Wildcard ranges handle segment overflow without wrapping and an unreadable feed value remains unconfirmed. When NVD supplies no usable range, the matcher and affected-version summary fall back to EUVD. Mixed parseable and unparseable evidence for the same product in the selected source remains unconfirmed.

Built as specified:

- **Schema & Migration:** EF migration `AddWatchlistRuleRefinements` adds optional `Vendor`, `Product`, and `VersionScope` (`varchar(100)`) on `watchlist_rules`, plus `AffectedVersions` (`varchar(500)`) and `VersionMatch` (`varchar(20)`, default `'NotScoped'`, enum `SystemAdvisoryVersionMatch`: `NotScoped | Confirmed | Unconfirmed`) on `system_advisories`.
- **Version Scope, CPE & EUVD Parsing:** Added `WatchlistVersionScope.cs` (`NumericVersion`, `VersionInterval`, `WatchlistVersionScope`, `AffectedVersionEntry`, `WatchlistMetadata` for placeholder sanitization, NVD CPE 2.3 parsing, and ENISA EUVD `product_version` parsing). Extended `NvdRatings.SearchKeywordAsync` to parse `cve.configurations[].nodes[].cpeMatch[]` (vulnerable entries) and `EuvdClient.ParseItem` to sanitize placeholders and parse `product_version` without altering outbound NVD/EUVD queries.
- **Merger, Matcher, Sync & Work Items:** Extended `WatchlistMerger` with `AffectedEntries` and NVD-preferred `AffectedVersions` formatting; extended `WatchlistMatcher` with `Evaluate` / `EvaluateVersionScope` / `EvaluateMatches` (structured vendor/product filtering with fail-open on missing metadata, KEV always bypassing `MinSeverity`, NVD > EUVD version precedence dropping provably out-of-scope advisories while failing open as `Unconfirmed`). Updated `WatchlistSyncService` to store/update `AffectedVersions` and `VersionMatch` (including in-place enrichment on re-sync), and `AzureDevOpsConnector` to include HTML-encoded `AffectedVersions` and scope-aware notes.
- **API & Frontend:** Extended `WatchlistContracts.cs` and `WatchlistEndpoints.cs` with `vendor`, `product`, `versionScope` validation/normalization, start-over reset on broadening/changing refinements, audit logging, and `versionMatch` filtering on `GET /api/v1/system-advisories`. Regenerated `frontend/src/api/schema.d.ts` (14 additive lines), updated `WatchlistRulesCard.tsx`, `WatchlistPage.tsx`, `watchlist.tour.ts`, `admin.tour.ts`, and `docs/watchlist.md`.
- **Verification:** Covered AC #1–#13 with `WatchlistUnitTests` (42/42), `WatchlistSyncTests` + `WatchlistEndpointTests` (19/19), and frontend `npm run typecheck`, `npm test` (33/33), and `npm run build`.
