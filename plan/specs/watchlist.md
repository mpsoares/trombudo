# Watchlist for Products That Are Not Packages (`P4-10`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: `WATCHLIST-FEEDS` (settles `B4`), `A6` (Teams is not extended)
Locks: `migrations`, `openapi-client`, `route:/watchlist`, `route:/admin`
Contract impact: none. The CLI does not use these endpoints.

**Baseline (2026-12-27, `main` at `f031ee8`):** the tables `watchlist_rules` and `system_advisories`, `WatchlistMatcher`, `SystemAdvisoryIds`, `WatchlistTags` and the event name `SystemAdvisoryMatched` exist. Nothing reads or writes them: there is no job, endpoint or page. `NvdRatings` asks NVD API 2.0 for the severity of known CVEs. `HttpVulnerabilityFeedClient.FetchKevCvesAsync` downloads the CISA KEV catalogue and keeps only its CVE IDs.

## 1. Objective

A company also runs products that no scan sees: Keycloak, IIS, PostgreSQL, Kubernetes. An Admin names them, and the portal reports new serious vulnerabilities in them, and any that are being exploited, to the people who can act.

## 2. Scope

* **Allowed:** `backend/src/Modules/Scanning` (sources, job, endpoints), `backend/src/Modules/Integrations` (work items, notifications), the watchlist entities and matcher, `BackgroundJobs.sql`, a `/watchlist` page, a rules card in `/admin/feeds`.
* **Forbidden:** findings, SLA, health scores, `Finding.IsKev`, and the signals of `cra.md`. A watchlist match never changes any of them.
* **Non-goals:** matching installed versions or CPEs, Teams, e-mail, a banner on the dashboard.

## 3. Rules

### 3.1 Watchlist rules

1. A rule has a keyword, a minimum severity (default `High`), "only if exploited" (`RequireKev`), "create a work item", an optional area path and tags for that work item, and an on/off switch.
2. The keyword is compared as `WatchlistMatcher.NormalizeKeyword` returns it. It is unique in that form, has 3 to 100 characters, and cannot be changed. For another keyword, delete the rule and add a new one.
3. At most 50 rules are enabled at a time, because each needs at least one NVD request and those are 6 seconds apart.
4. Deleting a rule keeps its advisories, their notes and their work items.
5. A rule has a start time, `StartedAt`: when it was created, or when it last started over. It starts over when it is enabled again, when its minimum severity is lowered, and when "only if exploited" is turned off. Starting over clears its saved times (3.3.3).

### 3.2 Sources

| Source | Request | Used for |
| :--- | :--- | :--- |
| NVD API 2.0 | `keywordSearch=<keyword>`, `lastModStartDate`, `lastModEndDate`, `noRejected` | New and changed CVEs that name the product, and their severity |
| ENISA EUVD | `GET /api/search?text=<keyword>&fromUpdatedDate=<day>&size=100&page=<n>` | The same, plus vendor and product names. Some CVEs get a rating here before NVD has one |
| CISA KEV | The file the portal already downloads, now with `vendorProject`, `product`, `vulnerabilityName`, `shortDescription` and `dateAdded` | Exploited vulnerabilities, matched by keyword |
| ENISA KEV list | `GET /api/kev/dump` | Which CVEs are exploited according to CISA *or* the EU |

Checked against the live services on 2026-12-27:

* **NVD:** a range of dates may cover at most 120 days, otherwise the answer is `404`. The documentation says that several words find records with *any* of them. In fact all must appear: `microsoft iis` found 48, `iis` 228, `microsoft` 9,786.
* **EUVD:** needs no key. Dates are whole days and a page has at most 100 records. `text` searches description, IDs, vendor and product; `product` misses too much (`postgresql`: 23 results with `text`, none with `product`, for the same week). `baseScore` `0.0` without a `baseScoreVersion` means that there is no rating. `aliases` is one text with a line per ID, in no fixed order.
* **ENISA KEV list:** 1,902 entries, 32 of them in the EU list only. It has IDs and dates but no text.
* **Terms:** the [legal notice of ENISA](https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice) allows reproduction if the source is named. No request limit for EUVD is published.

### 3.3 Fetching

1. NVD requests go through the single `NvdRatings` instance and share its gate, 6-second spacing, key and 30-minute pause. The gate is released after each request, so that ratings for scans do not wait for the whole watchlist.
2. EUVD requests go out one at a time, at least 1 second apart. After a failure, EUVD is left alone for 30 minutes.
3. The portal remembers, for each rule and source, the start of the last successful run. The next run asks for changes since then, minus one day of overlap. Without a saved time it asks for changes since 30 days before `StartedAt`. A failure does not move this time, so nothing is skipped. A longer gap is split into windows of at most 120 days for NVD.
4. All pages of a result are read. A result that could not be read completely counts as a failure for that rule and source.
5. One source failing does not stop the others. The run then ends as `Failed` and names the source, but keeps what the others found.
6. An entry that is only in the ENISA KEV list and was added since the last run is looked up with `GET /api/enisaid?id=<CVE>` to get its text, and is then matched like the others.
7. `Scanning:NvdEnabled=false` turns off NVD here too, and `Scanning:EuvdEnabled=false` both ENISA sources. A source that is turned off is not a failure.

### 3.4 Matching

1. Results for the same vulnerability are merged before matching. Two records are the same if they share an ID or alias, but records with different CVEs are never merged, because one GHSA can cover several CVEs. The ID shown is the CVE, otherwise the GHSA, otherwise the EUVD ID.
2. Every word of the keyword must appear as a whole word in vendor, product, title or summary, whichever source returned the result. `WatchlistMatcher` no longer trusts `FeedKeywords`, because the text search of EUVD also looks in IDs. The field is removed.
3. **Severity:** NVD's rating as `NvdRatings` reads it, otherwise the score of EUVD (9.0 Critical, 7.0 High, 4.0 Medium, above 0 Low), otherwise `Unknown`.
4. **Exploited:** in the CISA catalogue or the ENISA list. An exploited advisory passes the minimum severity.
5. An advisory without a rating that is not exploited does not match. When it gets a rating, the source reports it as changed and it is checked again.
6. **Age:** an advisory counts if it was published, or became known to be exploited, no earlier than 30 days before the rule's `StartedAt`. Sources also return old CVEs whose record was edited, and those are ignored.
7. Several rules can match one advisory. The oldest is recorded, as `WatchlistMatcher.FirstMatch` does. A work item is created if any matching rule asks for one, with the area path and tags of the oldest such rule.

### 3.5 Advisories

1. There is one row for each vulnerability. A later run updates title, summary, severity, score, exploited and `LastSeenAt`, and never the status, notes or work item, except under rule 3.
2. If a row was stored under a GHSA or EUVD ID and a CVE appears for it, the row takes the CVE as its ID and keeps the others as aliases.
3. An `Acknowledged` or `Dismissed` advisory that becomes known to be exploited goes back to `New`, with an event. Whoever dismissed it decided without knowing that.
4. A rejected CVE keeps its row.
5. Status: `New` → `Acknowledged` or `Dismissed`, both ways. `TicketCreated` is set with the work item.

### 3.6 Events and work items

1. A new match, and a return to `New` under rule 3.5.3, records one `SystemAdvisoryMatched` event for the portal. If a matching rule asks for a work item and the advisory has none, a second event goes to Azure DevOps.
2. **First run:** a source without a saved time for a rule is in its first run for that rule. The new matches it brings are stored, one event says how many there are, and no work items are created. This is decided for each source: if NVD fails in the first run and answers in the second, its backlog is still a first run. An advisory that several sources return counts as a normal match only if one of them is past its first run. Advisories that are already stored are not reported again.
   Event keys: `watchlist:<advisory id>` for a new match, `watchlist:<advisory id>:exploited` for a return to `New`, and `watchlist-first:<rule id>:<source>:<StartedAt>` for a first run. The Azure DevOps event adds `:ticket`, so that each key is used once.
3. Work items use the **global** Azure DevOps integration, because an advisory belongs to no project. The rule's area path replaces that of the integration, and its tags are added. The switch in the rule decides, not the automatic creation settings of the integration, which are about findings.
4. The marker tag `tromba-advisory-<id>` finds the work item again after a lost response.
5. Without an enabled global integration, the message goes to the dead letters with that reason. The rule form warns about it before saving.

## 4. Data Model (claim `migrations`)

EF migration `CompleteWatchlist`:

* `watchlist_rules`: drop `NotifyTeams` (`A6`). Add `StartedAt timestamptz not null`. Store the keyword normalized, with a unique index on `Keyword`.
* `system_advisories`: drop `TeamsNotifiedAt`. Add `Aliases text[] not null default '{}'` with a GIN index, `ExploitedSince timestamptz null` and `Sources text[] not null`, which replaces `Source`.
* `watchlist_sync_states`: `RuleId uuid` (FK, cascade), `Source varchar(20)` (`Nvd`, `Euvd`, `CisaKev`, `EnisaKev`), `LastSucceededAt timestamptz null`, `LastError varchar(500) null`, `LastErrorAt timestamptz null`. Primary key (`RuleId`, `Source`).

Both existing tables are empty everywhere, because nothing writes them.

`BackgroundJobs.sql`: `SystemAdvisoryMatched` goes to `AzureDevOps` when the payload has `destination = 'AzureDevOps'`, otherwise to `Portal` as today. The check at the top of the script that decides whether to rebuild the column must recognise the new expression.

## 5. Endpoints

Rules. Reading needs `RequireDev`, because the page filters by rule and explains an empty list; changing needs `RequireAdmin`:

* `GET /api/v1/watchlist-rules`: all rules, each with its number of advisories and, for each source, the last success and the last error.
* `POST /api/v1/watchlist-rules`: `201`. `400` names the field. `409` for a keyword that exists, or for a 51st enabled rule. Queues a `WatchlistSync` run.
* `PUT /api/v1/watchlist-rules/{id}`: everything except the keyword. `404`, and `409` as above.
* `DELETE /api/v1/watchlist-rules/{id}`: `204`, `404`.

Advisories:

* `GET /api/v1/system-advisories` (`RequireDev`): paged (default 50, at most 200), newest first. Filters: `status`, `severity`, `exploited`, `ruleId`, `search`.
* `PATCH /api/v1/system-advisories/{id}` (`RequireAuditor`): `status` (`New`, `Acknowledged`, `Dismissed`) and `notes` (at most 4,000 characters). Dismissing needs notes. `400`, `404`, and `409` for a status change after a work item exists.
* `POST /api/v1/system-advisories/{id}/work-item` (`RequireDev`, as for findings): `201`, or `200` with the existing one. `400` without an enabled global integration, `404`, `502` as for findings.

## 6. Background Jobs

`WatchlistSync`, separate from `FeedSync`, so that a failure here does not stop the scans.

* Config under `BackgroundJobs:WatchlistSync`: `Enabled` (`true`), `IntervalHours` (`6`), `RunOnStartup` (`false`).
* Advisory lock key: the next free one in `background-jobs.md` section 3.1 at the time of the change (`728391055` today).
* Manual run: yes. Trigger `WatchlistRuleChanged` when a rule is added or starts over.
* `ItemsProcessed` is the number of advisories added or changed. Without an enabled rule the run succeeds with 0 and sends no request.

## 7. UI

* **`/watchlist`** (every role, in the navigation next to War Room): the advisories with severity, "Exploited", the keyword, the source, status and work item, and links to NVD, GitHub or EUVD. Auditors and Admins can acknowledge, dismiss and write notes. The page says that these advisories are matched by name, so the version in use may not be affected.
* **`/admin/feeds`**, card **Watchlist rules**: list, add, edit, delete, and the last success and error for each source.
* Empty states: no rules (Admin: a link to the card; others: ask an Admin), rules but no matches, and rules not checked yet.
* Page tour texts for the new page (`page-tours.md`).
* The page and the card name the sources: "Contains data from ENISA (EUVD)", and the NVD notice that finding details show.

## 8. Audit, Security & Observability

* Audit: `WatchlistRule.Created|Updated|Deleted`, `SystemAdvisory.StatusChanged|NotesChanged`, `SystemAdvisory.WorkItemCreated`.
* **Keywords leave the portal.** NVD and ENISA receive them, and so learn which products the company may run. The rule form and the docs say so. No company, project or user name is sent.
* Text from the sources is untrusted: it is shown as text, HTML-encoded in work items, and cut to the column lengths. Only `https` links are shown.
* `tromba.feeds.failures` gets the feed `euvd`. NVD failures count under `nvd`.
* **Notifications:** a new kind `SystemAdvisoryMatched` for every role. It is one entry for each rule and UTC day, with the number of advisories, and links to `/watchlist`.

## 9. Docs to Update

New `docs/watchlist.md` and its line in `docs/README.md`; `docs/advisory-feeds.md` (outbound host `euvdservices.enisa.europa.eu`, attribution); `docs/background-jobs.md`; `docs/admin-console.md`; `plan/ARCHITECTURE.md`; `background-jobs.md` (job and lock key); `notifications.md` (new kind); the entry under "Left out" in `admin-console.md`.

## 10. Acceptance Criteria

### Bug sprint 4 (`BUG-04`)

- Verify version scope and evidence handling against `watchlist-enrichment.md` using local feed fixtures. Unknown versions must not become confirmed by accident.
- An advisory remaining dismissed must retain a nonblank explanation, even on a notes-only edit.
- Distinguish rule read failures from empty results, recover when a status change removes the final page, and keep pending work-item requests and dialog saves from interfering with one another.

### Original acceptance criteria

Tests use recorded answers. No test calls a real source.

`WatchlistSyncTests`:

1. A rule `keycloak` finds a High CVE from NVD and the same CVE from EUVD, and stores one advisory. A second run adds no row, event or work item.
2. An advisory with only a GHSA that later gets a CVE stays one row, now under the CVE.
3. A CVE that only the EU lists as exploited is stored for a matching rule, whatever its severity, and no finding, SLA or CRA signal changes.
4. `iis` does not match "this" or an ID that contains it. `microsoft iis` needs both words.
5. EUVD `baseScore` `0.0` without a version counts as no rating. After a rating arrives, the advisory matches.
6. An old CVE whose record was edited yesterday is not stored. One that became known to be exploited yesterday is.
7. When NVD fails, matches from EUVD are stored, the run is `Failed` and names NVD, and the next run asks NVD from the last success. `ActiveScan` and `FeedSync` are not affected.
8. A gap of 200 days causes two NVD windows, none longer than 120 days.
9. The watchlist and a scan at the same time send NVD requests at least 6 seconds apart, tested with a fake clock.
10. The first run of a rule with 40 matches records one event and creates no work item. A later match records an event and creates one work item in the rule's area path.
11. When NVD fails in the first run of a rule and answers in the second, its matches give one event and no work items.
12. Two CVEs that share a GHSA stay two advisories. A rule that starts over after a year asks for 30 days, not for a year.
13. A dismissed advisory that becomes exploited is `New` again.
14. Without a global integration, the work item message is a dead letter that says why.

`WatchlistEndpointTests`:

15. Only an Admin changes rules. A Dev reads rules and advisories and gets `403` for a status change. Dismissing without notes is `400`.
16. A second rule with the same keyword in other capitals, and a 51st enabled rule, are `409`.

Once by hand against live data: rules for `keycloak`, `microsoft iis` and `postgresql` give plausible matches.

## 11. Out of Scope / Follow-ups

* The EU list of exploited vulnerabilities for findings and CRA signals. It would change `Finding.IsKev`, SLA dates and legal deadlines, so it needs a decision of its own (`cra.md` section 11).
* A summary of new matches on the dashboard.
* EUVD as another source of severities for findings (`nvd-ratings.md` section 11).
* Optional local vendor, product, and version-scope refinements on watchlist rules: built as `WL-01` (`plan/specs/watchlist-enrichment.md`).

## 12. As Built

- **Bug sprint 4 (`BUG-04`)** — Validation checks the resulting status and notes together. A notes-only edit cannot clear a dismissal explanation. Both watchlist screens distinguish failed rule reads from empty lists and offer retry. The advisory list returns to the last available page when results shrink. Each pending work item keeps its own row busy, and rule and review dialogs protect in-flight saves.

Built as specified:

- **Schema & Outbox:** EF migration `CompleteWatchlist` (`watchlist_rules` drops `NotifyTeams`, adds `StartedAt`, unique normalized `Keyword`; `system_advisories` drops `TeamsNotifiedAt`, replaces `Source` with `Sources text[]`, adds `Aliases text[]` with GIN index and `ExploitedSince`; adds `watchlist_sync_states` keyed on `(RuleId, Source)`). Updated `BackgroundJobs.sql` to route `SystemAdvisoryMatched` to `AzureDevOps` when `destination = 'AzureDevOps'` and `Portal` otherwise.
- **Matcher & Sources:** Updated `WatchlistMatcher` (removed `FeedKeywords`, whole-word matching across vendor/product/title/summary, severity/KEV/30-day age rules, `AllMatches`/`FirstWorkItemRule`) and `SystemAdvisoryIds` (CVE > GHSA > EUVD canonical ordering and safe HTTPS reference URLs). Extended `NvdRatings` with `SearchKeywordAsync` sharing the single gate/spacing/key/30-minute pause and 120-day window splitting; extended `HttpVulnerabilityFeedClient` with `FetchKevEntriesAsync`; added singleton `EuvdClient` (1-second spacing, 30-minute pause, `euvd` feed failure metric, `/api/search`, `/api/kev/dump`, `/api/enisaid`).
- **Sync Job, Events & Work Items:** Added `WatchlistSyncService` (`WatchlistSync` job, advisory lock `728391055`, trigger `WatchlistRuleChanged`, manual run enabled, partial source failures recorded as `Failed` naming the source while keeping other sources' matches). Added first-run summary keys (`watchlist-first:...`), normal/exploited match keys, reopening `Acknowledged`/`Dismissed` advisories to `New` when exploited, global Azure DevOps work item creation (with rule area path override, appended tags, `tromba-advisory-<id>` marker, HTML-encoded text, immediate `DeadLetter` when no enabled global integration exists), and `SystemAdvisoryMatched` notifications in `/api/v1/notifications`.
- **API & Frontend:** Added `/api/v1/watchlist-rules` (`GET` Dev, `POST`/`PUT`/`DELETE` Admin with 50-enabled cap and start-over reset) and `/api/v1/system-advisories` (`GET` Dev, `PATCH` Auditor with dismiss-note requirement and work-item status lock, `POST .../work-item` Dev). Regenerated `frontend/src/api/schema.d.ts`, built `/watchlist` (`WatchlistPage.tsx` + `watchlist.tour.ts`), added **Watchlist rules** card in `/admin/feeds` (`WatchlistRulesCard.tsx` + `admin.tour.ts`), added `SystemAdvisoryMatched` in `NotificationsPage.tsx`, and updated all docs in §9.
- **Verification:** Covered AC #1–#16 with recorded-answer tests (`WatchlistSyncTests`, `WatchlistEndpointTests`, `WatchlistUnitTests`), plus a manual live run for `keycloak`, `microsoft iis`, and `postgresql` against NVD API 2.0, ENISA EUVD, CISA KEV, and ENISA KEV.
