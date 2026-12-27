# Product Watchlist

The **Product Watchlist** (`/watchlist`) monitors infrastructure and system products that never appear in a package scan — such as Keycloak, Microsoft IIS, PostgreSQL, or Kubernetes — against NVD API 2.0, ENISA EUVD, CISA KEV, and the ENISA KEV list.

Watchlist advisories are matched by product name, so the version you run may not be affected. Matches never create project findings, never alter SLA clocks or health scores, and never write CRA exploitation signals.

## Managing watchlist rules (Admin)

Open **Admin Console → Data Sources & Feeds** (`/admin/feeds`) and use the **Watchlist rules** card:

- **Keyword:** 3–100 characters, normalized (lower-case, single spaces), unique across rules. Keywords cannot be edited after creation; delete the rule and add a new one instead.
- **Limit:** At most **50 rules** can be enabled at a time (each enabled rule requires at least one NVD API 2.0 request, spaced 6 seconds apart).
- **Criteria:**
  - **Minimum severity** (default `High`; `Low`, `Medium`, `High`, or `Critical`). Advisories with no rating that are not exploited do not match.
  - **Only if exploited (KEV):** Restrict the rule to vulnerabilities listed in CISA KEV or the ENISA KEV list. Exploited vulnerabilities always pass the minimum severity threshold.
- **Age window:** An advisory matches if it was published, or became known to be exploited, no earlier than 30 days before the rule's start time (`StartedAt`).
- **Starting over:** Re-enabling a rule, lowering its minimum severity, or turning off **Only if exploited** resets `StartedAt` to now, clears saved per-source sync times, and queues a `WatchlistSync` run (trigger `WatchlistRuleChanged`).
- **Deleting a rule:** Removes the rule and its sync state, while keeping all previously matched advisories, notes, and Azure DevOps work items.
- **Per-source status:** Each rule row shows the last successful sync time and any latest error independently for `NVD`, `EUVD`, `CISA KEV`, and `ENISA KEV`.

### Privacy notice

Watchlist keywords are sent to **NVD** (`services.nvd.nist.gov`) and **ENISA EUVD** (`euvdservices.enisa.europa.eu`) to search for matching advisories, so those services can see which product names are queried. No company name, project name, repository URL, or user identity is ever sent.

## Sources and scheduling (`WatchlistSync`)

The `WatchlistSync` background job runs every 6 hours by default (`BackgroundJobs:WatchlistSync`, manual run supported in `/admin/feeds` and `/admin/operations`) and is separate from `FeedSync` so a watchlist outage never blocks package scans:

- **NVD API 2.0:** Shares the portal's single `NvdRatings` rate-limit gate (6 seconds between requests, optional NVD API key, 30-minute pause on failure). Gaps longer than 120 days are split into windows of at most 120 days. Disable with `Scanning__NvdEnabled=false`.
- **ENISA EUVD & ENISA KEV list:** Requests go out one at a time, at least 1 second apart, with a 30-minute pause on failure. EU-only exploited entries added since the last run are hydrated via `/api/enisaid`. Disable both ENISA sources with `Scanning__EuvdEnabled=false`.
- **CISA KEV:** Uses the CISA KEV catalog with vendor, product, vulnerability name, short description, and date added.
- **Partial failure resilience:** One source failing does not stop the others. Matches from healthy sources are kept, the job run is recorded as `Failed` naming the failed source(s), and the failed source's next run resumes from its last success minus a 1-day overlap.

## Matching, triage, notifications and work items

- **Merging:** Records sharing a CVE, GHSA, or EUVD identifier are merged into one advisory (canonical ID: `CVE` > `GHSA` > `EUVD`), while records with different CVEs are never merged even when they share a GHSA.
- **First run:** When a source runs for a rule for the first time (or after a rule starts over), matching advisories are stored, a single summary notification reports the count, and **no automatic work items** are created.
- **Reopening on exploitation:** If an `Acknowledged` or `Dismissed` advisory later appears on CISA KEV or the ENISA KEV list, its status automatically returns to `New` with a notification (and an Azure DevOps work item event if a matching rule requests one).
- **Notifications:** Every signed-in role sees `SystemAdvisoryMatched` notifications in `/notifications` (one entry per rule and UTC day), linking to `/watchlist`.
- **Triage (`/watchlist`):**
  - Every role (`Dev`, `Auditor`, `Admin`) can browse and filter advisories (`GET /api/v1/system-advisories`), open external `https` links to NVD, GitHub, or EUVD, and create a work item (`POST /api/v1/system-advisories/{id}/work-item`).
  - `Auditor` and `Admin` can acknowledge, dismiss (notes required), return to `New`, and edit notes (`PATCH /api/v1/system-advisories/{id}`). Status cannot be changed once a work item exists (`409`).
- **Azure DevOps work items:** Always use the **global** Azure DevOps integration (the rule's area path overrides the integration's area path and its tags are appended; marker tag `tromba-advisory-<id>` prevents duplicates). If no enabled global integration exists, queued work item messages go directly to **Outbox Dead Letters** with that reason.

## Attribution

Contains data from ENISA (EUVD). This product uses the NVD API but is not endorsed or certified by the NVD.
