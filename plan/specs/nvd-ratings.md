# Severity Ratings from NVD (`SBOM-08`..`SBOM-10`)

Status: built
Scope: `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: `SBOM-07`; decision `NVD`
Locks: `SBOM-08`: `migrations`. `SBOM-09`: `migrations`, `openapi-client`, `route:/admin`. `SBOM-10`: `openapi-client`
Contract impact: none. The rule for uploads in section 3 changes what the portal stores, not the request or the response.

**Baseline (2026-12-27, `main` at `123f7d0`):**

* `HttpVulnerabilityFeedClient` reads a severity from the OSV record, then from the GitHub advisory that the record names. If neither has one, the finding is `Unknown`.
* `FeedSyncService` fetches OSV, EPSS and KEV data and keeps it in memory for 6 hours. `FeedSync` and `ActiveScan` both use it.
* `ActiveScanCoordinator` never replaces a stored severity with `Unknown`. `ScanIngestionService` does: an upload writes its severity without a check.
* `SlaRecorder` calls `SlaClock.Escalate` when a severity rises, which starts a new SLA window. `Unknown` has no deadline unless the vulnerability is in KEV.
* `AdvisoryService`, `AdvisoryFeedSettings` and `AdvisoryFeedsCard` (`/admin/feeds`) hold the optional GitHub token. `SBOM-09` follows that pattern.

## 1. Objective

Many Go findings have no severity, so they have no SLA deadline and sort below findings that matter less. In a live check, 124 of 223 Go findings were `Unknown`. NVD rated all 111 `stdlib` CVEs checked, and all 20 unrated CVEs found in six other Go modules. The portal therefore asks NVD when OSV and GitHub have no rating.

The work is two tasks:

* **`SBOM-08`** adds the ratings. It needs no key and no settings.
* **`SBOM-09`** adds an optional NVD API key. One installation hardly needs it, because one request covers 100 CVEs. It matters when several company installations share one outbound IP address, since NVD counts requests without a key per address.

## 2. Scope

* **Allowed, `SBOM-08`:** `backend/src/Modules/Scanning/**`, the severity assignment in `ScanIngestionService`, `Finding.SeveritySource` and its migration, `TrombaTelemetry.RecordFeedFailure`, the notice in `AdvisoryFeedsCard` and the finding details drawer, tests, docs.
* **Allowed, `SBOM-09`:** the advisory feed settings in `backend/src/Modules/Integrations/**`, `NvdRatings`, its callers and the test endpoint in `backend/src/Modules/Scanning/**`, `AdvisoryFeedSettings` and its migration, `SecretRedactor`, `AdvisoryFeedsCard`, `docker-compose.yml`, `.env.example`, `deploy/helm/**`, tests, docs.
* **Forbidden:** `cli/**`, `operator/**`, the GitHub token's endpoints and behavior.
* **Non-goals:** a copy of the NVD database, CPE matching, finding vulnerabilities through NVD, and NVD keyword search. Keyword search belongs to the watchlist (`watchlist.md`, decision `WATCHLIST-FEEDS`).

## 3. Rules

### When NVD is asked

1. NVD is asked only for advisories that are `Unknown` after OSV and GitHub, and that have a CVE ID. A rating from OSV or GitHub always wins.
2. `FeedSyncService` collects these CVE IDs across a batch of packages and asks for up to 100 per request: `GET {NvdCveUrl}?cveIds=CVE-...,CVE-...`. More than 100 IDs is an error at NVD.
3. Only CVE IDs are sent. Project names, package names and versions never leave the portal for NVD.
4. Answers are cached in memory per CVE for 6 hours, including "NVD has no rating". They are applied when a snapshot is loaded and are not stored inside `CachedPackage`, so an NVD failure does not fix `Unknown` in place for 6 hours.
5. No table is added for the answers. After a restart, a few requests fill the cache again, and findings keep the severity they already have.

### Which rating is used

6. Only lists named `cvssMetric*` are read. NVD puts other data, such as `ssvcV203`, next to them.
7. NIST's own rating (`source` is `nvd@nist.gov`) is used if there is one. Otherwise the highest severity among the other sources is used. NIST alone is not enough: it rated only 33 of the 111 `stdlib` CVEs.
8. Within one source the newest CVSS version is used: 4.0, 3.1, 3.0, then 2.0.
9. The severity is `cvssData.baseSeverity`. For CVSS 2.0 it is `baseSeverity` on the metric itself.
10. `NONE`, an unrecognized value, or a CVE with `vulnStatus` `Rejected` counts as no rating.

### What a finding gets

11. `FeedAdvisory` says whether its severity came from NVD, and the finding stores who rated it (`SeveritySource`).
12. In an import-fed project, the NVD severity sets the finding's severity, as the other feeds do.
13. In a CLI-fed project, the NVD severity is written only when the stored severity is `Unknown` or itself came from NVD, so that a finding follows NVD when it changes its rating. A severity that the CLI, OSV or GitHub gave stays.
14. An upload with severity `Unknown` does not replace a stored severity for the same finding. Without this rule, each upload would clear the rating and the next `ActiveScan` would set it again. Every such rise starts a new SLA window, so the deadline could move forever.
15. The severity counts of an `ActiveScan` use the severity the finding ends up with, not the one the feed returned.
16. The SLA window of a finding that gets its first rating starts when the rating arrives, not when the finding was first seen. This is what `SlaClock.Escalate` does today.
17. A stored finding that goes from `Unknown` to `Critical` raises no `NewCriticalFinding` event, as today (decision `NVD`).

### Limits and failures

18. NVD allows 5 requests per rolling 30 seconds without a key and 50 with one, and recommends 6 seconds between requests. One gate for the whole process spaces requests by 6 seconds, with or without a key. It is released after each request, so that a connection test does not wait for a whole run. `FeedSync`, `ActiveScan` and the connection test share it.
19. Any status other than `200` is a failure. NVD answers `404` for an invalid key and for too many IDs, so `404` never means "CVE not found". A CVE that NVD does not know is missing from a `200` answer.
20. After a failure, NVD is skipped for 30 minutes. `FeedSync` and `ActiveScan` continue and succeed without it.
21. A failure is logged with the status and NVD's `message` header, and counted. It is never treated as "no rating" and never cached as one.

### API key (`SBOM-09`)

22. The saved key is used first, then `NVD_API_KEY` from the environment, then no key. Each company that wants a key requests its own and enters it in its own portal (decision `NVD`). NVD does not allow a key to be shared with other organizations.
23. A key that NVD rejects, or a saved key that cannot be decrypted, is a failure under rules 20 and 21. The portal does not switch to another key or to no key on its own.
24. The key is sent only to `NvdCveUrl`, in the `apiKey` request header, never in the address. The HTTP client does not follow redirects, because .NET would send a custom header on to the new address.

## 4. Data Model (claim `migrations`)

`SBOM-08` adds one column by EF migration to `findings`: `SeveritySource`, `character varying(16)`, nullable, no default. Values: `Report` (an upload), `Advisory` (OSV or GitHub), `Nvd`. It is null for a license finding, for a finding without a severity, and for a severity stored before the column existed. Such a severity is treated as not from NVD.

`SBOM-09` adds one column by EF migration to `AdvisoryFeedSettings`: `ProtectedNvdApiKey`, `text`, nullable, no default. It is encrypted with Data Protection, with the purpose `TrombaPortal.NvdApiKey.v1`.

## 5. Endpoints

`SBOM-08` adds none. `SBOM-09`, all `RequireAdmin`:

* `GET /api/v1/integrations/advisory-feeds`: `AdvisoryFeedStatus` also returns `hasSavedNvdKey` and `hasEnvironmentNvdKey`.
* `PUT /api/v1/integrations/advisory-feeds/nvd`: body `UpdateNvdApiKey(string? ApiKey = null, bool ClearSavedKey = false)`. Returns `200` with `AdvisoryFeedStatus`. Returns `400` when both or neither are given, when the key is longer than 512 characters, or when it has spaces or characters outside printable ASCII.
* `POST /api/v1/integrations/advisory-feeds/nvd/test`: asks NVD for one fixed CVE with the key in effect. Returns `204` on success, `502` when NVD fails or rejects the key (the title says which), `503` when the saved key cannot be read, and `409` when `NvdEnabled` is `false`. It ignores the 30 minute pause, and a success ends it.

The key has its own `PUT`, because the existing one treats a missing GitHub token as a request to clear it.

## 6. Background Jobs

No new job. `FeedSync` and `ActiveScan` ask NVD as part of their run. New keys in the `Scanning` section:

| Key | Default |
| :--- | :--- |
| `NvdCveUrl` | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| `NvdEnabled` | `true` |

`NvdEnabled` is for installations that may not reach NVD. When it is `false`, no request is made and no failure is counted.

## 7. UI

* **`SBOM-08`:** NVD asks applications to show this notice prominently: "This product uses the NVD API but is not endorsed or certified by the NVD." It appears in the **Advisory feeds** card and, for findings with a CVE ID, in the details drawer. The card's description also names NVD as a source of severities.
* **`SBOM-09`:** the **Advisory feeds** card (`/admin/feeds`, Admin) gets a second block for NVD, with the same parts as the GitHub token: the access in use (saved key, environment key or no key), a write-only field, **Save key**, **Clear saved key** with a confirmation, and **Test current access**. A short text says that the key is optional and links to `https://nvd.nist.gov/developers/request-an-api-key`.

## 8. Audit, Security & Observability

* **Metric:** `tromba.feeds.failures` gets the `feed` value `nvd`. `RecordFeedFailure` counts unknown names as `osv`, so the value has to be added there.
* **Audit (`SBOM-09`):** `Integration.NvdApiKey.Updated` and `Integration.NvdApiKey.Cleared`, on `AdvisoryFeedSettings` `1`. The key is never part of the entry.
* **Secrets (`SBOM-09`):** no endpoint returns the key. `SecretRedactor` already hides fields whose name contains `apikey`, but its pattern for text such as `apiKey: value` does not cover `apiKey`, `NvdApiKey` or `NVD_API_KEY`. Add them.
* **Deployment (`SBOM-09`):** Compose passes `NVD_API_KEY: ${TROMBA_NVD_API_KEY:-}`. The Helm chart reads the optional key `nvd-api-key` from the existing Secret.

## 9. Docs to Update

* **`SBOM-08`:** `docs/advisory-feeds.md` (source order, outbound host `services.nvd.nist.gov`, what is sent), `docs/sbom-import.md` (ratings), `docs/monitoring.md` (metric value), `docs/sla-engine.md` (when the window starts for a finding rated later).
* **`SBOM-09`:** `docs/advisory-feeds.md` (key setup, API checks), `docs/admin-console.md`, `docs/monitoring.md` (redaction), `.env.example`, `deploy/helm/README.md`, `deploy/helm/tromba-portal/values.yaml` (Secret keys).

## 10. Acceptance Criteria

Tests use recorded NVD answers. No test calls NVD.

**`SBOM-08`**

1. An advisory without a rating in OSV and GitHub gets NVD's severity. An advisory with one causes no request for its CVE.
2. 250 unrated CVEs cause three requests with at most 100 IDs each. A CVE used by several packages is asked for once.
3. Rating choice: NIST wins over a higher rating from another source; without NIST the highest wins; CVSS 2.0 is read; `ssvcV203` is ignored; `NONE` and `Rejected` give `Unknown`.
4. On `404`, `403`, `503`, a timeout or invalid JSON, `ActiveScan` succeeds, stored severities stay, `tromba.feeds.failures{feed="nvd"}` rises by one, and no second request is made within 30 minutes.
5. After the pause, a finding that stayed `Unknown` because of a failure gets its rating, although its package is still cached.
6. A CLI-fed finding with severity `Low` stays `Low` when NVD says `High`. One with `Unknown` becomes `High`, and `Critical` when NVD raises its rating.
7. An upload with `Unknown` after criterion 6 leaves the finding `High` and its SLA deadline unchanged. An upload with `Medium` sets `Medium`.
8. The severity counts of the scan match the stored findings, also while NVD fails.
9. Two callers at the same time send requests at least 6 seconds apart, tested with a fake clock.
10. With `Scanning:NvdEnabled=false` no request is made.
11. The notice is shown in the card and in the drawer of a finding with a CVE ID.
12. Checked once by hand against live data: an import with Go `stdlib` 1.20.0 has no `Unknown` finding that NVD rates.

**`SBOM-09`**

13. A saved key goes out as the `apiKey` header, wins over `NVD_API_KEY`, and is stored encrypted. Clearing it restores the environment key.
14. No response, audit entry or log line contains the key. A redirect answer is not followed.
15. NVD's `404` with `Invalid apiKey.` makes the test return `502` with a title that names the key, and does not cause a request without a key.
16. An unreadable saved key returns `503` from the test, and `ActiveScan` still succeeds.
17. A non-Admin gets `403` on all three endpoints. Saving an NVD key leaves the GitHub token as it was.
18. `docker compose config -q` and `helm lint` pass, and the chart renders with and without `nvd-api-key`.

## 11. Out of Scope / Follow-ups

### Other sources considered

Checked on 2026-12-27 with a sample of 24 Go `stdlib` CVEs:

| Source | Rated | Why not now |
| :--- | :--- | :--- |
| Red Hat security data | 23 | Rates the impact on Red Hat products on its own scale |
| EUVD (ENISA) | 21 | Request limits not published. Reuse is allowed if the source is named; the watchlist is proposed to use it (`watchlist.md`) |
| CVE Program records | 21 | One request per CVE; NVD already takes in these ratings |
| GitHub, unreviewed advisories | 20 | One request per CVE |
| CIRCL Vulnerability-Lookup | 19 of 22 answered | Refused two requests as too many |
| deps.dev | 0 | No ratings for these advisories |
| CISA Vulnrichment | not tested | CC0 license; published in the CVE records, which NVD already takes in |
| VulnCheck NVD++ | not tested | Needs an account; offers NVD and CVE data, so it helps when NVD is down more than with missing ratings. The website terms allow only internal, non-commercial use; terms of the Community API not confirmed |
| Sonatype OSS Index | not tested | Needs an account and is moving to a new product |

If NVD proves unreliable, CVE Program records are the first candidate for a second fallback: they need no account.

### Follow-ups

* Commercial sources of ratings. The owner is open to them later (decision `NVD`); each needs a spec that covers its terms of use.
* An alert when a stored finding goes from `Unknown` to `Critical`. Left out for now, because the first run could create many notifications and Azure DevOps work items at once.

## 12. As Built

- **`SBOM-08` (ratings):** Built. `NvdRatings` asks NVD and holds the gate, the pause and the cache; `FeedSyncService` applies the ratings when a snapshot is loaded, and `FeedAdvisory.IsRatedByNvd` marks them. `FeedSync` asks for all unrated CVEs of the inventory together at the end of its run. The notice also appears for a finding with another identifier when its advisory has a CVE alias. A finding without a CVE ID stays `Unknown`. Migration `AddFindingSeveritySource`; the column was added to the spec during the build.
- **`SBOM-09` (API key):** Built. `AdvisoryService` holds the key next to the GitHub token; `NvdRatings` reads it before each request. The test endpoint lives in the Scanning module, because it shares the gate, and Scanning may use Integrations but not the reverse. The `409` for a server with NVD turned off was added during the build. A failed connection test is logged, but it neither starts a pause nor counts as a feed failure. The access in use reads "Anonymous" without a key, as for GitHub. Migration `AddNvdApiKey`.
- **`SBOM-10` (severity source):** Built, as a follow-up after `SBOM-09`. `FindingListItem` and `GlobalFindingListItem` return `severitySource`, and the finding details show it as **Severity from**. A severity from before the column existed reads "Not recorded". The CSV and SARIF exports do not contain it.
