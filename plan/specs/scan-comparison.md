# Scan Comparison (`ING-06`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: decision `A4`
Locks: `migrations`, `openapi-client`, `route:/projects`
Contract impact: none. `POST /api/v1/scans` is unchanged; the diff endpoint is read by the portal UI only.

**Baseline (2026-12-23, `main` at `b8dab83`):** `GET /api/v1/projects/{id}/scans/{scanId}/diff` compared summary counts with the previous scan by time, on any branch and from any source, and named findings by their first-seen time.

## 1. Objective

A developer who opens a pull request scan must see which findings it adds and which it removes. The old comparison showed a count without names, because feature branches never write findings (`A4`), and the count could compare a CI scan with an active scan.

## 2. Scope

* **Allowed:** the diff endpoint, scan ingest (storing the list), the Scan History tab.
* **Forbidden:** what moves the live findings and inventory (`A4`).
* **Non-goals:** pull request comments (the CLI does that), a scan picker for `compareTo`, retention of old scans.

## 3. Rules

1. Every scan uploaded with findings stores what it reported, on any branch. SBOM imports and active scans store nothing.
2. The default baseline of a CI scan is the latest earlier CI scan on a protected branch with the same scan root that is not partial, failed, filtered or split. A scan of a protected branch prefers its own branch.
3. The default baseline of an active scan is the previous active scan. Its introduced findings are the live findings it created.
4. Findings match by ecosystem, package, version and advisory, the key ingest deduplicates by. New minus resolved therefore equals the difference in totals.
5. A missing list is reported (`CurrentNotStored`, `BaselineNotStored`) and never shown as "no changes".
6. Without a baseline (`NoBaseline`) all findings of the scan are listed.
7. Findings that an incomplete scan did not list are not presented as fixed.

## 4. Data Model

EF migration `AddScanFindingLists`: `scan_finding_lists` (`ScanId uuid` primary key and foreign key to `scans`, cascade; `FindingsJson jsonb`). One row per scan, because the list is only ever read whole. Earlier scans are not backfilled: the live findings have changed since.

## 5. Endpoints

`GET /api/v1/projects/{id}/scans/{scanId}/diff?compareTo=` (`RequireDev`): `currentScan`, `baselineScan`, `delta`, `findingLists` (`Compared`, `NoBaseline`, `CurrentNotStored`, `BaselineNotStored`), `introducedFindings`, `resolvedFindings` (complete lists, most severe first). `404` for an unknown scan. For an active scan, `compareTo` changes only the counts: the introduced findings are always those that scan reported first.

## 7. UI

Project page, Scan History tab, **Compare**: baseline branch, commit and time, the count differences, then new and resolved findings, 20 at a time with "Show all". All roles.

## 10. Acceptance Criteria

`ScanComparisonTests` covers rules 1 to 6.

## 11. Out of Scope / Follow-ups

* Scans are kept forever, and each now carries its list. A retention rule for feature-branch scans is worth a decision once volumes are known.

## 12. As Built

As specified.
