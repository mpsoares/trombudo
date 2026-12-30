# Assessment metadata and dependency scope

The Tromba CLI can tell the portal two things beyond the findings themselves:

1. **How good the assessment was.** Its id, the source revision it ran on, whether it finished (`complete`, `partial` or `failed`) and whether the uploaded report was the whole report or a filtered or split view of it.
2. **Where each package is used.** Whether it is a dev or test dependency, whether a CLI rule excluded it, and its lockfile integrity digests.

The portal stores both, shows them, and uses the first to stop a bad assessment from making a project look clean.

**The production versus dev/test split is information only.** It never changes a finding's severity, the SLA, the health score, an alert, a ticket rule or a policy. A KEV finding in a dev-only package still alerts. [Releases](cra.md#vulnerabilities-in-a-release) count such vulnerabilities apart. The assessment status is different on purpose: it does change one thing, whether a missing finding may be closed (see [Partial and failed assessments](#partial-and-failed-assessments-hold-findings-open)).

Everything below is optional on upload. A scan that sends none of it behaves exactly as it did before, and is never treated as incomplete.

**What the Tromba CLI sends.** `assessment`, `isDev`, `isTestProject`, `excluded`, `excludedBy`, available package `hashes` and [what it left out](#what-a-scan-left-out).

The CLI combines validated digests for each package version across lockfiles. It removes duplicates and sends up to eight, ordered by SHA-512, SHA-384, SHA-256, then SHA-1 and by lowercase hex within each algorithm. It ignores malformed entries and omits `hashes` when none are valid. These values appear in **SBOM Dependencies → Integrity** and in CycloneDX and SPDX 3 exports. They record what the lockfiles declare. The portal does not compare them with registry downloads or use them in build gates.

The CLI's `reportView` describes the upload, which always holds every active finding: a display filter such as `--min-severity` still sends `full`. A license-only scan sends `filtered`, and a scan that assessed no package inventory sends `failed`.

## Upload contract

`POST /api/v1/scans` takes two additions.

```json
{
  "projectSlug": "shop",
  "branch": "main",
  "commitSha": "…",
  "assessment": {
    "id": "run-2026-12-17-01",
    "sourceRevision": "9fceb02d0ae598e95dc970b74767f19372d61af8",
    "status": "partial",
    "reportView": {
      "kind": "filtered",
      "total": 120,
      "visible": 14,
      "filters": ["severity>=high"],
      "splitKey": null
    }
  },
  "packages": [
    {
      "ecosystem": "npm",
      "name": "eslint",
      "version": "9.1.0",
      "isDev": true,
      "isTestProject": false,
      "excluded": true,
      "excludedBy": "npm:eslint*",
      "hashes": [{ "algorithm": "SHA-512", "content": "<128 hex characters>" }]
    }
  ]
}
```

| Field | Rule |
| --- | --- |
| `assessment.status` | `complete`, `partial` or `failed` (any case). Anything else is a **400**. |
| `assessment.sourceRevision` | A 40 or 64 character commit hash. Stored lowercase. Anything else is a **400**. |
| `assessment.reportView.kind` | `full`, `filtered` or `split`. Anything else is a **400**. |
| `assessment.reportView.total`, `.visible` | Not negative. |
| `assessment.id`, `.filters`, `.splitKey` | Free text, bounded and never rejected: 200 characters each and at most 20 filters. |
| `packages[].isDev` | `true`, `false` or absent. Absent means the CLI could not tell. |
| `packages[].isTestProject` | `true` when the package is only used by test projects. |
| `packages[].excluded`, `.excludedBy` | The CLI excluded the package from its own checks. `excludedBy` is the pattern, bounded to 300 characters, and is kept only when `excluded` is true. |
| `packages[].hashes` | `SHA-512`, `SHA-384`, `SHA-256` or `SHA-1` (also `sha512` and so on), with a hex digest of the matching length (128, 96, 64, 40). A bad algorithm or length is a **400** naming `Packages[i].Hashes[j]`. More than 16 digests on one package is a 400. At most 8 distinct digests are stored. |

A 400 stores nothing. The response names every bad field, for example `Assessment.Status` and `Packages[3].Hashes[1]`. The vocabulary is closed on purpose: an unknown status could otherwise be misread as complete, and a malformed digest is worthless as integrity evidence.

The scan response gains `assessment` (only when the upload carried one): the stored `status` and `reportView`, `incomplete`, `inventoryKept` and `unconfirmedFindings`. `summary` gains `unconfirmedFindings`, `productionPackages`, `devPackages`, `testPackages` and `excludedPackages`.

## Partial and failed assessments hold findings open

These rules apply when a scan advances the [protected branch baseline](protected-branches.md). If the portal skips an unknown finding type, it also holds unlisted findings open even for a complete assessment.

A scan is **incomplete** when its status is `partial` or `failed`, **or** its report view is `filtered` or `split` (a view leaves findings out on purpose, so absence says nothing about them). For an incomplete scan:

- A finding the upload does not list is **not resolved**. It stays open and is marked **unconfirmed**.
- A finding the upload does list is marked confirmed again.
- A finding that was already resolved stays resolved and is not flagged.
- The next complete baseline upload with no skipped finding types resolves missing findings and clears the flags.

What happens to the dependency list depends on the status:

| Status | Dependency list | Findings |
| --- | --- | --- |
| `complete` (or none) | Replaced by the upload. | Missing findings are resolved unless an unknown finding type was skipped, or the client sent no components and [reported nothing for that ecosystem](monorepo-components.md#partial-scans--legacy-refusal). |
| `partial`, or a filtered or split view | Replaced by the upload. | Missing findings are held open, unconfirmed. |
| `failed` | **Kept as it was.** A failed run cannot be trusted to describe the inventory. Its license and notice texts are not stored either. | Missing findings are held open, unconfirmed. |

An unprotected scan leaves the baseline unchanged, even on the first upload. A baseline update with no `assessment` resets the project’s assessment to "not reported".

## What a scan left out

A repository can tell the CLI to skip things. Skipping is not fixing, so a complete scan does not close what it left out. Everything else in the project still closes normally.

| Left out by | What the CLI sends | What the portal does |
| --- | --- | --- |
| A missing, unsupported or unreadable lockfile, `exclude_paths`, or `--ecosystem` | The project file's path in `uncheckedComponents` | Keeps that component's packages. Findings the scan did not list stay open, **unconfirmed**. The scan response names the components in a warning. |
| `exclude_packages` | The package with `excluded` and `excludedBy` | Vulnerabilities on it stay open, **unconfirmed**. License findings still close, because licenses are checked for excluded packages too. |
| `exclude_advisories` | The finding, like any other | It is open and confirmed, because the scan did find it. The local build still ignores it. |

These findings close when a scan checks the package or folder again and the problem is gone, when the package version is no longer used, or when the folder is deleted. To accept a risk, request a suppression in the portal.

## Dependency scope

| Scope | When |
| --- | --- |
| **Test** | `isTestProject` is true. Test wins over dev. |
| **Dev** | `isDev` is true. |
| **Production** | Everything else, including a package the CLI could not classify. |

An unknown is production so that a missing flag can never hide a package from the production view. The same rule covers a finding whose package is no longer on the project's dependency list: it counts as production.

If an upload lists the same package twice, the entries merge so that the result can only look **more** like production: dev needs every entry to say dev, test needs every entry to say test, and an entry that says nothing counts as unknown. A package is excluded only when every entry says so. Digests are unioned.

`excluded` is a flag, not an exemption. The portal still checks an excluded package, and reports include it unless the person generating the report clears **Include excluded packages**.

Scope, the exclusion pattern and the digests belong to the project's own dependency row, never to the shared package catalog, so one project's key cannot relabel another project's package (the same lesson as the license texts in P4-07).

## Active Scanning

Active Scanning is unchanged in what it checks: **every** package of every active project is checked against OSV, KEV and EPSS, including dev, test and excluded ones. What it adds:

- The Active Scan's scan record carries the same production, dev, test and excluded package counts in its summary.
- It inherits the assessment status and report view of the inventory it checked (the project's latest baseline CLI scan), so a run on a partial inventory is shown as such in the scan history.
- It creates and updates findings as before, and never resolves or un-flags any.

## Where it shows

**API (all Dev and above):**

| Endpoint | Change |
| --- | --- |
| `GET /api/v1/projects`, `GET /api/v1/projects/{id}` | `assessmentStatus`, `assessmentReportView`, `assessmentIncomplete`, `unconfirmedFindings` on the list. `assessment` on the detail: status, view, totals, filters, split key, id, revision, when, unconfirmed findings and the dependency counts by scope. |
| `GET /api/v1/projects/{id}/scans` | Each scan has `assessment` (id, revision, status, view, `incomplete`). |
| `GET /api/v1/projects/{id}/dependencies` | `scope`, `isExcluded`, `excludedBy`, `hashes[{algorithm, content}]`. New filters `scope=` and `excluded=`. |
| `GET /api/v1/projects/{id}/findings`, `GET /api/v1/findings` | `scope`, `isExcluded`, `isUnconfirmed`. New filters `scope=` and `unconfirmed=`. |
| `GET /api/v1/dashboard/overview` | `assessmentHealth` and `scope` (below). Score, grade, SLA, KEV and overdue numbers are untouched. |
| `GET /api/v1/reports/sbom/{projectId}` | CycloneDX only (below). |

`scope=` takes `production`, `dev` and `test`, comma-separated. Anything else is a **400**.

**Dashboard.** `assessmentHealth` puts each active project in exactly one bucket, worst first: failed, partial, filtered or split view, complete, or not reported. It also counts the unconfirmed findings and lists up to ten incomplete projects. `scope` gives the dependency and open-finding counts by production, dev, test and excluded.

**CycloneDX export.** `scope` is `required` for production and `optional` for dev and test. Each component has `tromba:dependency-scope` (`production`, `dev` or `test`), `tromba:excluded` when excluded, and a `hashes` array of `{alg, content}` when the CLI sent digests. The BOM's metadata carries `tromba:assessment-status`, `tromba:report-view`, `tromba:assessment-id` and `tromba:source-revision` when known, and `tromba:inventory-incomplete` when the assessment was incomplete, so nobody mistakes a missing component for an absent one. `compositions` says how complete the dependencies are ([reporting.md](reporting.md#what-cyclonedx-and-spdx-3-files-say)). SPDX 2.3, the findings CSV and the notices report are not changed.

**UI.**

- **Projects:** a *Partial assessment*, *Assessment failed* or *Filtered report* badge on the project list and the project page.
- **Project overview:** an Assessment card with the status, view, when, id, short revision, how many findings the report showed, the filters, the unconfirmed count and the dependencies by scope.
- **Findings** (per project and the triage inbox): *Dev*, *Test*, *Excluded* and *Unconfirmed* chips, a scope filter, an *Unconfirmed* filter on the project table, a "Where it is used" section in the finding drawer, and Scope, Excluded and Unconfirmed columns in the triage CSV.
- **SBOM Dependencies:** a Scope column, an Integrity column with the shortened digests (full value on hover), a scope filter and an *Excluded* filter.
- **Scan history:** dev, test and excluded counts, the held-open count, and each scan's assessment line.
- **Executive Dashboard:** an exception-only banner when any project has an incomplete assessment, inline incomplete badges on **Highest-Risk Projects**, a unified **Scan Gaps** tab (incomplete + stale/unscanned projects), and a compact production/dev/test/excluded scope summary inside **Org License & SBOM Posture**.

## Data

Migration `20261217160753_AddAssessmentMetadataAndScope`. All additive, no new setting:

- `scans`: `AssessmentId`, `SourceRevision`, `AssessmentStatus`, `ReportViewKind`, `ReportViewTotal`, `ReportViewVisible`, `ReportViewFilters`, `ReportViewSplitKey`.
- `projects`: `BaselineAssessmentStatus` (indexed), `BaselineReportView`, `BaselineScanId`, the project's current baseline.
- `project_dependencies`: `IsDev`, `IsTestProject`, `IsExcluded`, `ExcludedBy`, `Hashes` (`SHA-512:hex` and so on).
- `findings`: `IsUnconfirmed`, default false.

## Not done here

- The third-party notices report still lists dev and test dependencies. Whether it should drop them is a policy call for the owner.
- The server-side findings export (`/api/v1/reports/findings/export`) does not carry the new columns. The triage inbox CSV (`/api/v1/findings/export`) does.
- A failed assessment on a project's very first upload stores an empty inventory (there is none to keep).
