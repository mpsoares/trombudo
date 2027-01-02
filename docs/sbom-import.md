# Import an SBOM

Use SBOM import when a project already produces a CycloneDX or SPDX JSON SBOM (for example from syft, cdxgen, Trivy, `dotnet CycloneDX`, or Maven/Gradle plugins) or uses an ecosystem the Tromba CLI does not scan directly (`pypi`, `maven`, `go`, `cargo`). For NuGet and npm repositories where you want local CI gates, reachability, license evidence/curation, or monorepo component attribution, keep using the [Tromba CLI](scan-upload.md).

## Accepted formats and limits

Format is detected strictly from the uploaded file's content, never from its filename or HTTP part `Content-Type`.

- **CycloneDX JSON:** `bomFormat == "CycloneDX"` with `specVersion` `1.4`, `1.5`, or `1.6`.
- **SPDX 2 JSON:** `spdxVersion` `SPDX-2.2` or `SPDX-2.3`.
- **SPDX 3 JSON-LD:** an `@graph` whose `CreationInfo` has `specVersion` `3.0` or `3.0.x`. It must use the names of the official SPDX context, as the portal, the Tromba CLI and other known tools write them. The use of a direct dependency (`development`, `test` or `runtime`) is kept.
- XML CycloneDX, SPDX tag-value, SPDX 3.1 or newer, older CycloneDX versions, and non-JSON files are refused with `400` (`code: "sbom_unsupported_format"`).
- Default limits (`SbomImport` config section): **25 MiB** max file size (`413` `sbom_too_large`), **50,000** components after flattening and before filtering (`400` `sbom_too_many_components`), JSON nesting depth **128** (`400` `sbom_invalid`).
- The uploaded file is hashed (SHA-256) and parsed in memory; the file itself is never stored on disk or in the database, and no external URLs or references in the SBOM are fetched.

## Package URLs (`purl`) and skipped components

Only components carrying a valid Package URL (`purl`) in one of the six supported ecosystems are imported:

| `purl` type | Portal ecosystem | Stored package name | Version handling |
| :--- | :--- | :--- | :--- |
| `nuget` | `nuget` | Exact name; reuses existing catalog casing if matched case-insensitively | As given |
| `npm` | `npm` | `@namespace/name` when scoped, else `name` | As given |
| `pypi` | `pypi` | PEP 503 normalized (lowercase, runs of `-`, `_`, `.` → `-`) | As given |
| `maven` | `maven` | `namespace:name` (OSV Maven form) | As given |
| `golang` | `go` | `namespace/name` (full module path) | Leading `v` before digit stripped (OSV Go form); SBOM exports put it back in the `purl`, except for `stdlib` |
| `cargo` | `cargo` | Crate name | As given |

Components are skipped (counted in `counts.skipped` and summarized in `warnings[]`) when they lack a `purl` (`noPurl`), have a malformed `purl` (`invalidPurl`), use an unsupported `purl` type (`unsupportedType:<type>` such as `gem`, `deb`, `apk`, `oci`, `generic`), lack a version (`noVersion`), or exceed column length limits (`tooLong`). An SBOM with zero importable packages is refused with `422` (`code: "sbom_empty"`) without writing anything.

## Directness, scope, licenses, and hashes

- **Directness & `Introduced By` chains:** CycloneDX reads `dependencies[]` for `metadata.component.bom-ref`; SPDX reads `DEPENDS_ON` / `DEPENDENCY_OF` (falling back to `CONTAINS` if no `DEPENDS_ON` relationships exist) from the described subject. When full package-to-package edges exist, the importer runs a shortest-path BFS from the subject (up to 16 hops, cycle-safe) and stores `DependencyPath` for transitive packages so Interactive Reports and Remediation Views can show `Introduced By` chains. When no subject dependency graph is present, every imported package is marked direct and a warning is returned.
- **Scope:** CycloneDX `scope == "excluded"` maps to `isDev = true`; all other CycloneDX scopes and SPDX packages leave `isDev = null`.
- **Licenses:** when a CycloneDX file marks licenses of a package as `acknowledgement: concluded`, only those are read. A declared license beside them is ignored. Among the licenses read, `expression` comes first, then `license.id` entries are joined with ` AND ` (name-only entries become unknown with a warning). SPDX reads `licenseConcluded`, then `licenseDeclared`, treating `NOASSERTION` and `NONE` as unknown and keeping `LicenseRef-*` values. Stored licenses get `LicenseSource = "sbom"`.
- **Hashes:** `SHA-512`, `SHA-384`, `SHA-256`, and `SHA-1` digests are imported onto the project dependency row.
- **Ignored sections:** CycloneDX `vulnerabilities[]` is ignored (with a warning); findings always come from the portal's own feeds.

## Baseline updates and findings

An SBOM import uses the same protected-branch baseline rules as CLI scans (`Source = SbomImport`, provenance stored on the scan row and audited as `Scan.SbomImported`):

- **Inventory-only reconciliation:** An import never creates or reopens findings itself. When it moves the baseline, any open/suppressed finding whose package version left the inventory is marked `Resolved` (`resolvedFindings`), while findings on packages still present keep their status, severity, suppression, and `LastSeenAt`.
- **Reachability:** Retained findings keep an existing CLI reachability verdict only when the import's `commitSha` matches the verdict's revision; otherwise the verdict is cleared.
- **Vulnerability matching:** After a baseline-moving import commits, the portal queues an immediate `ActiveScan` run (`Trigger = SbomImport`) to match the inventory against OSV, KEV, and EPSS (`vulnerabilityMatchQueued: true`). If `ActiveScan` is disabled or its queue is full, `vulnerabilityMatchQueued` is `false` and a warning is returned.
- **Fixed version:** An advisory can list several packages and release lines, each with its own fix. `ActiveScan` takes the lowest fixed version of the same package that is newer than the installed one (`semver` 5.7.1 → 5.7.2, not 7.5.2). Python and Maven versions with a suffix such as `rc1` or `-jre` are not compared; the portal then uses the release line under which OSV lists the installed version. Without a clear answer a new finding has no fixed version. For import-fed projects each scan corrects the stored value, and keeps it when the feed gives none. For CLI-fed projects the uploaded value stays.
- **Severity and duplicates:** OSV can have several records for one vulnerability, and only the ones from GitHub (GHSA) are rated. `ActiveScan` makes one finding of the records that share a CVE, or that name a GHSA record listed for the same package, and takes the highest rating. A record without a rated partner takes the rating of the GHSA record it names. Without one, which is common for the Go standard library (`stdlib`), it takes the rating from [NVD](advisory-feeds.md). In CLI-fed projects the NVD rating only fills in for a finding without a severity, and follows NVD when that rating changes. If NVD has none either, the severity is `Unknown`. Such a finding has no SLA deadline unless it is in the KEV catalog. In import-fed projects, an open finding that was a duplicate of a merged one becomes `Resolved`; a suppressed one stays as it is.
- **License findings:** For import-fed projects (whose current baseline scan has `Source == SbomImport`), the background `LicenseEvaluation` job evaluates the project's inventory against the effective portal license policy (see below).

## License findings (`LicenseEvaluation`)

- **Scope:** Only active (non-archived) projects whose current baseline scan is an SBOM import (`Source == SbomImport`) are evaluated. Projects whose baseline came from the Tromba CLI (`Source == CI`) are untouched—the CLI remains their license evaluator.
- **Expression rules:** The evaluator applies CLI-equivalent SPDX expression rules against the effective policy (global rules merged with project rules, project winning for the same SPDX ID case-insensitively):
  - Canonicalisation: trailing `+` maps to `-OR-LATER`; bare `GPL-`/`LGPL-`/`AGPL-n.n` maps to `-ONLY`; ` WITH <exception>` is preserved.
  - `OR` complies when any branch complies (otherwise reports the first branch's violation); `AND` violates on the first violating branch.
  - A `Denied` match creates a **`High`** `License` finding (`ExternalId` = matched leaf as written). If not denied, a whole-expression match to a `ReviewRequired` rule creates a **`Medium`** `License` finding.
  - Unknown markers (`NOASSERTION`, `NONE`, `UNKNOWN`, `UNLICENSED`, `SEE LICENSE ...`, or nesting deeper than 64) never create a finding; there is no portal-level license tier policy (`fail_on` remains repo-local in `.tromba`).
- **Suppressions & reconciliation:** Active approved `License` suppressions and `Package` suppressions (global or project-scoped) mark matching findings `Suppressed`; expiring or removing a suppression reopens them on the next run. Non-violating `License` findings (including unconfirmed legacy CLI license findings after switching a project to SBOM imports) become `Resolved`. Vulnerability findings are never touched.
- **When it runs:** Scheduled every 6 hours by default (`BackgroundJobs:LicenseEvaluation`), manually via **Admin Console → Operations** (`POST /api/v1/admin/jobs/LicenseEvaluation/run`), and queued automatically after a baseline-moving SBOM import (`SbomImport` trigger) or any license policy / suppression change (`PolicyChange` trigger).
- **Registry license fill-in:** For `nuget` and `npm` packages whose SBOM or scan declared no license (or `UNKNOWN`), `PackageHealthSync` fills `Packages.License` (`LicenseSource = "registry"`) from nuget.org `licenseExpression` or npm string `license` (see [Package Health](package-health.md)). `LicenseEvaluation` uses the registry license as a fallback when the dependency row has none, and the project **SBOM Dependencies** tab marks such licenses as **from registry** (`effectiveLicense` / `effectiveLicenseSource`).

## Component-tracked projects

Projects tracked by monorepo components from Tromba CLI scans refuse SBOM imports before writing anything (`409` `code: "component_tracked_project"`). Import into a separate project or remove the tracked components first. Projects that only have the legacy `Unattributed` component accept SBOM imports normally.

## Importing in the Portal UI (`Admin`)

- **Create project with an initial SBOM:** Open **Admin Console → Repositories & Projects** (`/admin/projects`), click **New Project**, fill in the project fields, and optionally attach a CycloneDX (1.4–1.6) or SPDX (2.2, 2.3 or 3.0) JSON file under **Initial SBOM**. The portal creates the project first, then imports the SBOM into its default branch and shows the import summary (counts, direct/transitive, skipped reasons, resolved findings, warnings, and vulnerability-match queue status). If the import fails, the project remains created and the dialog offers **Retry import** or **Skip**.
- **Import into an existing project:** On the project's **Scan History & Diffs** tab, Admins see **Import SBOM** (the other roles do not). Pick a protected branch (or enter another branch name; only protected branches update the baseline inventory) and an optional commit SHA. When the project's latest baseline scan came from the Tromba CLI (`CI`), a confirmation warns that CLI-only data (license evidence, curation, reachability for other commits) will be dropped for the new baseline.
- **Provenance in Scan History:** Imported scans show an **SBOM import** badge alongside their format, spec version, generator, sanitized file name, and the first 12 hex characters of the file SHA-256.

## Importing via API

### Admin endpoint (`RequireAdmin`)

`POST /api/v1/projects/{id}/sbom-imports` (`multipart/form-data`) accepts `file` (required) plus optional `branch` (defaults to the project's `DefaultBranch`), `commitSha` (defaults to `sbom-<first 12 hex of SHA-256>`), and `scannedAt` (ISO 8601). Archived projects return `409`.

### Pipeline endpoint (`RequireSbomIngest`, `X-Api-Key`)

`POST /api/v1/sbom-imports` (`multipart/form-data`) requires `file`, `projectSlug`, `branch`, and `commitSha`, and accepts optional `scannedAt`, `createProject` (`false` by default; `Ingestion:ImplicitProjectCreation` does not apply), `projectName`, `defaultBranch`, `repositoryUrl`, and `productVersion`. `productVersion` (up to 128 characters) is stored on a [third-party project](projects.md#software-from-a-vendor) when the import replaces its inventory.

Project-scoped key uploading to an existing project:

```sh
curl -fsS -X POST "$TROMBA_PORTAL_URL/api/v1/sbom-imports" \
  -H "X-Api-Key: $TROMBA_API_KEY" \
  -F "file=@sbom.cdx.json" \
  -F "projectSlug=payments-py" \
  -F "branch=main" \
  -F "commitSha=$GITHUB_SHA"
```

Global key creating a new project on first import:

```sh
curl -fsS -X POST "$TROMBA_PORTAL_URL/api/v1/sbom-imports" \
  -H "X-Api-Key: $TROMBA_GLOBAL_API_KEY" \
  -F "file=@sbom.spdx.json" \
  -F "projectSlug=payments-py" \
  -F "projectName=Payments Python Service" \
  -F "branch=main" \
  -F "commitSha=$GITHUB_SHA" \
  -F "createProject=true"
```

## SBOMs from a vendor

A vendor can send the SBOM of the product you buy from them straight from their own pipeline.

1. Create a project with the origin **Third party** and enter the vendor's name ([projects](projects.md#software-from-a-vendor)).
2. Open **Settings & Onboarding**, enter a key name and choose **Mint Vendor Push Key**. This key can send SBOMs for this one project and do nothing else. It cannot read your policy, findings or SBOMs, and it cannot create projects.
3. Give the vendor the key over a safe channel, with one of the two commands shown under **CI & CLI Onboarding**:

```sh
# The vendor has an SBOM from their own tool (any ecosystem)
tromba sbom push sbom.json --portal-url https://portal.example.com --portal-project vendor-app --portal-branch main --product-version 4.2

# Or the CLI makes one from the NuGet and npm packages in the folder
tromba sbom push --generate . --portal-url https://portal.example.com --portal-project vendor-app --portal-branch main --product-version 4.2
```

The CLI reads the key from `TROMBA_API_KEY`. It asks the portal nothing and sends only the SBOM, the branch, the commit and the version. `--generate` sends no findings, and it sends nothing when the SBOM would be incomplete, for example because a lock file is missing. The command exits `0` when the portal accepted the SBOM and `2` otherwise.

With a vendor key the portal ignores `projectName`, `defaultBranch` and `repositoryUrl`. It answers `403` for `createProject=true`, for any other project (whether it exists or not), and when the project is no longer third-party. A vendor without the CLI can use `curl` as above.
