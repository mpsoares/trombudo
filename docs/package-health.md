# Package Health

Tromba Portal checks the public registry health of every `nuget` and `npm` package version in active (non-archived) projects' stored SBOMs. Health is **information only**: it never creates findings, never changes SLA clocks, metrics, health scores, badges, or Azure DevOps work items, and never denies a package during CLI policy sync.

## Signals

| Signal | Source | Scope | Meaning |
| :--- | :--- | :--- | :--- |
| `Deprecated` | nuget.org registration (`catalogEntry.deprecation`) / npm packument (`versions[v].deprecated`) | Version | The publisher marked this version deprecated. Includes the publisher message (truncated to 500 chars) and, for NuGet, deprecation reasons (`Legacy`, `CriticalBugs`, `Other`) and suggested alternative package. |
| `Unlisted` | nuget.org (`catalogEntry.listed == false`) / npm (version in `time` but absent from `versions`, or `time.unpublished` present) | Version | This version was unlisted on NuGet or unpublished on npm. |
| `Abandoned` | nuget.org (newest `published` among listed versions) / npm (`time[dist-tags.latest]`) | Package name | The latest published release is older than `AbandonedAfterDays` (evaluated at read time, so threshold changes apply immediately without refetching). Applies to both direct and transitive dependencies. |
| `Typosquat` | Offline embedded list of popular NuGet and npm package names | Package name | The name is not on the popular list and either matches a popular name after folding case and `-`/`_`/`.` separators or is one Damerau-Levenshtein edit from a popular name of length ≥ 5 (excluding trailing-digit variants and npm scope imitation). |

Malware advisories (`MAL-*`) remain covered as vulnerability findings via OSV (`FeedSync` / `ActiveScan`).

## Sources, freshness, and private feeds

- **Public sources only:** The `PackageHealthSync` background job sends unauthenticated `GET` requests to `https://api.nuget.org/v3/registration5-gz-semver2/` and `https://registry.npmjs.org/` (`User-Agent: TrombaPortal/1.0`, gzip/deflate compression, 20 s timeout, max 4 concurrent requests per host, max 64 same-origin NuGet pages, max 64 MiB npm packument).
- **Caching and retries:** Lookups are deduplicated by package name (`(Ecosystem, Name)`), refreshed every `24` hours (`RefreshHours`), with `Error` rows retried after `6` hours (`ErrorRetryHours`), up to `2000` names per run (`MaxNamesPerRun`). On `429`, the client honours `Retry-After` (capped at 60 s) once; a second `429` pauses that registry host for the remainder of the run and leaves remaining names due.
- **Private feeds and other ecosystems:** Packages not present on the public registries (`404`) are recorded with `RegistryStatus = NotFound` (no registry signal, not counted as an error; `Typosquat` still evaluates offline). Private packages whose names also exist on the public registry are checked against the public registry. Ecosystems other than `nuget` and `npm` are not fetched (`health: null`).
- **Missing license fill-in:** When `PackageHealthSync` fetches metadata for a `nuget` or `npm` package whose catalog row has no license (null, `UNKNOWN`, `NOASSERTION` or `NONE`), it fills `Packages.License` (with `Packages.LicenseSource = "registry"`) from `catalogEntry.licenseExpression` (NuGet; `licenseUrl`-only packages are ignored) or string `versions[v].license` (npm; legacy object/array forms are ignored), using the payload already downloaded with no extra HTTP requests. Existing CLI/SBOM licenses are never overwritten, and a later CLI/SBOM upload that supplies a license replaces it and clears `LicenseSource`. A filled license counts like any other: it comes before an identification rule, license policies and the pipeline's package check use it, and an approval given for another license no longer applies. When package health is disabled, no fill-in runs while already-filled licenses stay.

## API & settings

- `GET /api/v1/package-health/settings` (`Dev`, `Auditor`, `Admin`): returns `{ enabled, abandonedAfterDays, updatedBy, updatedAtUtc }` (defaults: `enabled = true`, `abandonedAfterDays = 730`).
- `PUT /api/v1/package-health/settings` (`Admin`): updates `enabled` and `abandonedAfterDays` (`90`–`3650`), writing a `PackageHealth.SettingsUpdated` entry to `AuditLogs`.
- `GET /api/v1/projects/{id}/dependencies?health=...`: accepts a comma-separated list of `deprecated`, `unlisted`, `abandoned`, `typosquat`, or `any` (returns `400` on unknown values or when package health is disabled). Each dependency includes `health` (`null` when disabled, unchecked, or unsupported ecosystem).
- `GET /api/v1/projects/{id}/package-health`: returns distinct-package counts per signal, `anySignal`, `notChecked`, `notOnPublicRegistry`, and `oldestCheckedAt`.
- `GET /api/v1/packages/search?health=...`: includes `health` on each item and allows omitting `name` when `health` is specified (org-wide search of in-use packages).
- `POST /api/v1/admin/jobs/PackageHealthSync/run` (`Admin`): queues an immediate run (`202 Accepted`). When `enabled = false`, the run records `Skipped` without making registry requests.

## UI

When package health is enabled (`GET /api/v1/package-health/settings`), the portal surfaces health signals in three places (all hidden when disabled):

- **Project → Dependencies tab:** Displays a summary chip bar (`Deprecated`, `Unlisted`, `Abandoned`, `Typosquat`, count of packages not on the public registry, and oldest check timestamp), a **Health** filter dropdown, and a **Health** column with signal badges and plain-text tooltips (deprecation reason/message, alternative package, latest version/publish date, typosquat match, check time). Clicking a chip filters the table to that signal.
- **Package Search (`/packages`):** Displays a **Health** filter dropdown and health badges on matching packages. Selecting a health filter allows searching without entering a package name to list all in-use packages across the organization with that signal.
- **Admin Console → Data Sources & Feeds (`/admin/feeds`):** Includes the **Package Health (`PackageHealthSync`)** card where Admins can toggle package health on/off, adjust `AbandonedAfterDays` (`90`–`3650`), view last run status, and trigger **Run PackageHealthSync now**.

