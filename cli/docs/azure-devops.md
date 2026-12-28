# Azure DevOps integration

Tromba runs in Azure Pipelines through a **YAML steps template** ([`ci/azure-pipelines/tromba-scan.yml`](../ci/azure-pipelines/tromba-scan.yml)) plus two CLI features built for CI:

- `--emit <format>=<file>` (repeatable) produces every report from **one** scan. All reports share the same policy decision. Use the template and CLI from the same release so that both support `--emit full:json=…`.
- `tromba ado pr-comment`: upserts one PR comment thread and, optionally, a PR status via the Azure DevOps Git REST API (7.1).

## Quick start

CLI releases are published from `mpsoares/trombudo` under `cli-vX.Y.Z` tags ([releases](https://github.com/mpsoares/trombudo/releases)). Pin one version: the template `ref` and the tool you install should name the same `cli-vX.Y.Z` release. Replace `X.Y.Z` below with it.

The simplest install is the release's native binary (no .NET runtime, checksum-verified), downloaded in a step **before** the template (the template's install step runs `tromba --version` before `preScanSteps`) and passed as `toolPath`:

```yaml
resources:
  repositories:
    - repository: tromba
      type: github
      endpoint: <GitHub service connection>
      name: mpsoares/trombudo
      ref: refs/tags/cli-vX.Y.Z
variables:
  trombaVersion: X.Y.Z
steps:
  - checkout: self
  - bash: |
      set -euo pipefail
      cd "$(Agent.TempDirectory)"
      v="$(trombaVersion)"; asset="tromba-$v-linux-x64.tar.gz"
      curl -sSfLO "https://github.com/mpsoares/trombudo/releases/download/cli-v$v/$asset"
      curl -sSfLO "https://github.com/mpsoares/trombudo/releases/download/cli-v$v/SHA256SUMS"
      awk -v f="$asset" '$2 == f || $2 == "bin/" f { print $1 "  " f }' SHA256SUMS | sha256sum -c -
      mkdir -p tromba-bin && tar -xzf "$asset" -C tromba-bin
    displayName: Download Tromba $(trombaVersion)
  - template: cli/ci/azure-pipelines/tromba-scan.yml@tromba
    parameters:
      toolPath: $(Agent.TempDirectory)/tromba-bin/tromba
      installDotnet: false               # the native binary needs no .NET runtime; keep true if restoreProjects is set
      restoreProjects: ['**/*.sln']
```

Alternatively install the .NET tool package from your own feed: push the release's `Tromba.X.Y.Z.nupkg` (or let [`publish-to-azure-artifacts.yml`](../ci/azure-pipelines/publish-to-azure-artifacts.yml) build it) to Azure Artifacts and pass `toolVersion` + `toolFeed` instead of `toolPath`:

```yaml
  - template: cli/ci/azure-pipelines/tromba-scan.yml@tromba
    parameters:
      toolVersion: X.Y.Z
      toolFeed: https://pkgs.dev.azure.com/<org>/_packaging/<feed>/nuget/v3/index.json
      restoreProjects: ['**/*.sln']
```

Full example with baseline-on-main, license gate, KEV gate and PR status: [`ci/azure-pipelines/azure-pipelines.example.yml`](../ci/azure-pipelines/azure-pipelines.example.yml).

One-time setup:

1. **Permission for PR feedback**: Project Settings > Repositories > *repo* > Security > `<Project> Build Service (<org>)` > *Contribute to pull requests* = Allow. The scan itself needs none.
2. **Merge gate**: Repos > Branches > main > Branch policies > *Build validation* = this pipeline.
3. Optional **named status**: with `prStatus: true`, add *Status checks* > `tromba/scan` (genre/name configurable).

## What the template does

| Step | Notes |
| --- | --- |
| `UseDotNet@2` (10.0.x) | `installDotnet: false` to skip (self-hosted agents) |
| Install | `dotnet tool install Tromba --version <toolVersion> --tool-path $(Agent.TempDirectory)/tromba-tool` from NuGet.org or `toolFeed` (Azure Artifacts, authenticated by `NuGetAuthenticate@1`); or `toolPath` for a single-file binary |
| Restore | `DotNetCoreCLI@2 restore` per `restoreProjects` item. NuGet inventories need `obj/project.assets.json` or `packages.lock.json`; npm needs a committed lockfile (no `npm ci` required) |
| `preScanSteps` | Anything else: download a baseline, generate lockfiles, etc. |
| `Cache@2` | Advisory/KEV/EPSS disk cache under `$(Pipeline.Workspace)/.tromba-cache`; key rotates per build, restores the newest; entries still expire after `--cache-ttl` (6 h) |
| Scan | `--format html --output tromba.html --emit sarif=… --emit <commentFormat>=comment.md --emit full:json=tromba.json` keeps display filters on HTML, SARIF and the comment. The step stores the exit code in `TROMBA_EXIT_CODE` and fails immediately if no JSON was written. |
| Build summary | `comment.md` on the run's *Extensions* tab |
| Reports artifact | The `tromba` pipeline artifact contains `tromba.json`, `sarif/`, `tromba.html` and `comment.md`. The JSON includes all active findings. Only promote it to the next baseline when `assessmentStatus` is `complete`. |
| SARIF | `artifact` → `CodeAnalysisLogs` build artifact (SARIF SAST Scans Tab extension); `advancedSecurity` → `AdvancedSecurity-Publish@1` |
| PR comment | PR builds on Azure Repos only, `continueOnError: true` so a missing permission never hides the gate |
| Gate | Last step: `fail` (exit 1/2 fail the job), `warn` (`SucceededWithIssues`), `none` |

Parameters reach scripts only through environment variables (`extraArgs` as JSON), never by template expansion inside script bodies, so parameter values cannot inject commands.

## PR comment and status

`tromba ado pr-comment --body comment.md --report tromba.json [--status] [--key k]`

- **One thread per key.** The comment starts with `<!-- tromba:pr-comment key=<key> -->`. Later runs find the thread by that marker, **only in comments authored by the calling identity** (`_apis/connectionData`), and edit it in place; identical content and thread status → no write (no notification spam). The PR status (`--status`) is posted on every run against the PR iteration the build scanned (`SYSTEM_PULLREQUEST_SOURCECOMMITID`, else the latest), so a new push needs a new run before a status-check policy passes; the newest one per `genre/name` and iteration wins. Use distinct `--key`/`commentKey` values when one pipeline scans several targets.
- **Thread status** follows the gate: `closed` when policy passes and the assessment is complete, `active` otherwise.
- **PR status** (`--status`): `succeeded` (pass), `failed` (policy), `error` (partial/failed assessment, mirroring exit 2 winning over 1); target URL = the build.
- **Skips, not errors**: non-PR builds and non-Azure-Repos repositories (`BUILD_REPOSITORY_PROVIDER` ≠ `TfsGit`) exit 0 with a notice and send nothing.
- **Auth**: `SYSTEM_ACCESSTOKEN` (Bearer; must be mapped into the step env, the template does it) or `TROMBA_ADO_TOKEN` (PAT, Basic, wins). Environment only; sent only to the collection URI origin (https required, redirects not followed). 401/403/404 errors name the missing mapping or permission.
- Creating requests (new thread, status) are not retried, so a 503 after a server-side commit cannot duplicate them; reads and edits retry 429/503 with backoff.
- Bodies above ~140,000 characters are truncated at a line boundary.
- Local check without sending: `tromba ado pr-comment --body comment.md --report tromba.json --org-url https://dev.azure.com/<org> --project <p> --repository <r> --pull-request <n> --dry-run`

## SARIF

| Target | Requirement | Notes |
| --- | --- | --- |
| `CodeAnalysisLogs` artifact | [SARIF SAST Scans Tab](https://marketplace.visualstudio.com/items?itemName=sariftools.scans) extension | Results tab on the run |
| Advanced Security | GitHub Advanced Security for Azure DevOps enabled on the repo | `AdvancedSecurity-Publish@1`, category `tromba`; 5,000 results per run (top by `security-severity`, which Tromba sets from CVSS) |

SARIF paths are relative to the scan target, so keep `target` at the repository root. NuGet results are located on the committed manifest line (`PackageReference` in the `.csproj`, or `PackageVersion` in `Directory.Packages.props`), so Advanced Security alerts link to source; license-policy violations appear as `tromba/license/*` rules.

## Gating patterns

| Goal | Parameters |
| --- | --- |
| Block high+ findings | `failOn: high` (default) |
| Block only what the PR introduces | `baseline: <main build's tromba.json>`, `failOnNewOnly: true` |
| Block exploited vulnerabilities regardless of severity | `extraArgs: [--fail-on-kev]` |
| Also block findings with [EPSS probability](configuration.md#fail-on-epss) of at least 10% | `extraArgs: [--fail-on-epss, '0.10']` |
| Block strong copyleft | `extraArgs: [--licenses, --fail-on-license, strong-copyleft]` |
| Report only on a legacy repo | `gate: warn` or `gate: none` |
| Fail on incomplete coverage | `extraArgs: [--fail-on-unassessed, --min-coverage, '90']` |

Exit 2 (partial/failed assessment: advisory API down, unreadable inventory) fails the gate under `fail`: an incomplete scan is not a pass.

## Container image

Build the image from the repository root and push it to your registry (`docker build -t <registry>/tromba:X.Y.Z .`; NativeAOT binary, chiseled, non-root, no shell, about 42 MB, linux/amd64 and arm64). Azure Pipelines container jobs need a shell inside the container, and the chiseled image has none, so run the image with `docker run`:

```yaml
- script: docker run --rm -v "$(Build.SourcesDirectory):/src:ro" -v "$(Agent.TempDirectory):/out" <registry>/tromba:X.Y.Z scan /src --no-tui --format json --output /out/tromba.json --emit sarif=/out/tromba.sarif
```

The image runs as UID 1654: `/out` must be writable by it.

## Managed Trivy checks in CI

To check overall agent and repository readiness before scanning (config, restore coverage, baseline comparability, cache safety, proxy/TLS reachability, and Trivy), run `tromba doctor . --json`.

To add secret detection, IaC misconfiguration checks, or built-image vulnerability gating alongside native NuGet/npm scanning, provision a pinned Trivy binary (`>= 0.58.0`) on the agent and opt in explicitly:

```yaml
- script: |
    tromba doctor --trivy --json
    tromba scan . --no-tui --trivy secrets,iac --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md
```

For pre-push container image gating without a registry push, save the built OCI image tarball (`docker save -o app.tar app:ci`) and pass `--trivy containers --image-tar app.tar` (or `--image <registry/repo@sha256:...>` after push). Missing Trivy, unsupported versions, timeouts, or inaccessible images exit `2` so the pipeline never treats an incomplete managed check as a pass.

## Check approved versions before restore

Use this opt-in check when only approved package versions are visible to the CI identity. Set one or two comma-separated trusted NuGet URLs and one npm URL. Use one read secret per ecosystem. Configure two NuGet feeds only when either can satisfy any package. An exact match on either passes. A version is missing only when both confirm absence. Package-specific routing is unsupported. A project segment after ORG is optional. Use the same feed view as CI. A registry with automatic upstream access cannot establish approval.

| Variable | Value |
| --- | --- |
| `TROMBA_NUGET_FEED` | one or two comma-separated NuGet v3 service index URLs |
| `TROMBA_NPM_FEED` | one npm registry URL |
| `TROMBA_NUGET_TOKEN`, `TROMBA_NPM_TOKEN` | Packaging Read PAT per ecosystem, sent as Basic auth only to `pkgs.dev.azure.com`; never printed or logged |
| `TROMBA_NUGET_PROBE`, `TROMBA_NPM_PROBE` | known package names for [`doctor --feeds`](#verify-read-access) only |

Accepted URL forms (only `https://pkgs.dev.azure.com`, no redirects followed):

~~~text
https://pkgs.dev.azure.com/ORG/_packaging/FEED/nuget/v3/index.json            organization-scoped feed
https://pkgs.dev.azure.com/ORG/PROJECT/_packaging/FEED/nuget/v3/index.json    project-scoped feed
https://pkgs.dev.azure.com/ORG/_packaging/FEED@Release/nuget/v3/index.json    feed view (checks only versions promoted to that view)
https://pkgs.dev.azure.com/ORG/_packaging/FEED/npm/registry/                  npm registry
~~~

Two NuGet feeds: `TROMBA_NUGET_FEED='https://pkgs.dev.azure.com/ORG/_packaging/FEED-A/nuget/v3/index.json,https://pkgs.dev.azure.com/ORG/_packaging/FEED-B@Release/nuget/v3/index.json'`. More than two NuGet URLs or more than one npm URL is rejected with `unsupported-feed-count`. NuGet resource URLs from the service index are trusted only when they stay on the same organization and resolve to the configured feed (or view) identity.

~~~powershell
$env:TROMBA_NUGET_FEED = 'https://pkgs.dev.azure.com/ORG/_packaging/FEED/nuget/v3/index.json'
$env:TROMBA_NPM_FEED = 'https://pkgs.dev.azure.com/ORG/_packaging/FEED/npm/registry/'
# Supply TROMBA_NUGET_TOKEN and TROMBA_NPM_TOKEN through a secret manager.
tromba feeds check .
tromba feeds check . --json
tromba scan . --check-feeds
~~~

Use Packaging Read PATs restricted to the required feeds. Keep secrets out of the repo, command line and logs. Test the build identity separately. Use a protected step with trusted binaries, inputs and variables. Never give secrets to scripts from untrusted pull requests.

~~~yaml
- pwsh: tromba feeds check . --json
  displayName: Check private package availability
  env:
    TROMBA_NUGET_FEED: $(privateNugetUrl)
    TROMBA_NUGET_TOKEN: $(privateNugetReadToken)
    TROMBA_NPM_FEED: $(privateNpmUrl)
    TROMBA_NPM_TOKEN: $(privateNpmReadToken)
~~~

Run against a refreshed working tree before pushing. For example, a local pre-push hook can run `tromba feeds check . || exit $?`. It checks files on disk, which may differ from the pushed commit. CI should check the actual revision. Commit usable lockfiles or generate trustworthy resolved inventories first. The standalone command never restores, runs repository tools, reads developer registries or contacts advisory services. Combined scans still use their selected advisory providers. Feed checks require network access even with local advisories.

A failure such as `missing  NuGet ABC@1.1.0  version-absent` means the authorized list lacks that version. `package-absent` means the authenticated NuGet feed has no version of that package. Request approval or select an approved alternative. Complete and available exits 0. Confirmed absence exits 1. Incomplete evidence exits 2 and takes precedence. An npm 404, a NuGet 404 before the feed authenticates, denied access, unusable lockfile or manifest conflict needs investigation. The check covers resolved versions including dev and transitive dependencies. It cannot evaluate arbitrary MSBuild logic, detect every stale lockfile or guarantee a successful restore. Keep the private-only restore and build in CI. `tromba fix --check-feeds` plans each package independently: only packages with unknown versions or conflicting declarations become manual, while incomplete advisory evidence still stops the run.

### Generate a feed request after a local build

Use the graph produced by your build to request exact versions, including newly required transitive dependencies. Use this workflow only where local development can restore the proposed versions from permitted sources. A build limited to the same restricted feeds may have to start with the preview below.

1. With the original project restored, save a complete scan including license metadata. Keep it outside the checkout. Use the same target path for both commands.
2. Apply the fix and build locally. For example, `tromba fix --verify` updates resolved inventories and checks the targeted findings. Review the diff and regenerate the applicable assets or lockfile before proceeding. Stop if verification fails.
3. Run `feeds requests` on the rebuilt project with the original scan as the baseline. Redirect stdout to Markdown and keep stderr separate.

~~~powershell
$project = './src/App'
$before = Join-Path $env:TEMP 'app-before.json'
$request = Join-Path $env:TEMP 'app-approvals.md'
tromba scan $project --no-tui --licenses --enrich kev --report-scope full --format json --output $before
# Exit 1 means policy findings. Stop on an incomplete assessment.
if ($LASTEXITCODE -ge 2) { throw 'Check the scan diagnostics' }

tromba fix $project --max-upgrade minor
# Review the preview before applying it.
tromba fix $project --max-upgrade minor --verify
if ($LASTEXITCODE -ne 0) { throw 'Check verification before requesting versions' }

tromba feeds requests $project --baseline $before --source osv --enrich kev --format markdown > $request
$code = $LASTEXITCODE
if ($code -ge 2) { throw 'Resolve incomplete evidence first' }
Get-Content $request
~~~

If ABC changes from 1.0.0 to 1.0.3 and the new build resolves DEF 1.0.3, Tromba checks both exact versions and every other resolved package. If both are missing, both appear in the table. DEF includes the dependency path when the inventory records it. If only DEF is missing, the table lists just DEF. When the recorded path includes ABC, the request shows the parent upgrade and its previous advisories under DEF. Tromba does not infer a parent when the path is missing. A dependency removed by the upgrade is omitted too. An unchanged version missing from the feeds still needs approval.

The request groups packages by ecosystem, name and exact version. It includes local license evidence and applicable overrides for that version. `UNKNOWN` means the license could not be determined. `REVIEW` flags conflicting declarations or overrides for manual review.

The previous scan supplies project-level versions, licenses and recorded advisories, including any KEV flags. Several possible prior versions are listed together when the project had more than one. The baseline must be full, complete and cover the same project paths. Keep the same scope and exclusions. If you did not capture a baseline, plain `tromba feeds requests $project` still checks the current inventory.

With `--baseline`, optional `--source` checks the rebuilt graph for advisories and lists remaining matches separately. Use `--enrich kev` with that source to check CISA KEV. OSV and GHSA send dependency coordinates externally. Use `--source local:advisories` without enrichment for local advisory data. Omit both flags to contact only the configured private feeds. This command never restores, runs build scripts, queries public package registries or submits the request.

**Before a build** use `tromba feeds requests $project --include-fixes --source osv` to list missing current versions and proposed fixes requiring approval. The preview cannot know a future dependency graph. Its target license may be unknown. Do not combine `--include-fixes` and `--baseline`. After approval, restore using the CI sources and rerun `tromba feeds check $project` and the security scan. A feed exit code measures availability and coverage. Read the advisory section even when it exits 0.

### Statuses and exit codes

Each resolved (ecosystem, package, version) gets one status. The exit code is the worst outcome across all of them, and `tromba feeds requests` returns the same code.

| Result | Status / reason | Exit |
| --- | --- | --- |
| Exact version listed on at least one configured feed | `available` / `version-present` | `0` |
| Package metadata read on every feed, version on none | `missing` / `version-absent` | `1` |
| Any version not confirmed either way (auth, 404, timeout, invalid URL or metadata) | `unknown` / reason code below | `2` |
| Inventory or declaration problem (unrestored or failed project, unresolved dependency, manifest conflict, no resolved packages) | `incomplete` line | `2` |
| Excluded project, local project reference or workspace package, `--since` with no changes | `skipped` line | none |

`2` wins over `1`. A missing version fails the gate even without any CVE. With `--since` and nothing changed, no request is made and feed settings are not validated, so the result is `0`.

| Reason | Meaning | Next step |
| --- | --- | --- |
| `feed-not-configured` | packages of that ecosystem found, but its `*_FEED` variable is empty | set the feed URL or remove the ecosystem from scope |
| `token-not-configured` | `*_TOKEN` is empty | inject the read secret into the step |
| `invalid-feed-url` | URL is not an accepted Azure Artifacts form | use one of the forms above |
| `unsupported-feed-count` | more than two NuGet or more than one npm URL | reduce the list |
| `authentication-failed` | HTTP 401 | renew the PAT; check Packaging Read scope |
| `access-denied` | HTTP 403 | grant the identity Reader on the feed (and view) |
| `unconfirmed-absence` | HTTP 404 for the package; Azure does not distinguish an unknown package from a hidden one | confirm the package name and the identity's feed access |
| `rate-limited`, `feed-unreachable`, `timeout` | 429, other HTTP or network error, or no answer in 20 s (one retry on 429/5xx) | retry; check proxy and connectivity |
| `invalid-service-index`, `untrusted-or-missing-resource`, `missing-index` | NuGet service index missing, malformed or pointing outside the configured feed | check the URL is the feed's `index.json`, not a package or upstream URL |
| `invalid-metadata`, `metadata-too-large`, `invalid-package-name` | response could not be trusted or parsed (limit 16 MiB) | report it; the version stays unverified |
| `unresolved-version` | inventory holds a range or invalid version | refresh the lockfile / restore output |
| `check-declaration <name> <version>` | `PackageReference`/`package.json` declaration disagrees with the resolved inventory | restore or update the lockfile, then rerun |

With `fix --check-feeds` or `feeds requests --include-fixes`, each vulnerable package also gets a fix reason: `approved` (an eligible version is on the feed), `approval-required` (no eligible version listed), `no-common-published-fix`, `candidate-limit` (more than 12 alternatives) or `verification-required`. `advisory-assessment-incomplete` exits `2`.

### Verify read access

Use `tromba doctor . --feeds --json` with `TROMBA_NUGET_PROBE` containing a known package ID per configured feed in the same comma-separated order, and `TROMBA_NPM_PROBE` containing a known npm package name. This reads package metadata and does not print feed URLs or tokens. Each feed reports `read-confirmed`, a warning when no probe package is set, or a reason code such as `feed-not-configured`, `token-not-configured`, `authentication-failed`, `access-denied`, `unconfirmed-absence` or `timeout` with its own next step. Doctor always probes the configured advisory and registry endpoints and checks for a newer release; only `--feeds` contacts the feeds.

### Optional isolated restore experiment

In a disposable trusted CI checkout with committed locks, configure an empty package cache and restrict outbound package traffic to the approved sources. Supply private-only NuGet and npm configuration through the job. Inspect npm lockfile tarball hosts and NuGet package source mapping before running. Never run this experiment against untrusted build logic with privileged credentials.

~~~powershell
$env:NUGET_PACKAGES = Join-Path $env:AGENT_TEMPDIRECTORY ([guid]::NewGuid().ToString())
$env:npm_config_cache = Join-Path $env:AGENT_TEMPDIRECTORY ([guid]::NewGuid().ToString())
dotnet restore --locked-mode --no-http-cache --configfile $env:PRIVATE_NUGET_CONFIG
if ($LASTEXITCODE) { exit $LASTEXITCODE }
npm ci --ignore-scripts --no-audit --fund=false --userconfig $env:PRIVATE_NPM_CONFIG
if ($LASTEXITCODE) { exit $LASTEXITCODE }
~~~

Run each command in its corresponding project root. Compare a known approved lockfile with one referencing an unavailable version in separate clean jobs. Record the first failing package and confirm the original checkout and user configuration are unchanged. This optional experiment is independent of the read-only scanner.
