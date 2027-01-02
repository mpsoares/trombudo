# Configuration

## Config file

Run `tromba init .` to create a commented `.tromba/config.yaml`. It leaves existing companion files alone. No file is required. Scans read project settings without creating them.

| File | Purpose | Custom selection |
| --- | --- | --- |
| [`config.yaml`](../schemas/config.v1.schema.json) | Scan settings, policy, integrations and file paths | `--config <file>` |
| [`licenses.yaml`](../schemas/licenses.v1.schema.json) | Reviewed license tiers and overrides | `licenses.overrides_file` |
| [`suppressions.yaml`](../schemas/suppressions.v1.schema.json) | Native exceptions and separate `trivy.suppressions` | `suppressions_file` |
| [`baseline.json`](#baselines) | Full pre-existing assessment for comparison | `--baseline <file>` or `baseline` |

Tromba walks from the scan target (or its containing directory) up to and including the Git root. The **nearest .tromba directory** owns all four files, even when only one exists. There is no inheritance from another directory. A custom `--config` replaces discovery. Conventional siblings are considered only inside a `.tromba` directory. For a config elsewhere, name companion files explicitly. Relative paths in YAML resolve from the config directory, including `local:` sources, `cache_dir` and `reachability.symbols`. Exclusion patterns remain relative to the scan target. A `tromba.yaml` or `.tromba.yaml` found during the walk is an error: move it to `.tromba/config.yaml` (and its suppressions to `.tromba/suppressions.yaml`), or pass `--no-config`.

CLI flags take precedence over YAML and conventional names. Exclusion lists are combined. Missing optional files are ignored. Invalid files or missing explicitly selected inputs produce diagnostics. Catalog and suppression paths must stay under the configuration directory without traversing links. For example, to replace all three default companion names, use this in `config.yaml`.

~~~yaml
licenses:
  overrides_file: reviewed-licenses.yaml
suppressions_file: exceptions.yaml
baseline: previous.json
~~~

For a scan without project settings, pass `--no-config`. To skip just the baseline, use `--no-baseline`. To skip the catalog and inline overrides, use `--no-license-overrides`. Review policy, catalogs and exceptions in Git. A comparison snapshot may include local paths and project details. Decide separately whether to store it in Git or as a restricted CI artifact.

### YAML subset

Tromba validates the file strictly and reports errors with line numbers. Supported: block and flow maps / sequences, quoted and plain scalars, comments. Rejected: anchors, aliases, tags, block scalars (`|`, `>`), multiple documents, tab indentation. Booleans and numbers must be unquoted. An invalid config is a usage error (exit 2, no report).

### Keys

| Key | Type | CLI equivalent |
| --- | --- | --- |
| `ecosystem` | `all` \| `nuget` \| `npm` | `--ecosystem` |
| `sources` | list: `osv`, `ghsa`, `local:<path>` | `--source` |
| `enrich` | list: `none`, `kev`, `epss`, `all` | `--enrich` |
| `exclude_paths` | list of globs | `--exclude-path` |
| `exclude_packages` | list of `nuget:<glob>` / `npm:<glob>` | `--exclude-package` |
| `exclude_advisories` | list of advisory ids / aliases (permanent; prefer suppressions; not used with a portal) | `--exclude-advisory` |
| `allow_restore` | bool | `--allow-restore` |
| `timeout` | seconds (default 30); portal requests wait at least 30 unless the flag says less | `--timeout` |
| `cache_dir` | path | `--cache-dir` |
| `cache_ttl` | duration, e.g. `6h`, `30m` | `--cache-ttl` |
| `baseline` | path to a JSON report | `--baseline` |
| `filters.min_severity` | `low` \| `medium` \| `high` \| `critical` | `--min-severity` |
| `filters.prod_only`, `exclude_test_projects`, `quick_wins_only`, `direct_only`, `exclude_optional`, `fixable_only`, `unfixable_only`, `kev_only` | bool | same-named flags |
| `filters.min_epss` | 0.0–1.0 | `--min-epss` |
| `filters.group_by` | `finding` \| `package` \| `project` | `--group-by` |
| `filters.sort` | `cvss` \| `severity` \| `package` \| `count` \| `epss` \| `reachability` | `--sort` |
| `policy.fail_on` | `low` \| `medium` \| `high` \| `critical` \| `none` | `--fail-on` |
| `policy.fail_on_unknown`, `fail_on_fixable_only`, `fail_on_kev`, `ignore_dev_in_policy`, `fail_on_unassessed`, `filter_affects_policy`, `fail_on_new_only` | bool | same-named flags |
| [`policy.fail_on_epss`](#fail-on-epss) | 0–1, `0` disables the gate | `--fail-on-epss` |
| `policy.min_coverage` | 0–100 | `--min-coverage` |
| `suppressions` | list, see below | — |
| `licenses` | map, see below | `--licenses`, `--fail-on-license`, `--deny-license`, `--allow-license` |
| `reachability` | `enabled`, `symbols`, `hide_unreachable`, `ignore_unreachable_in_policy` | see [reachability.md](reachability.md) |
| `health` | `checks`, `abandoned_after_days`, `fail_on` | see [package-health.md](package-health.md) |
| `integrations.trivy` | `required`, `suppressions` (never enables execution or sets binary paths) | `--trivy` (opt-in only) |

Filters change what is displayed. They affect the policy only with `filter_affects_policy` / `--filter-affects-policy`.

## Fail on EPSS

[FIRST’s Exploit Prediction Scoring System (EPSS)](https://www.first.org/epss/) estimates the probability that a published CVE will be exploited in the wild over the next 30 days. The estimate applies to the CVE globally. It does not predict whether your particular deployment will be attacked.

In the TUI’s **Fail on EPSS (0-1)** field, enter `0.10` for **10%**. The CLI and YAML use the same decimal scale. Tromba compares the **probability score** to the threshold. The EPSS percentile ranks the CVE against other CVEs and plays no role in this gate.

| Value | When the EPSS gate blocks a finding |
| --- | --- |
| `0` (default) | Never. The gate is disabled. |
| `0.01` | At least 1% |
| `0.10` | At least 10% |
| `0.50` | At least 50% |
| `1` | Only at 100% |

A positive threshold automatically enables EPSS enrichment. A finding without an EPSS score cannot trigger this gate. Other policy rules still apply.

### Combining severity, KEV and EPSS

CVSS measures severity. CISA’s Known Exploited Vulnerabilities (KEV) catalog identifies vulnerabilities with evidence of exploitation. EPSS estimates future exploitation likelihood. To combine all three signals, add these settings to `.tromba/config.yaml` or merge them into your existing policy.

~~~yaml
sources: [osv]
enrich: [kev, epss]
policy:
  fail_on: high
  fail_on_kev: true
  fail_on_epss: 0.10
~~~

Equivalent CLI command with the default configuration

~~~sh
tromba scan . --no-tui --source osv --enrich all --fail-on high --fail-on-kev --fail-on-epss 0.10
~~~

Any one of the three gates can trigger exit code `1` for a finding in policy scope. For example, assuming no other rules apply, the policy above produces these results.

| Severity | In KEV | EPSS | Result |
| --- | --- | --- | --- |
| Critical | No | 0.3% | Block on severity |
| Medium | Yes | 2% | Block on KEV |
| Medium | No | 10% | Block on EPSS, including an exact match |
| Medium | No | 9% | Pass |

The 10% threshold is an example. Before enforcing it in CI, run `tromba scan . --no-tui --sort epss` to review the scores in your backlog. Use `--min-epss 0.10` to filter the displayed findings. That filter affects policy only with `--filter-affects-policy`.

## Suppressions

Put time-bounded exceptions in `.tromba/suppressions.yaml`. The main config rejects inline exceptions. The TUI saves native rules to the selected suppression file, creating it on the first save.

```yaml
suppressions:
  - id: CVE-2026-0000              # advisory id or any alias, case-insensitive
    package: nuget:Example.Package # optional: <name> or <ecosystem>:<name>
    kind: mitigated                # optional: risk-accepted (default) | mitigated | not-affected | false-positive
    reason: "Mitigated by WAF; upgrade tracked in SEC-123"
    author: "team@example.com"
    expires: "2027-01-12"          # YYYY-MM-DD, active through that day (UTC)
```

`kind` controls how the suppression is exported in VEX ([the full table](output-formats.md#sbom-and-vex)). In CycloneDX: `risk-accepted` (default) emits `in_triage` with `response: ["will_not_fix"]`; `mitigated` emits `not_affected` (`protected_by_mitigating_control`, `response: ["workaround_available"]`); `not-affected` emits `not_affected` (`code_not_reachable`); `false-positive` emits `false_positive`.

With a portal, a rule here is only a request. The finding still fails the build and stays open in the portal until an auditor approves the rule there. See [the portal decides which findings may be ignored](#the-portal-decides-which-findings-may-be-ignored).

After `expires`, the finding reappears and the suppression is reported as expired with a warning. Suppressions can also be added from the interactive UI (detail view, `s`); the file is edited in place with comments preserved.

### Reviewing suppressions

Run `tromba scan . --format suppressions-html --output suppressions.html` to review every configured rule. Add `--html-interactive` to filter by author, decision, status, scope and expiration. An omitted `author` appears as **Not recorded**. The report displays the configured author without verifying identity. Rules with no package restriction are marked as broad.

A finding goes to the first matching unexpired rule in configuration order. Another matching rule may therefore appear unmatched. Check exclusions, scan coverage and preceding rules before removing an unmatched rule. See [HTML reports](output-formats.md#html-reports) for examples.

## Baselines

To create a local reference after initialization, run `tromba scan . --no-baseline --report-scope full --format json --output .tromba/baseline.json`. Review the assessment before replacing a trusted snapshot. Subsequent scans compare automatically when the absolute target and project coverage match. A scope mismatch skips comparison with a warning and becomes an error for new-only gating. A malformed or incomplete snapshot stops the scan. Comparison alone never enables new-only gating.

For CI, supply a trusted target-branch artifact through `--baseline`. A snapshot from the proposed changes could already contain a new vulnerability. An explicit selection supports different checkout paths. `tromba org` uses its own per-repository history. `feeds requests` requires an explicit pre-build baseline for before/after evidence.

For example, to manage the snapshot outside the conventional directory:

```
tromba scan . --report-scope full --format json --output base.json
```

```
tromba scan . --baseline base.json --fail-on-new-only
```

- A baseline must have `assessmentStatus: complete` and contain the full view. Tromba rejects filtered and split views even when a filter leaves every finding visible. Older complete reports remain readable unless their metadata or counts identify a restricted view. See [report scope](output-formats.md#report-scope).
- Findings are matched by ecosystem + package + version + project, and the same advisory: the advisory id or any of its aliases overlap, so switching `--source` or an upstream primary-id change does not churn new/resolved. Reports classify each finding as new or existing and list resolved ones.
- When an assessment fails, advisory matching is partial, or a project/finding from the baseline was not reassessed or was excluded from scope, missing baseline findings are counted as `unconfirmed` (with `unconfirmedReason`) rather than `resolved`. Newly suppressed baseline findings are counted separately under `suppressed`. Organization runs preserve `last-complete-report.json` separately (migrating an existing complete `report.json` before overwriting) so failed or partial runs do not poison subsequent baselines.
- `--fail-on-new-only` applies every policy gate only to new findings. Existing findings that entered CISA KEV since the baseline are flagged as newly KEV.
- Typical CI use: publish `tromba.json` from main builds, download it in PR builds as the baseline.

## Licenses

License data never needs the network: npm lockfile `license` fields and the local NuGet `.nuspec` of each restored package (`<license>` expression / file, or a well-known `<licenseUrl>`).

```
tromba scan . --licenses
```

```yaml
licenses:
  enabled: true
  fail_on: [strong-copyleft, unknown]          # tiers: permissive, weak-copyleft, strong-copyleft, proprietary, unknown
  deny_licenses: [AGPL-3.0-only, SSPL-1.0]     # always a violation
  allow_licenses: [LGPL-2.1-only, "GPL-2.0-only WITH Classpath-exception-2.0"]  # exempt from fail_on tiers
  tiers:
    MPL-2.0: permissive                        # override the built-in tier of an SPDX id
  allow:                                       # per-package exceptions
    - package: "npm:some-tool"
      reason: "build-time only, SEC-123"
      author: "team@example.com"
      expires: "2027-06-30"                    # optional; expired exceptions warn and exempt nothing
```

Evaluation, per SPDX leaf: `deny_licenses` > `allow_licenses` > `fail_on` tier. An `OR` expression complies when any branch complies, `AND` only when all do. Ids are case-insensitive and canonicalised (`X+` = `X-or-later`, deprecated bare `GPL-2.0` = `GPL-2.0-only`); an exact `id WITH exception` entry beats a plain id entry.

For an allow-list-only policy use `fail_on: [permissive, weak-copyleft, strong-copyleft, proprietary, unknown]` with `allow_licenses`. Existing policies that list all four original tiers also gate `proprietary`.

Use `licenses.overrides` or `licenses.overrides_file` to supply missing metadata. Glob patterns are supported for these rules. `licenses.allow` requires exact package names. See [curating missing licenses](licenses.md#curating-missing-licenses) for matching, conflict handling and review dates.

Violations show the rule (`deny-license`, `fail-on-tier`, or `deny-package` for a package denied in the portal), the matched license and the reason in every human format, as SARIF rules `tromba/license/*`, and as CycloneDX properties `tromba:license-tier` / `tromba:license-policy`.

## Auditing recorded decisions

`tromba audit [target]` lists every risk decision recorded in `.tromba/`: license overrides, `licenses.allow` exceptions, custom `licenses.tiers`, suppressions and Trivy suppressions. Each entry shows its author, reason, reference, `review_by` and `expires` dates, source file and how many package versions it covers in the current inventory. It runs offline and makes no advisory or registry lookups.

```
tromba audit .                                  # everything (same as --all)
tromba audit . --licenses                       # overrides, exceptions, tiers
tromba audit . --suppressions --format html --output decisions.html
tromba audit . --fail-on-expired                # CI: exit 1 on expired or past-review entries
```

| Flag | Meaning |
| --- | --- |
| `expired` | `expires` has passed; the rule no longer applies |
| `review-overdue` | `review_by` has passed |
| `expiring-soon` | `expires` within 30 days |
| `undated` | no `expires` and no `review_by` |
| `no-author` | no `author` recorded |
| `stale` | covers no package in the current inventory; safe to delete |

The matches column shows breadth: a glob override such as `nuget:Vendor.*` lists how many package versions it covers. Tiers count packages whose curated license uses that id. Suppressions without a `package`, and Trivy suppressions, need advisory data, so their matches show as `not checked`; `tromba scan --format suppressions-html` reports those as applied or unmatched. When no inventory is found or coverage is partial (for example unrestored projects), match counts and stale flags are not reliable; the report says so. Formats: `table` (default), `markdown`, `html`, `json`.

## Disk cache

The CLI and the interactive UI use one per-user cache by default, shared by every repository you scan: a package version looked up in one repository is a cache hit in the next. Cache keys hold only the source, ecosystem, package name and version, never the repository path or config.

| Setting | Effect |
| --- | --- |
| `--cache-dir <path>` / `TROMBA_CACHE_DIR` / config `cache_dir` | use that directory instead of the per-user default (precedence in that order) |
| `--no-cache` / `TROMBA_NO_CACHE=1` | disable unconditionally |
| `--cache-ttl <duration>` / config `cache_ttl` | entry lifetime (default `6h`) |
| `tromba cache info` / `tromba cache clean [--expired-only]` | inspect / clear (`--cache-dir` or the per-user default) |

Per-user default: `%LOCALAPPDATA%\tromba\cache` on Windows, `$XDG_CACHE_HOME/tromba/cache` or `~/.cache/tromba/cache` on Linux. A cache directory inside the scanned target is refused; when the per-user default lies inside the target, the scan runs uncached. A relative config `cache_dir` resolves against the config file, so it gives that repository its own cache; leave it unset to share. The portal policy is cached only outside the repository: with a config `cache_dir` it stays in the per-user cache, and a cache directory anywhere in the checkout does not hold it. Its lifetime is 6 hours unless `--cache-ttl` says otherwise. Concurrent scans can share the directory: writes are atomic and unreadable entries count as misses.

Cached: advisory lookups and records per source, the KEV catalog, EPSS scores, registry metadata for health checks. Never cached: `local:` sources, credentials or request headers, failed or partial responses. The cache prunes itself (expired entries; oldest entries above 100 MiB or 10,000 files), at most once a day.

## Environment variables

| Variable | Use |
| --- | --- |
| `GITHUB_TOKEN` | optional token for `--source ghsa` (higher rate limits); sent only to the GitHub API origin |
| `TROMBA_CACHE_DIR` | use this cache directory instead of the per-user default |
| `TROMBA_NO_CACHE` | `1` disables caching |
| `TROMBA_ADO_TOKEN` | Azure DevOps PAT for `tromba ado pr-comment` (wins over `SYSTEM_ACCESSTOKEN`) |
| `SYSTEM_ACCESSTOKEN` | Azure Pipelines job token for `tromba ado pr-comment` |
| `TROMBA_NUGET_FEED` | one or two comma-separated Azure Artifacts NuGet v3 index URLs for [private feed checks](azure-devops.md#check-approved-versions-before-restore) |
| `TROMBA_NPM_FEED` | one Azure Artifacts npm registry URL for private feed checks |
| `TROMBA_NUGET_TOKEN` / `TROMBA_NPM_TOKEN` | Packaging Read PAT for each ecosystem's feeds; never printed |
| `TROMBA_NUGET_PROBE` / `TROMBA_NPM_PROBE` | known package names for `tromba doctor --feeds`, one per NuGet feed in the same comma order |
| `NO_COLOR` | disable colored terminal output (same as `--no-color`) |

## Tromba Portal

Set `TROMBA_PORTAL_URL` and supply `TROMBA_API_KEY` through your CI secret store. For routine scans, create the project in **Admin > Projects** first and use a key scoped to that project.

```sh
tromba doctor . --portal-project shop-api
tromba scan . --portal-project shop-api --portal-strict
```

| Option | Environment variable | Purpose |
| --- | --- | --- |
| `--portal-url <url>` | `TROMBA_PORTAL_URL` | Enable policy sync and scan upload. Without a URL, the portal options have no effect. |
| `--api-key <key>` | `TROMBA_API_KEY` | Authenticate with the portal. Prefer the environment variable to keep the key out of shell history. |
| `--portal-project <slug>` | `TROMBA_PORTAL_PROJECT` | Select the project. Set this explicitly for a subdirectory scan. |
| `--portal-branch <name>` | `TROMBA_PORTAL_BRANCH` | Override the branch inferred from CI or Git. |
| `--portal-default-branch <name>` | `TROMBA_PORTAL_DEFAULT_BRANCH` | Override the default branch inferred from CI or Git, which otherwise falls back to `main`. |
| `--portal-strict` | `TROMBA_PORTAL_STRICT` | Exit 2 if policy sync, the package check or upload fails. |
| `--portal-create-project` | `TROMBA_PORTAL_CREATE_PROJECT` | Allow a global API key to create a missing project during upload. |

The slug comes from the first non-empty value in this order.

1. `--portal-project`, then `TROMBA_PORTAL_PROJECT`.
2. `GITHUB_REPOSITORY`, then `CI_PROJECT_PATH`.
3. The project name, taken from `BUILD_REPOSITORY_NAME`, `CI_PROJECT_NAME`, the repository part of `GITHUB_REPOSITORY`, the repository root directory name (when inside a Git work tree; otherwise the target directory name), or finally `default-project`.

The CLI lowercases the slug and converts spaces and path separators to hyphens. Check the source in the warning if the selected slug is unexpected. When uploading to Tromba Portal, the CLI sends `scanRoot` (the scan target relative to the Git root, `""` at the root), `components[]` (one entry per manifest with `.sln`/`.slnx` membership, npm `workspaceRoot`, and suggested classification: `test` for MSBuild `IsTestProject`, test framework references, or test/e2e path patterns; `dev-only` for benchmark/sample/example/tools/eng paths or `devDependencies`-only `package.json`; otherwise `production`), and per-component occurrences on each package (`packages[].components[]`). Subdirectory scans update only components under `scanRoot` on component-aware portals.

Each upload also says whether the scan was `complete`, `partial` or `failed`. After a partial or failed scan, for example when an advisory source is unreachable, the portal keeps the findings that the scan did not report open and marks them unconfirmed. The next complete scan confirms or resolves them. Display filters such as `--min-severity` do not affect this: the upload always holds every active finding.

Exclusions do not close findings in the portal. `exclude_paths`, `exclude_packages`, `--ecosystem` and projects without a usable lockfile are reported as not checked, and the portal keeps their findings open. They still limit the local report and the exit code. To accept a risk, request a suppression in the portal.

When the project lookup returns `404`, the CLI fetches global policy for local evaluation, warns and skips upload. The scan keeps its local exit code. With `--portal-strict`, the CLI stops before scanning with exit code `2` and `PORTAL_PROJECT_NOT_FOUND`. The same warning or strict error applies if the project disappears before upload and the portal returns `404 project_not_found`.

### The portal decides which packages are allowed

With a portal, the CLI asks it once per scan whether each package may be used, and sends the license it detected.

* **Denied** fails the build, by license (`deny-license`) or by a decision on the package itself (`deny-package`).
* **Approved**, unknown and new packages build. stderr shows how many wait for review: `portal: licenses checked for 120 packages: 1 denied, 7 waiting for review`.
* The answer replaces the repository's license settings: `fail_on`, `deny_licenses`, `allow_licenses`, `allow`, `overrides` and the matching options do not change the result. The CLI warns when any are set. Overrides still show in local reports, but the portal gets the detected license.
* An approved suppression in the portal still lifts a denial. The flag `--ignore-dev-in-policy` (or `--prod-only` with `--filter-affects-policy`) still skips dev-only packages; the same settings in the config file do not, and the CLI warns.
* Vulnerabilities are gated separately. Approving a package never hides one.

If the portal cannot be reached, the CLI warns that package decisions were not checked and uses the synced or cached license policy together with the local settings. With `--portal-strict` it exits 2 instead. If the portal refuses the package list or fails on it, the assessment is incomplete (`PORTAL_CHECK_REJECTED`) even without `--portal-strict`. With a portal too old for this check, the license policy decides without a warning.

### The portal decides which findings may be ignored

With a portal, only suppressions approved there hide a vulnerability from the build gate.

* A rule in `.tromba/suppressions.yaml` hides nothing until it is approved. Each scan that uploads, on any branch, sends it to the portal as a request. stderr names the rules that are not approved, and the suppression register lists them as **Not approved**. The next scan after the approval passes.
* `exclude_advisories` and `--exclude-advisory` are not used, and the CLI warns. Request a suppression instead.
* Scan scope (`exclude_paths`, `exclude_packages`, `--ecosystem`), gate thresholds such as `fail_on`, baselines and Trivy suppressions stay local, because the portal has no setting for them.

If the portal cannot be reached, the cached policy decides. Without a cached policy the repository's own rules apply, and the CLI warns when they hid a finding. With `--portal-strict` it exits 2 instead.

### Compare the repository with the portal (`tromba sync`)

```shell
tromba sync .          # what did the portal decide?
tromba sync . --push   # also request the rules it does not know
```

`tromba sync` shows, for each rule in `.tromba/suppressions.yaml` and each license exception with an expiry date, whether the portal **approved** or **rejected** it, whether it is **waiting** for an auditor, or **not requested** yet. It also:

* writes the portal's license rules, approved suppressions, package decisions and identified licenses to `.tromba/portal-policy.yaml`. The file is for reading: scans ask the portal and never use it, so editing it changes nothing. Commit it to follow decisions in pull requests, or ignore it. Do not commit it to a public repository, because it lists the vulnerabilities you accepted and why;
* refreshes the copy in the user cache that scans use when the portal cannot be reached.

`--push` sends the rules as requests from the current branch, without a scan. They count once an auditor approves them. Unlike a scan, it also requests rules that match no finding. While a request waits, a change to its rule does not reach the auditor. A rejected rule is sent again only after you change its reason or expiry date. License rules and overrides are set only in the portal.

It uses the same portal options and environment variables as a scan. It exits 0 whatever the portal decided, and 2 when it could not ask the portal; the file then stays as it was.

For a first upload with a **global key**, run `tromba scan . --portal-project shop-api --portal-create-project`. The CLI prints the project link on stderr when the portal confirms creation. An existing project accepts an authorized scan as usual. Remove the flag or unset the variable after onboarding. Both boolean environment variables accept `1`, `true`, `yes` or `on` (case-insensitive). Repository config cannot enable creation.

### Send an SBOM to a portal (`tromba sbom push`)

```shell
tromba sbom push sbom.json --portal-project vendor-app --product-version 4.2     # a file from any tool
tromba sbom push --generate . --portal-project vendor-app --product-version 4.2  # make a CycloneDX 1.6 SBOM and send it
```

This is for a software vendor whose customer runs a Tromba Portal. The customer gives you the portal address, the project name and a key that can only send SBOMs. Set the key as `TROMBA_API_KEY`.

* A file is sent as it is: CycloneDX 1.4 to 1.6 or SPDX 2.2, 2.3 or 3.0, as JSON.
* `--generate` covers NuGet and npm packages. No portal policy is read, no advisory source is asked, and the SBOM has no findings. If the inventory is incomplete, nothing is sent and the command says why.
* `--portal-project` (or `TROMBA_PORTAL_PROJECT`) is required. The branch and commit come from CI or Git, as for a scan; `--portal-branch` and `--commit-sha` override them. Only a protected branch replaces the project's inventory.
* Busy or unreachable portals are tried three times. Exit codes: `0` accepted, `2` anything else.

## Managed Trivy integration

Managed Trivy checks (`--trivy secrets,iac,containers`) are strictly opt-in from the command line or interactive UI. See [Tromba vs Trivy](trivy.md) for a capability comparison and adoption decision matrix. Install and pin Trivy (`>= 0.58.0`, tested with `0.77.0`) separately on `PATH` or pass an absolute path via `--trivy-path <abs-path>`. Tromba never auto-installs Trivy, never resolves a binary inside the scanned target, scrubs uncontrolled `TRIVY_*` variables (preserving `TRIVY_CACHE_DIR` and registry auth variables), and disables implicit `.trivyignore` / `trivy.yaml` files.

Run `tromba doctor --trivy [--trivy-path <abs-path>] [--json]` to verify binary resolution and version compatibility without running a scan, pulling images, or testing registry credentials.

```yaml
integrations:
  trivy:
    required: [secrets, iac]      # requires the caller to pass --trivy secrets,iac; never enables execution by itself
```

In `.tromba/suppressions.yaml`, add a separate top-level `trivy` section. Keep raw secret text out of every exception.

```yaml
trivy:
    suppressions:
      - category: iac             # secrets | iac | containers
        rule: DS-0002             # scanner rule or advisory ID
        target: Dockerfile        # repo-relative path (secrets/iac) or image reference (containers)
        resource: "Dockerfile"    # optional (iac only)
        kind: risk-accepted       # optional: risk-accepted (default) | mitigated | not-affected | false-positive
        reason: "Base image drops privileges in entrypoint; tracked in OPS-42"
        author: "team@example.com"
        expires: "2027-01-12"     # YYYY-MM-DD, active through that day (UTC)
```

- **Targets:** `--trivy secrets` and `--trivy iac` scan the target directory (honouring `exclude_paths` / `--exclude-path`). `--trivy containers` scans built images passed explicitly via repeatable `--image <ref>` (remote OCI source only, no silent Docker daemon fallback) or `--image-tar <path>` (local pre-push OCI archive). Source dependencies are never scanned via `trivy fs --scanners vuln`.
- **Policy & suppressions:** Managed findings respect `--fail-on`, `--fail-on-unknown`, and `--fail-on-new-only` (when baseline scopes are comparable). Native-only filters (`--prod-only`, `--fixable-only`, `--kev-only`, `--min-epss`, `--hide-unreachable`) never drop managed blockers. Native `suppressions` never suppress managed findings, and managed suppressions never excuse scanner failures (missing binary, timeout, overflow, inaccessible image, or malformed output always exits `2`).
- **Baselines:** Managed findings compare only against complete full baselines that include comparable `(engine, category, target)` runs. `--fail-on-new-only` exits `2` immediately if a required managed category or image is missing from the baseline (including legacy native-only baselines). Missing findings after failed runs or scope changes are counted as `unconfirmed`, never `resolved`.
- **Redaction:** Secret findings record only detector rule ID, category, severity, relative path, and line range — matched secret material, code snippets, raw descriptions, and stderr are never stored or rendered.
- **Unsupported combinations:** `--split-by` is rejected with `--trivy`. `tromba org` supports filesystem categories (`secrets`, `iac`) and rejects container image flags (`containers`, `--image`, `--image-tar`).

## Missing restore output

A `.csproj` without `obj/project.assets.json` or `packages.lock.json` is reported as unassessed. Either restore before scanning, commit `packages.lock.json` (`RestorePackagesWithLockFile`), or pass `--allow-restore` (config `allow_restore: true`) to let Tromba run `dotnet restore <project>` for those projects only (no shell, bounded by `--timeout`, failures isolated per project as `DOTNET_RESTORE_FAILED`). Tromba never runs npm, pnpm, yarn or node during a scan; npm-family projects need a committed lockfile.

## Preflight checks (`tromba doctor`)

Run `tromba doctor [target]` to validate a repository and environment without running a scan or mutating any files:

```
tromba doctor .
tromba doctor . --json
tromba doctor --trivy
```

The header shows `Mode: portal` when a scan with these settings would use the [Tromba Portal](#tromba-portal), even if the portal cannot be reached right now. The **portal** line then says what is wrong.

`tromba doctor` checks:

- **target** — path exists and is a directory or supported manifest.
- **config** — locates and validates `.tromba/config.yaml`, license override catalogs, local advisory paths, reachability symbol files, and warns on expired suppressions or license exceptions.
- **inventories** — read-only discovery and coverage summary (never runs `dotnet restore`), highlighting unassessed, unsupported, or failed manifests.
- **baseline** — validates baseline completeness, full scope, and managed comparability when `--baseline` or `baseline:` is configured.
- **cache** — verifies the cache directory is outside the target repository and inspects existing entries read-only.
- **environment** — reports which Tromba auth, proxy, and cache environment variables are set (never prints values) and warns when `ghsa` is configured without `GITHUB_TOKEN`.
- **trivy** — probes Trivy version compatibility (`>= 0.58.0`) when `--trivy`, `--trivy-path`, or `integrations.trivy.required` is set; otherwise checks `PATH` without spawning a subprocess.
- **toolchains** — checks `PATH` for `dotnet`, `npm`, `pnpm`, and `yarn` (no subprocesses).
- **network** — lightweight HTTPS reachability probes against only the configured advisory, enrichment, and registry endpoints (none when every source is `local:`). An unreachable endpoint or a timeout is a warning, so doctor still exits `0` on an offline machine; an HTTP error response is an error.
- **update** — compares the running version with the latest GitHub release and, when one is newer, prints the upgrade command for how tromba was installed (same as [`tromba update`](#checking-for-updates)). A failed check is a warning.
- **feeds** — only with `--feeds`: reads probe package metadata from each configured private feed and reports `read-confirmed` or a reason code. See [Verify read access](azure-devops.md#verify-read-access).

`--timeout <seconds>` (default `15`) bounds each network probe and the update check. `--network` is still accepted and changes nothing. Inventory discovery stops after 30 seconds with a warning, so a target that is not a repository root (such as a home folder) cannot stall doctor. Pass `--trivy` by itself (`tromba doctor --trivy [--trivy-path <abs-path>] [--json]`) for the focused Trivy compatibility report. Exit code is `0` when no check has status `error` (warnings and info exit `0`) and `2` on usage errors or any `error` check.

## Checking for updates

`tromba update` asks the GitHub API (`mpsoares/trombudo`) for the highest stable `cli-v<version>` release, compares it with the running version and prints the command that upgrades this installation. It never downloads or replaces anything. Only this command and `tromba doctor` check for updates; scans never do.

| Installed with | Detected from | Printed command |
| --- | --- | --- |
| Scoop | executable under `scoop\apps\tromba` | `scoop update tromba` |
| winget | executable under `WinGet\Packages\mpsoares.Tromba*` or `WinGet\Links` | `winget upgrade mpsoares.Tromba` |
| Homebrew | executable under `Cellar/tromba` | `brew upgrade tromba` |
| .NET tool (global, `--tool-path` or local) | assembly under `.store/tromba` or the NuGet package folder | `gh release download cli-v<version> -R mpsoares/trombudo` of the `.nupkg`, then `dotnet tool update` with the matching scope |
| container image | `TROMBA_CONTAINER=1`, set by the image | `docker pull ghcr.io/mpsoares/tromba:<version>` |
| single-file binary | anything else | `gh release download cli-v<version> -R mpsoares/trombudo` of the archive for this OS and architecture, extracted into the current executable's folder |

Exit codes: `0` up to date, `1` update available, `2` the check failed (offline, rate limited). `GITHUB_TOKEN`, when set, is sent to `api.github.com` only and raises the rate limit. `--timeout <seconds>` (default `30`) bounds the request.
