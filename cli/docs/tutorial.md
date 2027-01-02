# Tutorial: from first scan to a gated pipeline

This walkthrough takes one repository from a first scan to a CI gate that fails only on new problems, with a fix applied on the way. It uses the demo workspace in this repository so every output below is what you will see; swap in your own repository at any step.

Time: about fifteen minutes. You need the [.NET 10 SDK](https://dotnet.microsoft.com/download) (to restore the demo projects), `git`, and Tromba on `PATH` (see [Install](../README.md#install)).

## 0. Get the demo workspace

```
git clone https://github.com/mpsoares/tromba && cd tromba/site/demo/shop && dotnet restore src/Shop.Api && dotnet restore src/Shop.Worker && dotnet restore tests/Shop.Api.Tests
```

The workspace is a small shop: an ASP.NET API and a worker under Central Package Management (`Directory.Packages.props`), a test project, and an npm front end (`web/`, with a committed `package-lock.json`). Its dependencies are deliberately old.

Tromba never builds or runs your package manager: it reads what restore produced (`obj/project.assets.json`) and the committed lockfiles. That is why the restore comes first.

The commands below use Tromba's default advisory source, the live [OSV](https://osv.dev) API (no `--source` flag needed). If you want to run completely offline or reproduce the exact snapshot used in the screenshots, add `--source local:../advisories` to any scan or fix command.

Before your first scan (or whenever you hit missing coverage, config errors, or corporate proxy issues), run `tromba doctor` to check repository readiness without scanning or modifying files:

```
tromba doctor .
```

`tromba doctor` checks target manifests, restore coverage, `.tromba/config.yaml` validity and expired suppressions, baseline comparability, cache safety, environment variables (names only, never secret values), toolchains, optional Trivy availability, HTTPS reachability of the configured endpoints, and whether a newer tromba release is available (with the upgrade command for your install). Unreachable endpoints are warnings, so it also works offline. See [Preflight checks](configuration.md#preflight-checks-tromba-doctor) for full details.

## 1. First scan

```
tromba scan . --no-tui --view compact
```

![CLI table output](../site/assets/screens/cli-table.png)

Read it top to bottom:

- **Status**: `assessment=complete` means every project was read and every package checked. `policy=fail` because the default gate is `--fail-on high`.
- **Coverage**: projects discovered vs assessed. A restore that never ran shows up here as unassessed, never as "clean".
- **Findings**: one row per package version and advisory. `FIX` is the lowest version that clears the advisory, with the size of the jump. Transitive rows show the chain that pulled the package in.

The exit code is the contract for scripts and CI:

| Exit | Meaning |
| --- | --- |
| `0` | assessment complete, policy passed |
| `1` | assessment complete, policy failed |
| `2` | partial or failed assessment, or a usage error. Never treat it as a pass. |

Try a few views:

| Command | Shows |
| --- | --- |
| `tromba scan . --no-tui --group-by package` | one row per package with all its advisories |
| `tromba scan . --no-tui --prod-only --exclude-test-projects` | what ships to production |
| `tromba scan . --no-tui --fixable-only --min-severity high` | the quick wins |
| `tromba scan . --no-tui --view detailed --limit 3` | full advisory text for the top three |

## 2. Triage in the terminal UI

Run Tromba without `--no-tui` on a terminal:

```
tromba scan . --licenses
```

`tromba scan` opens the UI and runs immediately. Plain `tromba` starts with a compact setup screen. The quick inventory check samples up to 512 directory entries without parsing or restoring packages. The scan performs full discovery.

![Compact setup screen](../site/assets/screens/tui-config.png)

Use `Tab` to move from Target to Profile, then `←` and `→` to cycle profiles. Review the network, restore and filter settings before pressing `Enter`.

| Profile | Effect |
| --- | --- |
| Quick scan | Uses the current CLI and repository settings. A local advisory source can still involve network access if enrichment, registry checks or restore are enabled. |
| Production triage | Adds `--prod-only` and `--exclude-test-projects`. These affect policy only when `--filter-affects-policy` is enabled. |
| CI policy | Adds `--fail-on-unassessed` to the configured gates. |
| Licenses only | Runs the offline license audit of `tromba licenses`: no advisory, enrichment, health, reachability, Trivy or feed checks, even if the repository settings enable them. Results open on the Licenses tab. Export is disabled; use `tromba licenses --format ...` for license reports. |
| Custom | Press `Enter` on the profile to edit the full form. |

`F3` switches between compact and advanced configuration. From the results screen, `F3` opens the advanced form so you can change options and re-run; `c` returns to the last configuration screen and `r` re-runs with the current options. Options marked `(profile)` apply to scans only. Editing a checkbox overrides that profile default for the rest of the session. `Ctrl+S` or `F2` asks before saving form settings to the repository. In text fields use the arrow keys, Home, End, Delete or `Ctrl+U` to clear the field.

When you change targets, Tromba reloads the new repository's settings, including restore and cache location. Explicit form edits and CLI flags persist. Environment cache settings take precedence over the repository default.

During a scan, watch the current phase, progress counts, cache hits, retries and time since the last update. A lookup counts one package coordinate per source. The assessment status tells you whether the providers succeeded. Press `Esc` to request cancellation. For a linear workflow use `tromba scan . --no-tui --verbose` to send progress to stderr.

![Results explorer](../site/assets/screens/tui-results.png)

The explorer defaults to package groups sorted by CVSS. To investigate a failed gate, press `b` and select a row marked **BLOCK**. Press `Space`, choose **Dependency paths**, then return with `Esc`. Open **Preview fix** from the same menu to see the proposed manifest diff, manual steps or a reason the planner skipped the package.

The preview includes every active advisory and project for that package version, including findings hidden by display filters. It uses the fix planner's default minor-upgrade limit and runs no commands. Each proposed file change shows how many lines would be added (`+`) and removed (`-`). Press `v` inside the preview to show or hide the planned verification commands. Use [the fix workflow](#5-fix) to apply and verify a change.

In Findings, `*` after a fix version means the published version needs feed review. Check the finding details and Diagnostics (`5`) before upgrading. In the results list, `v` still cycles severity. For a plain display, pass `--no-color` or set `NO_COLOR=1`. The labels and diff markers remain visible.

| Key | Action |
| --- | --- |
| `↑` `↓` `PgUp` `PgDn` | move |
| `Enter` | open the detail view |
| `Space` | open actions for the selected row |
| `b` | clear display filters and toggle the scan's blocking findings. Coverage, license and health rules can also fail policy with zero blocking findings |
| `1` `2` `3` `4` `5` | Findings, Coverage, Licenses, Health and Diagnostics. Licenses and Health appear when enabled |
| `5` then `Enter` | inspect warnings, errors, coverage gaps, suppressed findings or provider evidence after dismissing a notification |
| `v` | cycle the minimum severity |
| `f` `d` `p` `t` `k` | fixable only, direct only, production only, hide test projects, KEV only |
| `g` / `s` | cycle grouping / sort order |
| `/` | search |
| `x` | reset all filters |
| `i` | inspect the policy verdict, blocking rules, exclusions and provider status |
| `y` | trace every dependency path introducing the selected package (tree or flat paths) |
| `e` or `Ctrl+S` | open export, then use `Tab` to choose current view or full assessment and `↑` or `↓` to select a format (including `html-interactive`) |
| `c` / `r` | back to configuration / re-run the scan |
| `?` or `F1` | all keys |

`Enter` opens the detail: CVSS vector, every location with its target framework and scope, remediation candidates per advisory, references and the limitations of what Tromba could conclude.

![Detail view](../site/assets/screens/tui-detail.png)

Press `y` (from either the results table or detail view) to inspect the full dependency tree introducing a transitive package — the same offline graph as `tromba why <package>`:

![Dependency path tree (why)](../site/assets/screens/tui-why.png)

`/` filters as you type across package names, advisory ids and aliases:

![Search](../site/assets/screens/tui-search.png)

With `--licenses`, tab `3` lists every package's license, classified into permissive, weak-copyleft, strong-copyleft, proprietary and unknown tiers (`l` cycles the tier filter; `o` curates a missing license straight into `.tromba/licenses.yaml`):

![Licenses tab](../site/assets/screens/tui-licenses.png)

### Suppress what you have accepted

Press `Space` and choose **Suppress advisory** or press `s` in the detail view. For groups with several advisories, choose the advisory first. Check how many findings and projects the rule affects across the entire assessment. Enter a reason, an optional author and an expiry date. Saving writes to the scanned repository's configuration and preserves its comments. Expired rules stop applying. With a [portal](configuration.md#the-portal-decides-which-findings-may-be-ignored), the rule hides nothing until it is approved there.

## 3. Commit a configuration

```
tromba init
```

This writes a commented `.tromba/config.yaml` at the target. Repository config is searched from the scan target upward to the repository root, and CLI flags override it, so the same file drives developers' machines, the UI and CI. A typical policy:

```yaml
sources: [osv]
enrich: [kev, epss]
exclude_paths: ["**/samples/**"]
policy:
  fail_on: high
  fail_on_kev: true
licenses:
  fail_on: [strong-copyleft, unknown]
```

Save exceptions separately in `.tromba/suppressions.yaml`.

```yaml
suppressions:
  - id: CVE-2023-28155
    package: npm:request
    kind: risk-accepted
    reason: "No fixed version; replacement tracked in SHOP-142"
    author: "platform-team@example.com"
    expires: "2027-03-31"
```

`kind` (`risk-accepted`, `mitigated`, `not-affected`, `false-positive`) controls how the suppression maps into CycloneDX VEX output. To curate packages with missing license metadata, run `tromba licenses . --suggest-overrides` or add reviewed `licenses.overrides` rules; see [license curation](licenses.md#curating-missing-licenses). Every key, suppressions, baselines, licenses, cache and environment variables: [configuration](configuration.md).

## 4. Gate CI

A repository with a backlog cannot turn on a strict gate on day one. Baselines make that possible: record today's findings on the main branch, then fail pull requests only on what they introduce.

On the main branch (scheduled or on every merge), save the report as the baseline:

```
tromba scan . --no-tui --report-scope full --format json --output tromba-baseline.json
```

On pull requests, compare against it, gate only on new findings, and produce the PR comment and SARIF from the same scan:

```
tromba scan . --no-tui --baseline tromba-baseline.json --fail-on-new-only --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md
```

Here is the [PR comment](../site/samples/pr-comment.md) for a branch of the demo that upgrades `lodash` and `express`: it lists what the branch resolves and the findings its new `express` version brings in, which would fail `--fail-on-new-only`. Rendered: [sample PR comment](https://mpsoares.github.io/tromba/docs/pr-comment.html).

Wire it into your pipeline:

- **GitHub Actions**: workflow with SARIF upload and job summary in the [README](../README.md#github-actions).
- **Azure DevOps**: the [steps template](azure-devops.md) installs, restores, caches, scans, publishes SARIF, keeps one PR comment thread up to date and optionally sets a PR status.

Add exploit intelligence to the gate when you are ready: `--enrich all --fail-on-kev` fails on anything in the CISA Known Exploited Vulnerabilities catalog regardless of severity, and `--sort epss` orders the backlog by exploit likelihood. To also block findings with at least a 10% probability of exploitation in the next 30 days, add `--fail-on-epss 0.10`. See [Fail on EPSS](configuration.md#fail-on-epss) for the TUI field, YAML settings and examples.

## 5. Fix

`tromba fix` turns fixable findings into manifest edits and shows them as a diff. Nothing is written without `--apply` or `--verify`.

```
tromba fix .
```

![tromba fix dry run](../site/assets/screens/fix-dry-run.png)

In the demo it edits `Directory.Packages.props` (the projects use Central Package Management), adds central pins for vulnerable transitive NuGet packages, bumps direct npm dependencies and adds `overrides` for transitive ones. Major upgrades are skipped by default (`--max-upgrade minor`), and packages with no published fix are listed for manual follow-up. The `note:` lines explain why the test project gets no pins of its own: it reaches those packages only through its `ProjectReference` to `Shop.Api`, which the plan fixes, so the pin flows to it (it is still restored and re-scanned by `--verify`).

When the plan looks right:

```
tromba fix . --verify
```

`--verify` applies the edits, restores and builds (or refreshes the npm lockfile), re-scans, and rolls everything back if any step fails, if the re-scan is incomplete, if any fixed package version is still resolved anywhere in the repository, or if an upgraded replacement version still has advisories. Details: [tromba fix](fix.md).

## 6. Reports for teams and auditors

Generate offline, self-contained HTML reports for engineering teams and compliance reviewers from the same scan. All HTML reports are script-free by default; add `--html-interactive` for offline search, combined filters, sortable headings and clickable summary cards:

```
tromba scan . --no-tui --licenses --html-interactive \
  --format html --output findings.html \
  --emit suppressions-html=suppressions.html \
  --emit cyclonedx-json=sbom.cdx.json
```

![Interactive HTML remediation plan](../site/assets/screens/html-report.png)

The **suppression register** (`--format suppressions-html`) audits every configured suppression rule across the whole scan — separating applied, due-soon, expired and unmatched rules with affected locations, reasons, authors and expiry dates:

![Interactive HTML suppression register](../site/assets/screens/suppressions-html.png)

For third-party license audits and shipping attribution files, run the dedicated `tromba licenses` command (no vulnerability scan required):

```
tromba licenses . --prod-only --format html --html-interactive --output licenses.html \
  --emit csv=licenses.csv --emit notices=THIRD-PARTY-NOTICES.txt
```

![Interactive HTML license compliance report](../site/assets/screens/licenses-html.png)

Details on all ten scan formats and interactive HTML: [output formats](output-formats.md). Full license audit, curation and `THIRD-PARTY-NOTICES` guide: [tromba licenses](licenses.md).

## 7. Optional: managed Trivy checks (secrets, IaC, containers)

If you have Trivy (`>= 0.58.0`) installed separately on `PATH` (or via `--trivy-path <abs-path>`), first verify readiness without running a scan:

```
tromba doctor --trivy
```

Then opt in per run to include secret detection, Dockerfile/Kubernetes/Helm IaC misconfigurations, or built container images alongside native NuGet/npm findings in the same policy gate and reports:

```
tromba scan . --no-tui --trivy secrets,iac --format html --html-interactive --output findings.html --emit sarif=findings.sarif
tromba scan . --no-tui --trivy containers --image-tar app.tar --format json --output container-report.json
```

Secret values and raw code snippets are stripped at the adapter boundary and never written to reports or errors. Configure required categories under `integrations.trivy` in `.tromba/config.yaml` and time-bounded managed suppressions under `trivy.suppressions` in `.tromba/suppressions.yaml`; see [Managed Trivy integration](configuration.md#managed-trivy-integration) and the [Tromba vs Trivy comparison](trivy.md).

## 8. Optional: check approved versions on a private feed

If CI restores only from an Azure Artifacts feed that holds approved versions, check the resolved graph against that feed before pushing. The demo workspace cannot exercise this step because it needs a real feed; replace `ORG`, `PROJECT` and `FEED` with yours and supply the read tokens from a secret manager, never on the command line:

```powershell
$env:TROMBA_NUGET_FEED = 'https://pkgs.dev.azure.com/ORG/PROJECT/_packaging/FEED/nuget/v3/index.json'
$env:TROMBA_NPM_FEED   = 'https://pkgs.dev.azure.com/ORG/PROJECT/_packaging/FEED/npm/registry/'
# TROMBA_NUGET_TOKEN and TROMBA_NPM_TOKEN: Packaging Read PATs from your secret store
$env:TROMBA_NUGET_PROBE = 'Newtonsoft.Json'; $env:TROMBA_NPM_PROBE = 'react'
tromba doctor . --feeds
tromba feeds check .
```

`doctor --feeds` confirms each feed is readable with the given probe packages. `feeds check` lists every resolved version as `available`, `missing` or `unknown` and exits `0`, `1` or `2`. Then fold it into the steps you already have:

```
tromba scan . --no-tui --check-feeds --format html --html-interactive --output report.html --emit feeds-csv=feeds.csv
tromba fix . --check-feeds
tromba feeds requests . --include-fixes --source osv > approval-requests.md
tromba feeds check . --since ../base-checkout
```

The scan fails on a missing version even when it has no CVE. `fix --check-feeds` only proposes versions the feed already has. `feeds requests` drafts a Markdown approval list without submitting anything. For exact transitive requirements, [capture a scan before fixing and generate the request after a local build](azure-devops.md#generate-a-feed-request-after-a-local-build). `--since` checks only dependencies that changed against another checkout. Use a probe package that exists on each feed; the names above are examples. Statuses, reason codes and pipeline setup are in [Check approved versions before restore](azure-devops.md#check-approved-versions-before-restore).

## 9. Go further

| Want | Use | Guide |
| --- | --- | --- |
| Trace every dependency path introducing a package (offline) | `tromba why form-data .` | [Command line](https://mpsoares.github.io/tromba/docs/cli.html#tromba-why) |
| Third-party license audit, curation and `THIRD-PARTY-NOTICES` | `tromba licenses . --format html --html-interactive --emit notices=THIRD-PARTY-NOTICES.txt` | [tromba licenses](licenses.md) |
| Know whether vulnerable code is actually called | `dotnet build` then `--reachability --sort reachability` | [reachability](reachability.md) |
| Catch malicious, deprecated or abandoned packages | `--health all --fail-on-health malicious,deprecated` | [package health](package-health.md) |
| Fail on copyleft, proprietary or unknown licenses | `--fail-on-license strong-copyleft,unknown` | [configuration](configuration.md#licenses) |
| Interactive remediation plan or suppression register | `--html-interactive --format html --emit suppressions-html=suppressions.html` | [output formats](output-formats.md#html-reports) |
| Every repository on one dashboard, with trends | `tromba org <folder-of-checkouts> --output-dir org-report` | [org](org.md) |
| Check repo, config, coverage, cache, toolchains & endpoints | `tromba doctor .` (add `--json`) | [configuration](configuration.md#preflight-checks-tromba-doctor) |
| Managed Trivy checks (secrets, IaC, built images) | `tromba doctor --trivy` then `tromba scan . --no-tui --trivy secrets,iac` | [configuration](configuration.md#managed-trivy-integration) |
| Confirm resolved versions exist on a private Azure Artifacts feed | `tromba feeds check .` or `--check-feeds` | [Azure DevOps](azure-devops.md#check-approved-versions-before-restore) |
| CycloneDX or SPDX SBOM with component hashes, and a separate VEX | `--reachability --sbom-clean --format cyclonedx-json --output sbom.cdx.json --emit openvex=vex.openvex.json` | [output formats](output-formats.md#sbom-and-vex) |

Real outputs of all of these for the demo workspace are on the [samples page](https://mpsoares.github.io/tromba/docs/samples.html).
