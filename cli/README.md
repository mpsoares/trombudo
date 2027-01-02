<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mpsoares/tromba/main/assets/brand/tromba-logo-dark.svg">
    <img src="https://raw.githubusercontent.com/mpsoares/tromba/main/assets/brand/tromba-logo.png" alt="Tromba" height="64">
  </picture>
</h1>

**Website, tutorial and docs: <https://mpsoares.github.io/tromba>**

[![Latest release](https://img.shields.io/github/v/release/mpsoares/tromba?sort=semver)](https://github.com/mpsoares/tromba/releases/latest)

Dependency vulnerability scanner for **NuGet** and **npm** (incl. pnpm and Yarn) on Windows and Linux. Use it as a CLI gate in CI or as an interactive terminal UI for triage.

- Reads committed lockfiles and restore outputs only: no build, no package-manager execution, nothing written into the repository.
- Advisories from [OSV](https://osv.dev) (default), GitHub Advisory Database, or local OSV files (fully offline).
- Optional CISA KEV and FIRST EPSS enrichment, license policy, package-health signals, static reachability.
- 14 report formats: `table`, `json`, `markdown`, `action-md`, `pr-comment`, `html`, `suppressions-html`, `sarif`, `csv`, `cyclonedx-json`, `spdx-json`, `spdx3-json`, `cdx-vex`, `openvex`.
- Baselines (gate only on new findings), time-bounded suppressions, repository config file.
- `tromba fix` plans and applies version upgrades; `tromba why` traces every dependency path introducing a package; `tromba licenses` builds third-party license compliance reports and `THIRD-PARTY-NOTICES` files; `tromba org` scans many repositories into one dashboard.

## Install

CLI releases are published from this repository under `cli-v<version>` tags: <https://github.com/mpsoares/trombudo/releases>. Pin an exact `cli-v<version>` tag in CI. Every release ships native (NativeAOT) binaries (no .NET install needed, ~15 MB, millisecond startup), a .NET tool package, an SBOM, checksums and build-provenance attestations.

| Asset | Platform |
| --- | --- |
| `tromba-<version>-win-x64.zip`, `tromba-<version>-win-arm64.zip` | Windows |
| `tromba-<version>-linux-x64.tar.gz`, `tromba-<version>-linux-arm64.tar.gz` | Linux, glibc 2.27+ (needs OpenSSL, like any .NET app) |
| `Tromba.<version>.nupkg` | .NET tool (needs the .NET 10 runtime) |
| `SHA256SUMS` | checksums for all of the above, by asset name: `sha256sum -c --ignore-missing SHA256SUMS` in the download folder |

`tromba update` checks <https://github.com/mpsoares/trombudo/releases> for the highest stable `cli-v<version>` release and prints the upgrade command for however you installed it.

**Single-file binary** (with the [GitHub CLI](https://cli.github.com), pinning a `cli-v<version>` tag, or download the archive from the releases page). Windows, cmd or PowerShell:

```
gh release download cli-v<version> -R mpsoares/trombudo -p "tromba-*-win-x64.zip" -O tromba.zip && tar -xf tromba.zip && tromba --version
```

Put `tromba.exe` on `PATH`. Linux: `gh release download cli-v<version> -R mpsoares/trombudo -p "tromba-*-linux-x64.tar.gz" -O - | tar -xz && ./tromba --version`. Without `gh`: `https://github.com/mpsoares/trombudo/releases/download/cli-v<version>/tromba-<version>-<rid>.zip` (`.tar.gz` on Linux).

**.NET global tool** (install from the release asset; needs the .NET 10 runtime):

```
gh release download cli-v<version> -R mpsoares/trombudo -p "Tromba.*.nupkg" -D tromba-pkg && dotnet tool install -g Tromba --add-source tromba-pkg
```

**Verify a download** (build provenance, signed by the release workflow):

```
gh attestation verify tromba.zip --repo mpsoares/trombudo
```

**From source:** `dotnet publish src/Tromba.Cli -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o out` (needs the .NET 10 SDK). A container image (NativeAOT binary on chiseled Ubuntu, non-root, about 42 MB) can be built from `cli/Dockerfile`; see [docs/azure-devops.md](docs/azure-devops.md#container-image).

## Quick start

Tromba reads what restore and your package manager already produced:

| Ecosystem | Needs |
| --- | --- |
| NuGet (SDK-style `.csproj`) | `obj/project.assets.json` (run `dotnet restore`) or a committed `packages.lock.json` |
| NuGet (legacy) | `packages.config` |
| npm | `package.json` + `package-lock.json` / `npm-shrinkwrap.json` (lockfile v2/v3) |
| pnpm | `pnpm-lock.yaml` (lockfile 5.x, 6.x, 9.x) |
| Yarn | `yarn.lock` (classic v1 or Berry) + `package.json` |

```
dotnet restore && tromba scan .
```

- `tromba` with no command on a terminal opens the interactive UI (configuration screen first). `tromba scan` on a terminal opens the UI and runs immediately. Piped output, `--no-tui`, or any output flag (`--format`, `--output`, ...) gives plain CLI output.
- The target is a directory (recursive; skips `.git`, `node_modules`, `bin`, `obj`, `.vs`, `.idea`) or a single `*.csproj`, `package.json`, `packages.config`, `yarn.lock` or `pnpm-lock.yaml`. Default: current directory.
- Default gate: fail (exit 1) on any `high` or `critical` finding.

Write a commented starter config for the repository:

```
tromba init
```

## Common recipes

| Goal | Command |
| --- | --- |
| Plain CLI scan, high+ only, detailed view | `tromba scan . --no-tui --min-severity high --view detailed` |
| Add exploit intel, fail on known-exploited | `tromba scan . --enrich all --fail-on-kev` |
| Sort by exploit likelihood | `tromba scan . --sort epss` |
| Production dependencies only, skip test projects | `tromba scan . --prod-only --exclude-test-projects` |
| Only fixable findings, grouped by package | `tromba scan . --fixable-only --group-by package` |
| GitHub advisories in addition to OSV | `set GITHUB_TOKEN=<token>` then `tromba scan . --source osv,ghsa` |
| Fully offline | `tromba scan . --source local:C:\advisories` (OSV JSON file or directory) |
| Searchable findings and suppression register from one scan | `tromba scan . --html-interactive --format html --output findings.html --emit suppressions-html=suppressions.html` |
| [Review missing licenses](docs/licenses.md#curating-missing-licenses) | `tromba licenses . --suggest-overrides --output suggested-overrides.yaml` |
| [Audit recorded decisions](docs/configuration.md#auditing-recorded-decisions) (expired, undated, stale rules) | `tromba audit . --format html --output decisions.html` |
| Searchable license inventory | `tromba licenses . --format html --html-interactive --output licenses.html` |
| HTML remediation plan | `tromba scan . --format html --output tromba.html` |
| JSON + SARIF + PR comment from one scan | `tromba scan . --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md` |
| One work-item report per service | `tromba scan . --split-by service --output-dir reports` |
| SBOM + separate VEX | `tromba scan . --no-tui --reachability --sbom-clean --format cyclonedx-json --output sbom.cdx.json --emit openvex=vex.openvex.json` |
| Why is a package installed? (all dependency paths, offline) | `tromba why System.Text.Encodings.Web .` |
| Save a baseline, then gate only on new findings | `tromba scan . --report-scope full --format json --output base.json` then `tromba scan . --baseline base.json --fail-on-new-only` |
| License gate | `tromba scan . --fail-on-license strong-copyleft,unknown --deny-license AGPL-3.0-only` |
| Dedicated license audit + `THIRD-PARTY-NOTICES` | `tromba licenses . --prod-only --format html --output licenses.html --emit csv=licenses.csv --emit notices=THIRD-PARTY-NOTICES.txt` |
| Supply-chain signals | `tromba scan . --health all --fail-on-health malicious,deprecated` |
| Is the vulnerable code reachable? (build first) | `dotnet build && tromba scan . --reachability --sort reachability` |
| Preview upgrades as a diff | `tromba fix .` |
| Apply, rebuild and re-scan, roll back on failure | `tromba fix . --verify --max-upgrade minor` |
| Scan a folder of checkouts into one dashboard | `tromba org C:\src\repos --output-dir org-report` |
| Check repo, config, inventories, cache, toolchains, endpoint reachability & available updates | `tromba doctor .` (or `tromba doctor . --json`) |
| Compare the repository's rules with a Tromba Portal, or request them there | `tromba sync .` / `tromba sync . --push` |
| Send an SBOM to a customer's Tromba Portal | `tromba sbom push sbom.json --portal-project <slug>` / `tromba sbom push --generate . --portal-project <slug>` |
| Check for a newer release and print the upgrade command for this install | `tromba update` |
| Managed Trivy checks (secrets, IaC, containers) | `tromba doctor --trivy` then `tromba scan . --no-tui --trivy secrets,iac` (or `--trivy containers --image <ref>` / `--image-tar <file>`) |
| Inspect or clear the shared advisory cache (on by default, per user) | `tromba cache info`, `tromba cache clean` (`--no-cache` to bypass) |

Full option list: `tromba --help`, `tromba fix --help`, `tromba why --help`, `tromba licenses --help`, `tromba org --help`, `tromba doctor --help`, `tromba sbom push --help`, `tromba ado pr-comment --help`.

## Configuration

Run `tromba init .` to create `.tromba/config.yaml`. The nearest `.tromba/` directory can also contain reviewed `licenses.yaml`, time-bounded `suppressions.yaml` and an optional full `baseline.json`. Each works independently. Use `tromba doctor .` to inspect the selected files. CLI flags override config values and exclusion lists are combined.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/mpsoares/tromba/main/schemas/config.v1.schema.json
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
  - id: CVE-2026-0000
    package: Example.Package
    reason: "Mitigated by WAF; upgrade tracked in SEC-123"
    author: "team@example.com"
    expires: "2027-01-12"
```

Expired suppressions stop applying and are reported. Full reference (all keys, suppressions, baselines, licenses, cache, environment variables): [docs/configuration.md](https://github.com/mpsoares/tromba/blob/main/docs/configuration.md).

## Private package feeds

Check exact NuGet and npm versions before pushing with `tromba feeds check .`. Set the [Azure Artifacts environment variables](docs/azure-devops.md#check-approved-versions-before-restore) first. Use `tromba scan . --check-feeds` to enforce availability alongside vulnerability policy, or `tromba fix . --check-feeds` to preview eligible fixes. This feature is opt-in. The feed must expose only approved versions.

[Generate an approval request after a local build](docs/azure-devops.md#generate-a-feed-request-after-a-local-build). Save a full JSON scan with `--licenses` before the change, then run `tromba feeds requests . --baseline ../before.json` after rebuilding to list missing direct and transitive versions, licenses and dependency paths.

## CI

Exit codes are the gate. Reports go to stdout (or `--output`), diagnostics to stderr.

| Exit | Meaning |
| --- | --- |
| `0` | assessment complete, policy passed |
| `1` | assessment complete, policy failed |
| `2` | partial or failed assessment (e.g. advisory API unreachable, unreadable inventory), invalid arguments, no assessable projects, or output write failure. Wins over `1`. |

An incomplete scan is never a pass: treat `2` as a failure.

### Azure DevOps

Use the steps template [`ci/azure-pipelines/tromba-scan.yml`](https://github.com/mpsoares/tromba/blob/main/ci/azure-pipelines/tromba-scan.yml): install, restore, cache, scan, SARIF publishing (build artifact or Advanced Security), one PR comment thread updated in place, optional PR status, gate. Pin the template to a release tag (`ref: refs/tags/v<version>`). Until the package is on NuGet.org, download the release's native binary in a step before the template and pass `toolPath`, or install the `.nupkg` from your own feed with `toolVersion` + `toolFeed`; both variants are in [docs/azure-devops.md](https://github.com/mpsoares/tromba/blob/main/docs/azure-devops.md#quick-start).

Setup, parameters, baseline-on-main, PR comment permissions and gating patterns: [docs/azure-devops.md](https://github.com/mpsoares/tromba/blob/main/docs/azure-devops.md).

Outside the template, the same building blocks are two commands:

```
tromba scan . --no-tui --enrich all --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md
```

```
tromba ado pr-comment --body comment.md --report tromba.json --status
```

### GitHub Actions

```yaml
name: tromba
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: 10.0.x
      - run: dotnet restore
      - name: Install Tromba
        run: gh release download "v$TROMBA_VERSION" -R mpsoares/tromba -p "tromba-$TROMBA_VERSION-linux-x64.tar.gz" -O - | tar -xz -C "$RUNNER_TEMP"
        env:
          GH_TOKEN: ${{ github.token }}
          TROMBA_VERSION: X.Y.Z   # pin a release: https://github.com/mpsoares/tromba/releases/latest
      - name: Scan
        run: '"$RUNNER_TEMP/tromba" scan . --no-tui --enrich all --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md'
      - name: Job summary
        if: always() && hashFiles('comment.md') != ''
        run: cat comment.md >> "$GITHUB_STEP_SUMMARY"
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && hashFiles('tromba.sarif') != ''
        with:
          sarif_file: tromba.sarif
          category: tromba
```

SARIF results point at the line to edit (`PackageReference` in the `.csproj`, `PackageVersion` in `Directory.Packages.props`, the `package.json` dependency, or the lockfile entry for transitive packages), so code-scanning alerts link to source. Keep the scan target at the repository root so paths stay repository-relative.

## Output formats

| `--format` | Use |
| --- | --- |
| `table` (default) | terminal; `--view summary\|compact\|detailed`, `--show-coverage summary\|gaps\|all` |
| `json` | machine-readable report ([schema](https://github.com/mpsoares/tromba/blob/main/schemas/report.v1.schema.json)); input for `--baseline` |
| `markdown` (`md`) | wiki / issue |
| `action-md` | remediation plan: one risk-ordered queue (P0 = KEV or critical) with fix commands per project |
| `pr-comment` | compact PR comment: verdict, severity counts, new / resolved vs baseline, top actions |
| `html` | Self-contained remediation plan with collapsible details. Use `--html-interactive` for offline search, filters and sorting. |
| `suppressions-html` | Whole-scan suppression register with applied, expired, unmatched and (with a portal) not approved rules, affected locations, reasons, authors and expiry. |
| `sarif` | SARIF 2.1.0 for code scanning |
| `csv` | spreadsheet export |
| `cyclonedx-json` (`cyclonedx`) | CycloneDX 1.6 SBOM of every resolved component (hashes, dependency edges) with embedded vulnerabilities and VEX analysis; `--sbom-clean` leaves the vulnerabilities out |
| `spdx-json` (`spdx`), `spdx3-json` (`spdx3`) | The same SBOM as SPDX 2.3 JSON or SPDX 3.0.1 JSON-LD, never with vulnerabilities |
| `cdx-vex`, `openvex` | Standalone VEX (CycloneDX 1.6 or OpenVEX 0.2.0): whether each vulnerability affects the project, from reachability and suppressions |

Details, split reports and the JSON report schema: [docs/output-formats.md](https://github.com/mpsoares/tromba/blob/main/docs/output-formats.md).

## Interactive UI

Run `tromba` for the compact setup screen or `tromba scan` to start immediately. Check the target, detected manifests and network settings before scanning. Press `F3` for the full configuration form. Like the CLI, the UI uses the per-user disk cache unless you set `--no-cache` or `TROMBA_NO_CACHE=1`.

In the [results explorer](https://github.com/mpsoares/tromba/blob/main/docs/tutorial.md#2-triage-in-the-terminal-ui), press `b` to find blocking findings. Select one and press `Space` for dependency paths and a read-only fix preview. In the preview, press `v` to show or hide verification commands. Press `i` for policy reasons, `5` for diagnostics or `e` to export. `Tab` switches export scope. `?` opens help and `Ctrl+C` quits.

## Privacy and network

- `osv` and `ghsa` send only deduplicated `(ecosystem, package, exact version)` coordinates over HTTPS: no paths, project names or source code.
- `kev` downloads the public CISA catalog; `epss` sends only matched CVE ids to FIRST.
- `--health deprecated|unlisted|abandoned` query nuget.org / registry.npmjs.org per package name.
- `GITHUB_TOKEN` is sent only to the GitHub API origin and never logged.
- `--check-feeds`, `tromba feeds` and `doctor --feeds` send package names to the configured Azure Artifacts feeds only, authenticated with `TROMBA_NUGET_TOKEN` / `TROMBA_NPM_TOKEN` (never logged).
- `tromba update` and `tromba doctor` query `api.github.com` for the latest release (doctor also probes the configured endpoints); scans never check for updates.
- `--source local:<path>` with no `--enrich` / `--health` / `--check-feeds` makes zero network calls.
- Scans never execute build tools or package managers, except `dotnet restore` with `--allow-restore` (for projects with no restore output) and `tromba fix --verify`.

## More documentation

| Topic | Doc |
| --- | --- |
| Step-by-step walkthrough: first scan, triage, config, CI gate, fix | [docs/tutorial.md](https://github.com/mpsoares/tromba/blob/main/docs/tutorial.md) |
| Config file, suppressions, baselines, licenses, cache, environment variables | [docs/configuration.md](https://github.com/mpsoares/tromba/blob/main/docs/configuration.md) |
| Report formats, split reports, SARIF, JSON schema | [docs/output-formats.md](https://github.com/mpsoares/tromba/blob/main/docs/output-formats.md) |
| Azure DevOps template and PR comments | [docs/azure-devops.md](https://github.com/mpsoares/tromba/blob/main/docs/azure-devops.md) |
| `tromba licenses` (audit reports & `THIRD-PARTY-NOTICES`) | [docs/licenses.md](https://github.com/mpsoares/tromba/blob/main/docs/licenses.md) |
| `tromba fix` | [docs/fix.md](https://github.com/mpsoares/tromba/blob/main/docs/fix.md) |
| `tromba org` | [docs/org.md](https://github.com/mpsoares/tromba/blob/main/docs/org.md) |
| Reachability analysis | [docs/reachability.md](https://github.com/mpsoares/tromba/blob/main/docs/reachability.md) |
| Package health signals | [docs/package-health.md](https://github.com/mpsoares/tromba/blob/main/docs/package-health.md) |
| Tromba vs Trivy comparison & hybrid guide | [docs/trivy.md](https://github.com/mpsoares/tromba/blob/main/docs/trivy.md) |
| Building, testing, releasing | [CONTRIBUTING.md](https://github.com/mpsoares/tromba/blob/main/CONTRIBUTING.md) |

## License

[MIT](https://github.com/mpsoares/tromba/blob/main/LICENSE). Third-party notices: [LICENSES.md](https://github.com/mpsoares/tromba/blob/main/LICENSES.md).

The Tromba CLI is and will remain open-source under the MIT License. The optional [Trombudo portal](https://github.com/mpsoares/trombudo) is currently MIT-licensed as well; future cloud-hosted, multi-tenant, or enterprise governance features may be offered under a commercial license or managed service. Existing MIT-licensed releases remain MIT.
