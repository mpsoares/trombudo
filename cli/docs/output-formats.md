# Output formats

```
tromba scan . --format <fmt> [--report-scope current|full] [--output <file>] [--emit <fmt>=<file> ...]
```

- Without `--output` the report goes to stdout; warnings and errors always go to stderr.
- `--output` writes atomically (temp file in the same directory, then replace). A failed write is exit 2.
- `--emit <fmt>=<file>` (repeatable) writes extra formats from the same scan. All files share one policy decision and one set of advisory queries.
- Reports use stable ordering and UTF-8 without a BOM. Timestamps, cache evidence and the assessment ID can change between scans.

| Format | Content |
| --- | --- |
| `table` | Terminal report. `--view summary\|compact\|detailed`, `--limit <n>`, `--show-coverage summary\|gaps\|all`, `--max-width <cols>` (default 140, `0` = unlimited), `--group-by finding\|package\|project`, `--no-color`. |
| `json` | Structured report with metadata, coverage, findings, metrics, policy reasons, baseline delta, licenses, health, reachability and optional `managed` Trivy runs/findings/metrics/suppressions/baseline. The [schema](../schemas/report.v1.schema.json) keeps version 1.4.0 with additive metadata. Use a full assessment for `--baseline`. |
| `markdown` / `md` | Findings, managed scanner runs/findings and coverage as Markdown for wikis and issues. |
| `action-md` | Remediation plan. One queue ordered by risk (KEV, severity, CVSS, EPSS, advisory count) with a global rank: **P0** = KEV or critical, **P1** high, **P2** medium, **P3** rest. Each item is tagged with the fix type (`patch`/`minor`/`major` upgrade for direct references, `pin` for transitive, or `no fix`), then per-package details, per-project checklists and fix commands, and a Definition of Done. |
| `pr-comment` | Compact PR comment: policy verdict, severity counts, managed scanner summary, new / resolved findings against `--baseline`, coverage, top 5 actions (rest folded). Sized for a PR thread. Not valid with `--split-by`. |
| `html` | Self-contained remediation queue with expandable package details and (when `--trivy` ran) expandable managed scanner sections by category. |
| `suppressions-html` | A whole-scan register of configured native and managed suppression rules and the findings each rule suppressed. |
| `sarif` | SARIF 2.1.0. Rules carry `security-severity` from CVSS; results have stable fingerprints and point at the line to edit (see below). License violations are rules `tromba/license/*`, health signals `tromba/health/*`, managed findings `trivy/<category>/<ruleId>` (relative file locations for secrets/IaC; `logicalLocations` for containers). |
| `csv` | One row per finding (locations joined), RFC 4180, CRLF. Cells starting with `= + - @` are prefixed with `'` (formula-injection guard). When `--trivy` ran, appends `category` and `target` columns; native-only CSV columns remain unchanged. |
| `cyclonedx-json` / `cyclonedx` | CycloneDX 1.6 SBOM of every resolved native source component with dependency edges, scope, licenses, validated lockfile hashes (`SHA-512` / `SHA-384` / `SHA-256` / `SHA-1`), and embedded VEX `vulnerabilities` (active and suppressed findings, CVSS ratings, recommendations, and VEX `analysis` statements from `--reachability` and repository `suppressions` using `kind`: `risk-accepted`, `mitigated`, `not-affected`, or `false-positive`). Never invents components for secrets or IaC; when `--trivy` ran, emits `tromba:managed-scope-note` and `tromba:managed-categories`. Tromba-specific properties: `tromba:license-tier`, `tromba:license-policy`, `tromba:health`, `tromba:kev`, `tromba:epss`, `tromba:reachability`, `tromba:suppressed`, `tromba:suppression-kind`. `--sbom-clean` leaves out the vulnerabilities and everything derived from them. See [SBOM and VEX](#sbom-and-vex). |
| `spdx-json` / `spdx` | SPDX 2.3 JSON SBOM with the same packages, hashes, licenses and dependency edges. Never contains vulnerabilities. |
| `spdx3-json` / `spdx3` | The same SBOM as SPDX 3.0.1 JSON-LD (`core`, `software` and `simpleLicensing` profiles). |
| `cdx-vex` | Standalone CycloneDX 1.6 VEX: one statement per vulnerability, no components. |
| `openvex` | Standalone OpenVEX 0.2.0 document with the same statements. |

## HTML reports

Generate findings and suppression reports from one scan, or request just the register. Use the separate [licenses command](licenses.md) for compliance reports. The [curation guide](licenses.md#reading-the-audit) describes the proprietary tier, evidence and policy statuses. CycloneDX components with matching rules include `tromba:license-source`, `tromba:license-detected` and `tromba:license-curation` properties.

```sh
tromba scan . --format html --output findings.html --emit suppressions-html=suppressions.html --html-interactive
tromba scan . --format suppressions-html --output register.html
tromba licenses . --format html --output licenses.html --html-interactive
```

Report files list every finding, advisory, project and warning in the selected scope. Only the terminal table, `--limit` and `pr-comment` shorten lists.

All three reports work offline and are script-free by default. Expand a section by selecting its heading. Add `--html-interactive` for text search, combined filters, sortable column headings, clickable summary cards and expand/collapse controls. This affects both primary and extra HTML files. If a viewer blocks JavaScript, the original rows and native sections remain available. Print from a browser to include the active filter summary and matching rows. Expand sections first in viewers that cannot print folded content.

- **Findings** show one row per package version. Filters must match the same finding and location. The queue and details stay together. The original priority and summary still describe the entire exported package. The interactive report lists each underlying advisory and its locations. A KEV value of *Not flagged* can also mean enrichment was unavailable.
- **Suppressions** show one row per configured rule before active-finding display filters, even with `--report-scope current`. Applied rules expand to show affected advisory IDs, aliases, packages, projects, inventory files, dependency paths and recommended fixes where available. Expired and unmatched rules are separate, and so are rules the [portal](configuration.md#the-portal-decides-which-findings-may-be-ignored) has not approved. A missing match gives no assurance that the rule is safe to remove. A warning identifies incomplete assessments or missing coverage.
- **Expiry** uses the UTC scan date. A rule stays valid through its expiry date. The due-soon card includes today through day 30. Review flags can overlap, so their counts need not add up to the number of rules. The register counts rules, suppressed findings and locations separately.
- **Presentation** filters only affect the rows visible in the browser. The scan verdict, assessment evidence, original totals and exit status stay fixed. Clearing filters restores the exported rows. Browser filtering does not redact data from the file.

## Report scope

The default `--report-scope current` exports the findings selected by scan filters. Use `--report-scope full` to export every active finding and its original locations. Both choices respect inventory exclusions, advisory exclusions and suppressions. A finding that fails the policy gate is never hidden by `--severity` or `--min-severity`: it stays in every report, counted in the totals and marked *below filter, fails gate* (`belowSeverityFilter` in JSON and SARIF). With `--filter-affects-policy` the filters narrow the gate instead. The scope applies to the primary output and extra files by default. Split files always represent a subset.

Use `--emit full:json=base.json` to save a full report alongside filtered outputs. For example, `tromba scan . --severity critical --format html --output critical.html --emit full:json=base.json` keeps the HTML focused on critical findings and gate failures. Only use the JSON as a baseline if `assessmentStatus` is `complete`.

```sh
tromba scan . --severity critical --format html --output critical.html
tromba scan . --report-scope full --format json --output baseline.json
```

In the TUI, press `i` for assessment details and `e` to export. Press `Tab` to change scope. Use Up or Down to change format. Choose `html-interactive` for the HTML report with the `--html-interactive` controls. The default filename follows the report type, for example `tromba-action-plan.md` or `tromba-findings.sarif`. After you edit the directory or filename, only the extension follows the selected format. The current view includes live search. If the destination already exists, press Enter again to replace it. Saving a suppression refreshes the policy decision, baseline counts and both export scopes.

The JSON `metadata` object records how to interpret the report.

- `assessmentId` links exports to one scan using its UTC timestamp and a digest of the target, source and assessed inventory hashes. `sourceRevision` is included when GitHub Actions, Azure Pipelines or GitLab CI supplies a commit hash and the target belongs to that checkout.
- `reportView` records `kind` (`full`, `filtered` or `split`), `total` active findings, `visible` findings, `filters` and any `splitKey`. `effectiveOptions` describes the original scan. Coverage, baseline counts, license and health data refer to that scan. A full view can still have a partial or failed `assessmentStatus`.
- `policyDecision` records the verdict, input count, distinct blocking findings, filters and rule counts. The finding scope is `all-active` unless `--filter-affects-policy` applies scan filters (`scan-filters`). Interactive filters and export choices leave this scope unchanged. One finding may trigger several rules. Coverage, license and health checks can independently fail policy with zero blocking vulnerability findings.
- `providers` lists advisory, enrichment and registry sources. `checkedAt` identifies the scan time. `cacheHits` counts cache entry reads, which may include both match lists and advisory records. `oldestCachedAt` is the oldest known cache write time and is omitted when unavailable. These timestamps cannot establish the publication age of an upstream feed or local file. `not-queried` means the scan had no applicable input.

SARIF run properties and CycloneDX metadata properties also identify the assessment and finding scope. CSV keeps its finding-only columns. For automation that needs the full policy record alongside CSV, add `--emit json=report.json`.

## SBOM and VEX

An SBOM lists what is inside a build and does not change until the build does. A VEX document says which known vulnerabilities affect it, and changes whenever an advisory does. Write both from one scan:

```sh
tromba scan . --no-tui --reachability --sbom-clean \
  --format cyclonedx-json --output sbom.cdx.json \
  --emit spdx-json=sbom.spdx.json \
  --emit spdx3-json=sbom.spdx3.json \
  --emit cdx-vex=vex.cdx.json \
  --emit openvex=vex.openvex.json
```

The files are written before the policy verdict sets the exit code, so publish them in a step that also runs when the scan fails:

```yaml
- run: tromba scan . --no-tui --reachability --sbom-clean --format cyclonedx-json --output sbom.cdx.json --emit openvex=vex.openvex.json
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: sbom-vex
    path: |
      sbom.cdx.json
      vex.openvex.json
```

- `--sbom-clean` removes vulnerabilities, finding counts and health signals from the CycloneDX SBOM. Without it the vulnerabilities stay embedded. The SPDX formats never contain them.
- The CycloneDX `serialNumber` is derived from the content, so scanning the same build twice gives the same serial number.
- **VEX documents cover every vulnerability**, including those hidden by `--severity` or by a filter in the TUI.
- **Link to the SBOM:** when the same run writes a CycloneDX SBOM, the VEX statements point to its components with a BOM-Link (`urn:cdx:<serial>/1#<purl>`). For an SBOM from an earlier run, pass its serial number with `--vex-sbom-serial urn:uuid:...`. Otherwise the statements name the package by purl.
- **Known exploited:** with `--reachability`, a VEX format also loads the CISA KEV catalog, unless you choose the enrichments with `--enrich` or in the config. If the catalog is not loaded, unreachable vulnerabilities stay under investigation. Add `--enrich kev` when the CycloneDX SBOM keeps its embedded vulnerabilities.
- **Gaps:** after an incomplete assessment, or with excluded advisories or packages, the document says what is missing: in the property `tromba:vex-incomplete` (CycloneDX) or in `tooling` (OpenVEX). A vulnerability without a statement is then not proof of anything.
- **Author:** `--vex-author "Example GmbH"` sets the OpenVEX author. The default is `Tromba`.
- **Completeness:** the SBOM claims to be complete only after a complete assessment without excluded paths or `--ecosystem`.
- **Licenses:** listed SPDX ids and expressions are written as such. Any other text becomes a `LicenseRef-` in SPDX and a license name in CycloneDX.

The status comes from approved suppressions first, then from `--reachability`:

| Finding | CycloneDX `state` | OpenVEX `status` |
| --- | --- | --- |
| Suppressed as `false-positive` | `false_positive` | `not_affected` (`vulnerable_code_not_present`) |
| Suppressed as `mitigated` | `not_affected` (`protected_by_mitigating_control`) | `not_affected` (`inline_mitigations_already_exist`) |
| Suppressed as `not-affected` | `not_affected` (`code_not_reachable`) | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| Suppressed as `risk-accepted` | `in_triage` (`will_not_fix`), or `not_affected` if also unreachable and not in KEV | `under_investigation`, or `not_affected` |
| Unreachable, not in CISA KEV | `not_affected` (`code_not_reachable`) | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| Unreachable, in CISA KEV or KEV not checked | `in_triage` | `under_investigation` |
| Reachable | `exploitable` | `affected`, with the fixed version as the action |
| Package reachable, unknown, or scanned without `--reachability` | `in_triage` | `under_investigation` |

Static reachability cannot see every path (see [reachability](reachability.md)). Review `not_affected` statements before you send them to a customer. Suppression reasons and authors are part of the statements.

A build without vulnerabilities gives an empty list in both documents. The OpenVEX JSON schema asks for at least one statement, so a strict validator rejects that one document: skip the check when `statements` is empty.

## Fix commands

`action-md`, `html` and `pr-comment` print commands for the files that actually declare a package:

- NuGet direct: `dotnet add <project> package <id> --version <v>` for projects whose `.csproj` declares the reference; under Central Package Management, version-less references are fixed in `Directory.Packages.props`. Projects that only inherit the package through a `ProjectReference` are listed, not edited.
- NuGet transitive: `dotnet nuget why` plus a central pin (with `CentralPackageTransitivePinningEnabled`) under CPM, or an explicit `PackageReference` otherwise.
- npm / pnpm / yarn: the package manager's add/update command, plus `overrides` / `pnpm.overrides` / `resolutions` for transitive packages. Workspace members get the command in the member directory.
- `packages.config`: `Update-Package`.

`tromba fix` applies these edits for you; see [fix.md](fix.md).

## SARIF locations

Results point at committed files, never at `obj/`:

| Case | Location |
| --- | --- |
| NuGet direct | the `PackageReference` line in the `.csproj` |
| NuGet direct, version-less under CPM | the `PackageVersion` line in `Directory.Packages.props` |
| npm direct | the dependency line in `package.json` |
| Transitive | the package's entry in the committed lockfile |

Paths are relative to the scan target: scan from the repository root so GitHub code scanning and Azure DevOps Advanced Security link to source.

## Split reports

```
tromba scan . --split-by service --output-dir reports
```

- `--split-by service`: one report per owning service. The service is the first path segment, or the first two when the first is a monorepo container folder (`services`, `apps`, `packages`, `nugetpackages`, `src`, `libs`, `modules`, `microservices`) and the path is deep enough.
- `--split-by package`: one report per `ecosystem/name@version`.
- Each report is scoped to its key (metrics recomputed); `index.md` (or `index.html` for `--format html`) lists all items by priority.
- Default format with `--split-by` is `action-md`. Cannot be combined with `--output`, `--trivy`, SBOM or VEX formats, `suppressions-html` or `pr-comment`.
- The output directory is created if missing. File names are filesystem-safe and unique case-insensitively.

## Security of rendered output

Advisory text is untrusted. Markdown output escapes inline-significant characters, links are emitted only for absolute `http(s)` URLs, HTML escapes untrusted content, and table output strips control characters. Interactive HTML embeds a fixed script that reads escaped values locally and requires no network requests or external libraries.

## Private feed results

With `--check-feeds`, the scan JSON adds `feeds` with status counts, per-version evidence and locations, coverage issues, skips, and separate published and approved fix targets. A missing version fails policy even if there are no CVEs. Unverified evidence takes precedence and exits 2.

~~~sh
tromba scan . --check-feeds --format html --html-interactive --output report.html --emit feeds-csv=feeds.csv
tromba feeds requests . --format markdown
tromba feeds requests . --baseline ../before.json --source osv --enrich kev > ../approval-requests.md
tromba feeds requests . --include-fixes --source local:advisories
~~~

HTML has expandable feed rows and the interactive report can filter by status, ecosystem and project. The TUI exposes a per-run toggle, details in Diagnostics and a separate `feeds-csv` export. Ordinary findings CSV is unchanged. The Markdown request lists confirmed missing versions with licenses, affected projects and dependency paths. [Compare against a full pre-build scan](azure-devops.md#generate-a-feed-request-after-a-local-build) to include prior versions and advisories. It writes to stdout and never submits a request. Proposed fixes require explicit advisory selection and do not change the inventory exit code. The optional OSV and GHSA sources send dependency coordinates externally.

For a faster comparison, run `tromba feeds check . --since ../base-checkout` with a separate resolved base directory. Changes to package, version, project, inventory, framework or relationship trigger checks. Missing or incomplete base data triggers a full check. When nothing changed, no request is made and feed settings are not validated, so the check exits 0. Use a full check for CI since feed changes alone are invisible to this comparison.
