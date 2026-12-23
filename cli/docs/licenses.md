# License management & compliance: `tromba licenses`

Generate third-party license compliance audits, full all-package spreadsheets, and shipping `THIRD-PARTY-NOTICES` attribution files without running a vulnerability scan.

```
tromba licenses [target] [--format table|html|markdown|csv|json|notices | --suggest-overrides] [--output <file>] [--emit <fmt>=<file> ...] [--html-interactive]
```

## Common workflows

| Goal | Command |
| --- | --- |
| Full HTML compliance report for auditors | `tromba licenses . --format html --output licenses.html` |
| Generate HTML + CSV spreadsheet + `THIRD-PARTY-NOTICES.txt` in one run | `tromba licenses . --prod-only --exclude-test-projects --format html --output licenses.html --emit csv=licenses.csv --emit notices=THIRD-PARTY-NOTICES.txt` |
| Resolve missing pnpm/Yarn or unrestored NuGet licenses via cached registries | `tromba licenses . --fetch-metadata --format html --output licenses.html` |
| CI license compliance gate | `tromba licenses . --fail-on-license strong-copyleft,unknown --deny-license AGPL-3.0-only,SSPL-1.0` |

## Curating missing licenses

With a [Tromba Portal](configuration.md#the-portal-decides-which-packages-are-allowed), overrides and exceptions change local reports only. The portal gets the detected license and decides the gate, so identify vendor packages with a rule in the portal instead.

To list unresolved packages by vendor or npm scope, run

~~~sh
tromba licenses . --suggest-overrides --output suggested-overrides.yaml
~~~

Packages with no license metadata that share a vendor prefix or npm scope and the same major.minor version collapse into one pattern rule, for example `nuget:DevExpress.*` with version `26.1.*`. A comment above each pattern lists the packages it covers. The pattern uses the longest dotted prefix the packages share. Singletons, dotless NuGet names and non-numeric versions stay exact. Packages declaring `UNLICENSED` or `SEE LICENSE IN ...` stay exact because they need `when: always`.

Every line is commented out. Review the terms and replace placeholders before copying individual entries. The command keeps the normal policy exit code. Use `--emit` for additional reports. Suggestions replace the main output format.

In the TUI, pick the `Licenses only` profile for the same audit without vulnerability lookups, or enable license inventory in a full scan. Press `o` on an unresolved package in the Licenses tab. Package and Version start with the suggested rule for that package, the same grouping as `--suggest-overrides`; edit them to narrow it down to the exact package and version. Enter License ID and reason; Tab moves between fields, and the line below the form explains what each field expects. Tier defaults to `auto` (the built-in or catalog tier). For a `LicenseRef-*` or unlisted id, pick a tier with ←/→ and the save also adds it to the catalog's `tiers` map, which classifies that id for every package that uses it. Known ids such as MIT are never remapped from the TUI. Enter previews how many packages the rule covers, the project count, tier and policy impact. The rule must cover the selected package. Press Enter again to save to the selected catalog (default `.tromba/licenses.yaml`) and rescan. Nothing is written with placeholders, and the rule only replaces metadata: it never exempts a package from the policy. Esc returns to editing, then cancels. Edit tier mappings through a reviewed YAML change.

### Example with a local catalog

Use this pattern in `.tromba/config.yaml` after verifying the relevant packages and terms. The identifiers and evidence below are illustrative.

~~~yaml
licenses:
  enabled: true
  fail_on: [strong-copyleft, unknown, proprietary]
  allow_licenses: [LicenseRef-DevExpress-Commercial, LicenseRef-Acme-Internal]
  # overrides_file: custom-catalog.yaml
~~~

Save the reviewed catalog below as `.tromba/licenses.yaml`. Tromba loads it even without `config.yaml`. Keep generated suggestions in a separate file such as `licenses.suggested.yaml` and copy only reviewed entries. Only `tiers` and `overrides` are permitted in this file. For a single-file setup, nest both keys under `licenses` and omit `overrides_file`. The path must stay under the config directory. Tromba rejects links, parent traversal, absolute paths and URLs. Missing or invalid catalogs stop the scan.

~~~yaml
tiers:
  LicenseRef-DevExpress-Commercial: proprietary
  LicenseRef-Acme-Internal: proprietary
overrides:
  - package: "nuget:DevExpress.*"
    version: "24.1.*"
    license: LicenseRef-DevExpress-Commercial
    reason: "Reviewed the bundled EULA for this release family"
    author: "reviewer@example.com"
    reference: "SEC-123"
    review_by: "2027-06-30"
  - package: "npm:@acme/*"
    license: LicenseRef-Acme-Internal
    reason: "Internal packages covered by the reviewed policy"
    reference: "SEC-124"
~~~

The `proprietary` tier is opt-in through `tiers`. An unmapped custom ID stays in `unknown`. Each effective license passes through the usual deny, allow and tier checks. In the example, removing either ID from `allow_licenses` makes its proprietary packages fail the gate. A proprietary package carries the `commercial-review` obligation. A `licenses.allow` exception bypasses policy for one package and requires an exact name.

### Matching and review

- Supply an ecosystem-qualified package pattern with a literal prefix, a single license ID and a reason. Author, reference, version, review date and expiry are optional for ordinary rules. NuGet names ignore case. npm names are case-sensitive. Versions match exactly or by a numeric prefix ending in `.*`. Omit the version to cover every version.
- By default `when: unknown-only` fills missing or `UNKNOWN` metadata after normal collection. A named declaration, including an unclassified ID, always wins. A new GPL declaration therefore remains visible to policy.
- For `UNLICENSED` or unresolved `SEE LICENSE IN ...`, verify the upstream terms first. Use `when: always` with an exact package, exact version, author and verification reference. This mode still preserves named declarations.
- Exact package names take priority over patterns, followed by pinned versions, longer numeric prefixes and unversioned rules. Inline rules win remaining ties with catalog rules. Inline tiers also take priority. Equal-priority matches within the same source produce a conflict and leave the detected license in effect.
- `review_by` and `expires` are inclusive UTC calendar dates. After either passes, Tromba stops applying the rule without falling back to broader matches. Review diagnostics include conflicts, stale dates and unused patterns in the selected inventory. A diagnostic alone does not fail CI. Gate `unknown` to block unresolved packages.
- Avoid putting secrets in evidence fields. Reports include review details. The notices file keeps original license and NOTICE text and omits the internal review notes.

If projects disagree about a package version, Tromba prioritizes a declaration that violates policy, then the more restrictive tier. The inventory and CycloneDX use the selected declaration. Notices keep other declarations and their upstream texts separate. With `--include-license-texts`, the license JSON report lists those alternatives in `additionalEvidence`.

### Reading the audit

Expand a package's curation status to compare detected and effective licenses, source, selector, proposed replacement, reviewer, evidence and dates. Interactive HTML supports filters for metadata resolution, license source, curation status, missing authors and review date. The cards count packages. An overdue rule can leave a package unresolved, so these counts can overlap.

JSON keeps `license` and `tier` as the effective values. Applied rules set `licenseSource` to `config`. The optional `curation` object records the detected value and source, rule and decision. The summary includes `curationDiagnostics` when needed. CSV appends 13 evidence columns after `projects`. Dev packages excluded from an active gate have status `excluded`.

## Interactive HTML

Use `tromba licenses . --format html --output licenses.html --html-interactive` to search packages and filter by project, ecosystem, dependency relationship, environment, license, risk tier and policy status. Selecting a summary card applies its filter. Select a table heading to change sort order. Clear filters to restore the full exported inventory.

The package list, violations and approved exceptions follow the filters. Headline totals, obligations, distribution, expired exceptions, assessed files and the policy verdict still refer to the original audit. The report works offline and retains expandable sections with JavaScript disabled. The flag also applies to `--emit html=licenses.html`.

## Metadata sources

Tromba collects license expressions, authors, copyright notices, project/repository URLs, license URLs, and upstream `LICENSE` / `NOTICE` texts in priority order:

1. **Lockfile metadata** (`package-lock.json` `license` fields).
2. **Local package caches (zero network)**:
   - **NuGet**: `.nuspec` (`<license>`, `<licenseUrl>`, `<authors>`, `<owners>`, `<copyright>`, `<projectUrl>`, `<repository>`) plus packaged `LICENSE*` and `NOTICE*` files from `project.assets.json` package folders or the local NuGet global packages folder (`NUGET_PACKAGES` / `~/.nuget/packages`) for `packages.lock.json`.
   - **npm / pnpm / Yarn**: `node_modules/<pkg>/package.json` (version-verified against the lockfile, including `pnpm`'s `node_modules/.pnpm/` virtual store and nested Yarn/npm `node_modules`), Yarn Berry PnP archives (`.yarn/cache/*.zip`), plus packaged `LICENSE*` and `NOTICE*` files when present locally. Falls back to `contributors` / `maintainers` when `author` is omitted and normalizes common legacy npm strings (`Apache 2.0`, `MIT/X11`, `BSD 3-Clause`, `GPLv3`, etc.).
   - **License file classification**: When a package uses `<license type="file">` or omits an SPDX ID, Tromba conservatively matches unambiguous standard license texts (MIT, Apache-2.0, BSD-2/3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0, LGPL/GPL/AGPL) while leaving custom/proprietary texts flagged for manual review.
3. **Opt-in registry metadata (`--fetch-metadata`)**: Queries `api.nuget.org` (V3 registration) and `registry.npmjs.org/<pkg>/<version>` (lightweight per-version endpoint, kept in the per-user disk cache) only to fill gaps not resolved locally.

## Output formats

| Format | Audience / Use |
| --- | --- |
| `table` (default) | Terminal summary, policy violations, expired exceptions, license distribution, and full package inventory |
| `html` | Self-contained auditor dashboard (script-free by default) with KPI cards, violations, compliance obligations, license distribution bars, approved exceptions sign-off table, complete package inventory, and assessed lockfile SHA-256 digests |
| `markdown` (`md`) | Compliance audit document for wikis, release notes, or PR reviews |
| `csv` | Full all-packages RFC 4180 spreadsheet with formula-injection protection (36 columns covering the inventory, policy, projects and curation evidence) |
| `notices` | `THIRD-PARTY-NOTICES` attribution file listing every component with author/copyright/URL, verbatim upstream `NOTICE` excerpts, a SHA-256-deduplicated Appendix of local license texts, and a Standard License References appendix for packages without local license files on disk |
| `json` | Machine-readable `tromba-licenses/1` report (add `--include-license-texts` to embed raw license/notice text) |

## Compliance obligations

Every package is annotated with canonical audit obligations derived from its SPDX expression (`OR` takes the lightest compliant branch; `AND` unions all branches):

- `attribution` — reproduce copyright notice and license text in distributions / third-party notices
- `include-notice` — preserve upstream `NOTICE` file attributions (e.g. `Apache-2.0`)
- `disclose-source` — make source code or modifications available (copyleft licenses)
- `dynamic-linking` — allow relinking / replacing the library (`LGPL-*`)
- `network-copyleft` — provide source to users interacting over a network (`AGPL-*`, `SSPL-1.0`)
- `commercial-review` — source-available, non-OSI, or vendor-specific license (`BUSL-1.1`, `Elastic-2.0`, `MS-NET-LIBRARY`, `UNLICENSED`, `SEE LICENSE IN ...`)
- `manual-review` — unrecognized or missing license metadata

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | assessment complete and license policy passed (or no gate active) |
| `1` | assessment complete and license policy failed |
| `2` | partial/failed assessment, usage error, invalid config, no assessable projects, or output write failure |
