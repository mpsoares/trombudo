namespace Tromba.Cli;

internal static class HelpText
{
    public const string Text = """
        tromba - NuGet and npm dependency vulnerability assessment

        USAGE
          tromba scan [target] [--source osv|ghsa|local:<path>] [options]
          tromba feeds check [target] [--json] [--since <base-directory>]
          tromba feeds requests [target] [--format markdown] [--baseline <before.json> | --include-fixes] [--source <source>] [--enrich kev]
          tromba fix [target] [scan options] [--apply | --verify] [--max-upgrade patch|minor|major]
                                             plan manifest upgrades for fixable findings (dry run unless --apply /
                                             --verify; see 'tromba fix --help')
          tromba org <repos-dir | repos-file> --output-dir <dir> [scan options]
                                             scan many repositories: aggregate index.html, history trend,
                                             per-repo new/resolved (see 'tromba org --help')
          tromba init [target] [-o <file>] [-f|--force]   (write a commented .tromba/config.yaml template)
          tromba why <package[@version]> [target] [options]
                                             show every dependency path introducing a package (zero network;
                                             see 'tromba why --help')
          tromba licenses [target] [options] third-party license compliance audit & attribution notices
                                             (table, html, markdown, csv, json, notices; see 'tromba licenses --help')
          tromba audit [target] [--licenses | --suppressions] [--fail-on-expired]
                                             report recorded risk decisions with expired, undated and stale rules
                                             (offline; see 'tromba audit --help')
          tromba doctor [target] [--trivy] [--network] [--json]
                                             check repo, config, inventories, baseline, cache, Trivy & optional network
                                             reachability without running a scan (see 'tromba doctor --help')
          tromba ai-review [repository]      submit a filtered PR diff to the portal when enabled (advisory only,
                                             see 'tromba ai-review --help')
          tromba sync [target] [--push]      copy the portal's decisions to .tromba/portal-policy.yaml and compare the
                                             repository's rules with them; --push requests the rules (see 'tromba sync --help')
          tromba sbom push <file>|--generate [target]
                                             send an SBOM to a portal, also with a vendor key (see 'tromba sbom push --help')
          tromba update                      check for a newer release and print the upgrade command for this install
                                             (queries api.github.com; never downloads or replaces anything)
          tromba cache info|clean [--expired-only] [--cache-dir <path>] [--format table|json]
          tromba [target] [options]          interactive UI (configuration screen first); CLI output when piped,
                                             with --no-tui, or with explicit output flags (--format, --output, ...)
          tromba tui [target] [options]      always the interactive UI
          tromba ado pr-comment --body <file> [--report <report.json>] [--status] [options]
                                             upsert one PR comment thread (+ optional PR status) in Azure DevOps
          (`scan` on an interactive terminal also opens the UI and runs immediately; --tui forces that, even with
          output flags. The UI enables the per-user disk cache unless --no-cache / TROMBA_NO_CACHE.)
          tromba -h | --help
          tromba -v | --version

        TARGET
          A directory (scanned recursively; skips .git, node_modules, bin, obj, .vs, .idea) or a single
          *.csproj / package.json / packages.config / yarn.lock / pnpm-lock.yaml. Default: current directory.

        INVENTORIES
          NuGet: SDK-style *.csproj -> obj/project.assets.json (preferred) or packages.lock.json;
                 legacy packages.config (flat list, every package reported as direct).
          npm:   package.json -> npm-shrinkwrap.json, package-lock.json (lockfileVersion 2/3),
                 pnpm-lock.yaml (lockfileVersion 5.x/6.x/9.x) or yarn.lock (classic v1 and Berry), first found wins.
          Unsupported (reported, never silently skipped): npm lockfile v1, pnpm lockfile < 5.

        ADVISORY SOURCES
          --source <list>              Repeatable / comma-separated; multiple sources are merged. Default: osv.
                                         osv           https://api.osv.dev/v1 (querybatch, pagination, hydration)
                                         ghsa          https://api.github.com/advisories (GITHUB_TOKEN optional)
                                         local:<path>  OSV JSON file or directory. Zero network calls.
          --enrich none|kev|epss|all   Threat intel (repeatable / comma-separated; default none; "none" clears).
                                         kev   CISA Known Exploited Vulnerabilities catalog
                                         epss  FIRST EPSS exploit probability (sends CVE ids only)
                                       Auto-enabled by --kev-only, --fail-on-kev (kev) and --min-epss, --fail-on-epss, --sort epss (epss).
          --timeout <seconds>          Per HTTP request (default 30). 429/503/transient errors retry 3x with backoff.
          --check-feeds                Require resolved versions in configured private Azure Artifacts feeds.
          --allow-restore              Run 'dotnet restore <project>' (no shell, --timeout bounded) for a .csproj that has
                                       neither obj/project.assets.json nor packages.lock.json. Off by default; failures
                                       are isolated per project (DOTNET_RESTORE_FAILED). Never runs npm or node.
          --trivy <categories>         Opt-in managed Trivy execution (comma-separated: secrets, iac, containers).
                                       Requires a separately installed Trivy binary; fails with exit 2 if missing or incomplete.
                                       Note: cyclonedx-json remains a native source dependency SBOM with a scope notice.
          --image <ref>                Explicit remote OCI image reference for --trivy containers (repeatable; remote source only).
          --image-tar <path>           Explicit local OCI image tarball for --trivy containers (repeatable; pre-push CI gating).
          --trivy-path <abs-path>      Explicit absolute path to the Trivy binary (must be outside the scanned target).

        CACHE (per-user, shared by all repositories; never caches local: sources, credentials, or partial/failed responses)
          --cache-dir <path>           Use another cache directory (or TROMBA_CACHE_DIR, or cache_dir in config).
          --no-cache                   Disable caching unconditionally (or TROMBA_NO_CACHE=1).
          --cache-ttl <duration>       Entry lifetime, e.g. 6h (default), 30m, 1h30m.

        OUTPUT
          --format <fmt>               table (default) | json | markdown (md) | action-md | pr-comment | html |
                                       suppressions-html | sarif | csv | feeds-csv | cyclonedx-json (cyclonedx) |
                                       spdx-json (spdx) | spdx3-json (spdx3) | cdx-vex | openvex.
                                       cdx-vex and openvex state for every finding whether the project is affected
                                       (use --reachability, which also loads KEV for them
                                       unless --enrich is given); display filters do not apply to them.
                                       JSON follows schemas/report.v1.schema.json.
                                       suppressions-html covers all configured rules, independent of display filters.
                                       pr-comment: compact gate + baseline delta + top actions for a PR comment.
          --output <file>              Write atomically to <file> instead of stdout.
          --sbom-clean                 Leave vulnerabilities out of the CycloneDX SBOM (publish them as cdx-vex or openvex).
          --vex-author <name>          Author of the openvex document (default Tromba).
          --vex-sbom-serial <urn>      serialNumber of the CycloneDX SBOM the VEX refers to. Default: the one written by
                                       the same run, else packages are named by purl.
          --report-scope <scope>       current (default) | full. Export all active findings with full, keeping the scan policy.
          --html-interactive           Enable offline search, filters and sorting in HTML outputs only.
          --emit <format>=<file>       Also write <format> to <file> from the same scan (repeatable), e.g.
                                       --format html --output r.html --emit sarif=r.sarif --emit full:json=base.json
                                       Prefix a format with full: to export all active findings to that file.
          --split-by service|package   One work-item report per service or package version, plus an index
          --output-dir <dir>           (index.md, or index.html for html); both flags required together.
                                       Default format with --split-by: action-md. Not with --output, SBOM or VEX formats, suppressions-html or pr-comment.
          --view summary|compact|detailed   --limit <n>   --show-coverage summary|gaps|all
          --max-width <cols>           Default 140; 0 = unlimited; minimum 60.   --no-color   --verbose
          --sort cvss|severity|package|count|epss|reachability
                                       (epss: KEV first, then EPSS descending; reachability: reachable first)
          --group-by finding|package|project   Table grouping (default finding).

        FILTERS (display)
          --severity <list>  --min-severity <low|medium|high|critical>  --fixable-only | --unfixable-only
          --quick-wins-only  --prod-only (--exclude-dev)  --exclude-optional  --exclude-test-projects  --direct-only
          --kev-only  --min-epss <0.0-1.0>

        EXCLUSIONS
          --ecosystem all|nuget|npm    --exclude-path <glob>    --exclude-package <nuget:glob|npm:glob>
          --exclude-advisory <id>              Not used with a portal, which decides what may be ignored.

        POLICY
          --fail-on low|medium|high|critical|none (default high)   --fail-on-unknown   --fail-on-fixable-only
          --ignore-dev-in-policy   --fail-on-unassessed   --min-coverage <0-100>   --filter-affects-policy
          --fail-on-kev   --fail-on-epss <0.0-1.0>
          --baseline <report.json>     Compare with a full JSON report from a complete assessment.
          --fail-on-new-only           Policy gates consider only findings new since --baseline (requires --baseline).

        REACHABILITY (opt-in, zero network, reads existing build output and sources only)
          --reachability               Flag whether vulnerable code is statically reachable from first-party code:
                                         reachable          a published vulnerable symbol is reached
                                         package-reachable  package code is reached; no symbol data to go further
                                         unreachable        no static path to the package / to any vulnerable symbol
                                         unknown            not analyzable (e.g. project not built, build-only package)
                                       NuGet: IL call graph of the built assembly (bin/ or obj/; build first) and its
                                       package assemblies. npm: import/require graph of sources + lockfile closure.
                                       Symbol data: OSV/GHSA vulnerable functions where published (rare for NuGet/npm).
          --reachability-symbols <file>  JSON map advisory id -> ["Ns.Type.Method", ...] or
                                       {"package": "<name>", "symbols": [...]}, merged with advisory data.
          --hide-unreachable           Display filter: drop findings proven unreachable (unknown is kept).
          --ignore-unreachable-in-policy  Unreachable findings do not fail severity/EPSS gates (--fail-on-kev still does).
                                       Each of these three implies --reachability, as does --sort reachability.

        LICENSES (zero network: npm lockfile metadata + local NuGet .nuspec)
          --licenses                   Add a license inventory classified into permissive / weak-copyleft /
                                       strong-copyleft / proprietary / unknown tiers.
          --fail-on-license <tiers>    Comma-separated tiers that fail the policy (implies --licenses).
          --deny-license <ids>         Comma-separated SPDX ids that always fail the policy (implies --licenses).
          --allow-license <ids>        Comma-separated SPDX ids exempt from --fail-on-license tiers. Per SPDX leaf:
                                       deny > allow > tier; OR passes if any branch passes, AND only if all do.

        PACKAGE HEALTH (supply-chain signals advisories miss)
          --health <checks>            all, none, or comma-separated: malicious (OSV MAL- advisories; also always
                                       scored critical), deprecated, unlisted (NuGet unlisted / npm unpublished),
                                       abandoned (no release for N days), typosquat (offline name heuristic).
                                       deprecated/unlisted/abandoned query nuget.org / registry.npmjs.org (cached).
          --abandoned-after <days>     Abandonment threshold. Default 730.
          --fail-on-health <checks>    Signal kinds that fail the policy (enables those checks).

        CONFIGURATION
          --config <file>              Explicit settings. Otherwise use the nearest .tromba/ up to the Git root.
                                       Optional files: config.yaml, licenses.yaml, suppressions.yaml, baseline.json.
          --no-config                  Skip all project files. Explicit CLI options still apply.
          --no-baseline                Skip configured and automatic baseline comparison.
          --no-license-overrides       Skip the license catalog and inline metadata overrides.

        PORTAL (Tromba Portal policy sync & scan upload; degrades gracefully to local policy if unreachable)
          --portal-url <url>           Tromba Portal base URL (or TROMBA_PORTAL_URL).
          --api-key <key>              Pipeline API key for X-Api-Key auth (or TROMBA_API_KEY; never written to reports).
          --portal-project <slug>      Override project slug (default: CI repository or target directory name).
          --portal-create-project      Create the Portal project if it does not exist (global API key only; or TROMBA_PORTAL_CREATE_PROJECT=true).
                                       Without it, a scan for an unknown project is not uploaded.
          --portal-branch <name>       Override git branch (default: CI env or .git/HEAD).
          --portal-default-branch <n>  Override default branch for SBOM replacement (default: main).
          --portal-strict              Fail closed (exit 2) if Portal policy sync, package check or scan upload fails (or TROMBA_PORTAL_STRICT=true).

        EXIT CODES
          0  assessment complete and policy passed
          1  assessment complete and policy failed
          2  partial/failed assessment, invalid arguments, no assessable projects, or output write failure (wins over 1)

        PRIVACY & NETWORK
          Scans read existing files only, execute no build tools or package managers, and write nothing inside the
          scanned repository (unless --allow-restore, which lets dotnet restore write obj/). osv/ghsa transmit only deduplicated (ecosystem, package name, exact version)
          coordinates over HTTPS; no paths, project names or source code. kev downloads the public CISA catalog;
          epss sends only matched CVE ids to api.first.org. GITHUB_TOKEN, when set, is sent only to
          the GitHub API origin and never logged. Use --source local:<path> for fully offline scans.

        """;
}
