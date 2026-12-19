using System.Globalization;
using System.Net;
using Tromba.Advisory;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Health;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba licenses [target] [options]</c>: dedicated third-party license compliance audit &amp; attribution generator.
/// Runs completely offline by default (no vulnerability API calls); <c>--fetch-metadata</c> opts into cached registry lookups
/// when lockfile/local package metadata is incomplete.
/// </summary>
internal static class LicensesCommand
{
    public const string Help = """
        tromba licenses - third-party license compliance audit and attribution generator

        USAGE
          tromba licenses [target] [options]

        OUTPUT
          --format <fmt>              table (default) | html | markdown (md) | csv | json | notices
                                      notices generates a THIRD-PARTY-NOTICES attribution file with deduplicated
                                      license texts and upstream NOTICE excerpts.
          --suggest-overrides         Emit commented YAML for unresolved packages, grouped by vendor and major.minor
          --output <file>             Write atomically to <file> instead of stdout
          --emit <format>=<file>      Write extra license report(s) from the same run (repeatable), e.g.
                                      --format html --output licenses.html --emit csv=licenses.csv --emit notices=THIRD-PARTY-NOTICES.txt
          --include-license-texts     Include raw licenseText / noticeText fields in JSON output
          --html-interactive          Enable offline search, filters and sorting in HTML outputs only.
          --no-color                  Disable ANSI color
          --verbose                   Verbose diagnostics on stderr

        SCOPE & METADATA
          --ecosystem all|nuget|npm   Filter ecosystems (default: all)
          --exclude-path <glob>       Exclude project paths (repeatable / comma-separated)
          --exclude-package <rule>    Exclude packages: nuget:<glob> or npm:<glob> (repeatable / comma-separated)
          --prod-only, --exclude-dev  Exclude dev-only packages (recommended for shipping notices)
          --exclude-test-projects     Exclude packages used only in test projects
          --direct-only               Direct dependencies only
          --fetch-metadata            Query nuget.org / registry.npmjs.org (cached) to fill missing license/author/URL
                                      metadata (e.g. pnpm/Yarn without node_modules, unrestored NuGet)
          --cache-dir <path>          Cache dir for --fetch-metadata (default: per-user cache)
          --no-cache                  Disable disk cache unconditionally (or TROMBA_NO_CACHE=1)
          --cache-ttl <duration>      Cache entry TTL, e.g. 6h (default), 30m
          --allow-restore             Run 'dotnet restore' for .csproj files missing project.assets.json
          --timeout <seconds>         Per HTTP request / restore timeout (default 30)
          --config <file>             Use a specific configuration file
          --no-config                 Ignore project settings and companion files
          --no-license-overrides      Skip the catalog and inline metadata overrides

        POLICY
          --fail-on-license <tiers>   Comma-separated tiers that fail the gate:
                                      permissive, weak-copyleft, strong-copyleft, proprietary, unknown
          --deny-license <ids>        Comma-separated SPDX ids that always fail the gate
          --allow-license <ids>       Comma-separated SPDX ids exempt from --fail-on-license tiers
          --ignore-dev-in-policy      Exempt dev-only packages from license policy failures

        EXIT CODES
          0  assessment complete and license policy passed (or no gate configured)
          1  assessment complete and license policy failed
          2  partial/failed assessment, usage error, invalid config, no assessable projects, or write failure

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, bool stdoutIsTerminal, ScanDependencies deps, CancellationToken ct)
    {
        bool noConfig = false, skipCatalog = false;
        string? target = null, ecosystem = null, configPath = null, output = null, cacheDir = null;
        var emits = new List<(string Format, string Path)>();
        var excludePaths = new List<string>();
        var excludePackages = new List<PackageExclusionRule>();
        var failOnTiers = new List<string>();
        var denyLicenses = new List<string>();
        var allowLicenses = new List<string>();
        var format = "table";
        bool suggest = false, explicitFormat = false;
        bool prodOnly = false, excludeTests = false, directOnly = false, fetchMetadata = false, allowRestore = false;
        bool ignoreDevInPolicy = false, noCache = false, noColor = false, htmlInteractive = false, verbose = false, includeTexts = false;
        bool explicitFailTiers = false, explicitDeny = false, explicitAllow = false, explicitCacheDir = false, explicitCacheTtl = false;
        int? timeout = null;
        var cacheTtl = DiskCache.DefaultTtl;

        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
            bool HasEq() => eq > 0;

            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--suggest-overrides":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    suggest = true;
                    break;
                case "--format":
                {
                    var v = Value();
                    var norm = LicenseReportRenderer.NormalizeFormat(v);
                    if (norm is null)
                    {
                        return await Usage(stderr, $"invalid --format \"{v}\" for licenses (expected table, html, markdown, csv, json or notices)").ConfigureAwait(false);
                    }

                    explicitFormat = true;
                    format = norm;
                    break;
                }

                case "--output":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--output requires a file path").ConfigureAwait(false);
                    output = v.Trim();
                    break;
                }

                case "--emit":
                {
                    var v = Value();
                    var sep = v is null ? -1 : v.IndexOf('=', StringComparison.Ordinal);
                    if (v is null || sep <= 0 || sep == v.Length - 1)
                    {
                        return await Usage(stderr, "--emit requires <format>=<file> (e.g. --emit csv=licenses.csv)").ConfigureAwait(false);
                    }

                    var fmt = LicenseReportRenderer.NormalizeFormat(v[..sep]);
                    var path = v[(sep + 1)..].Trim();
                    if (fmt is null || path.Length == 0)
                    {
                        return await Usage(stderr, $"invalid --emit \"{v}\" (format must be table, html, markdown, csv, json or notices)").ConfigureAwait(false);
                    }

                    emits.Add((fmt, path));
                    break;
                }

                case "--ecosystem":
                {
                    var v = Value()?.Trim().ToLowerInvariant();
                    if (v is not ("all" or "nuget" or "npm"))
                    {
                        return await Usage(stderr, $"invalid --ecosystem \"{v}\"; expected all, nuget, or npm").ConfigureAwait(false);
                    }

                    ecosystem = v;
                    break;
                }

                case "--exclude-path":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--exclude-path requires a value").ConfigureAwait(false);
                    excludePaths.AddRange(v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
                    break;
                }

                case "--exclude-package":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--exclude-package requires a value").ConfigureAwait(false);
                    foreach (var raw in v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    {
                        var rule = PackageExclusionRule.Parse(raw);
                        if (rule is null) return await Usage(stderr, $"invalid --exclude-package \"{raw}\"; expected nuget:<pattern> or npm:<pattern>").ConfigureAwait(false);
                        excludePackages.Add(rule);
                    }

                    break;
                }

                case "--fail-on-license":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--fail-on-license requires a tier list").ConfigureAwait(false);
                    try
                    {
                        foreach (var t in LicenseTiers.ParseList(v, "--fail-on-license", m => new UsageException(m)))
                        {
                            if (!failOnTiers.Contains(t, StringComparer.Ordinal)) failOnTiers.Add(t);
                        }

                        explicitFailTiers = true;
                    }
                    catch (UsageException ex)
                    {
                        return await Usage(stderr, ex.Message).ConfigureAwait(false);
                    }

                    break;
                }

                case "--deny-license":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--deny-license requires one or more SPDX ids").ConfigureAwait(false);
                    foreach (var id in v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (LicensePolicy.ValidateId(id) is { } err) return await Usage(stderr, $"invalid --deny-license \"{id}\": {err}").ConfigureAwait(false);
                        if (!denyLicenses.Contains(id, StringComparer.OrdinalIgnoreCase)) denyLicenses.Add(id);
                    }

                    explicitDeny = true;
                    break;
                }

                case "--allow-license":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--allow-license requires one or more SPDX ids").ConfigureAwait(false);
                    foreach (var id in v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (LicensePolicy.ValidateId(id) is { } err) return await Usage(stderr, $"invalid --allow-license \"{id}\": {err}").ConfigureAwait(false);
                        if (!allowLicenses.Contains(id, StringComparer.OrdinalIgnoreCase)) allowLicenses.Add(id);
                    }

                    explicitAllow = true;
                    break;
                }

                case "--prod-only" or "--exclude-dev":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    prodOnly = true;
                    break;
                case "--exclude-test-projects":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    excludeTests = true;
                    break;
                case "--direct-only":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    directOnly = true;
                    break;
                case "--fetch-metadata":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    fetchMetadata = true;
                    break;
                case "--allow-restore":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    allowRestore = true;
                    break;
                case "--ignore-dev-in-policy":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    ignoreDevInPolicy = true;
                    break;
                case "--include-license-texts":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    includeTexts = true;
                    break;
                case "--no-cache":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    noCache = true;
                    break;
                case "--cache-dir":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--cache-dir requires a path").ConfigureAwait(false);
                    cacheDir = v.Trim();
                    explicitCacheDir = true;
                    break;
                }

                case "--cache-ttl":
                {
                    var v = Value();
                    if (v is null || !GoDuration.TryParse(v, out cacheTtl) || cacheTtl <= TimeSpan.Zero)
                    {
                        return await Usage(stderr, "--cache-ttl requires a positive duration such as 6h or 30m").ConfigureAwait(false);
                    }

                    explicitCacheTtl = true;
                    break;
                }

                case "--timeout":
                {
                    var v = Value();
                    if (v is null || !int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var t) || t <= 0)
                    {
                        return await Usage(stderr, "--timeout requires a positive integer (seconds)").ConfigureAwait(false);
                    }

                    timeout = t;
                    break;
                }

                case "--no-config": noConfig = true; break;
                case "--no-license-overrides": skipCatalog = true; break;
                case "--config":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v)) return await Usage(stderr, "--config requires a file path").ConfigureAwait(false);
                    configPath = v.Trim();
                    break;
                }

                case "--html-interactive":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    htmlInteractive = true;
                    break;
                case "--no-color":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    noColor = true;
                    break;
                case "--verbose":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    verbose = true;
                    break;
                default:
                    if (a.StartsWith('-') && a != "-")
                    {
                        return await Usage(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} licenses'").ConfigureAwait(false);
                    }

                    if (target is not null)
                    {
                        return await Usage(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    }

                    target = a;
                    break;
            }
        }

        if (suggest && explicitFormat) return await Usage(stderr, "--suggest-overrides replaces --format").ConfigureAwait(false);
        // Fail fast on unwritable output paths before discovering or hitting the network.
        foreach (var (flag, path) in emits.Select(e => ("--emit", (string?)e.Path)).Prepend(("--output", output)))
        {
            if (path is null) continue;
            var full = Path.GetFullPath(path);
            var dir = Path.GetDirectoryName(full);
            if (Directory.Exists(full) || dir is null || !Directory.Exists(dir))
            {
                await stderr.WriteLineAsync($"error: {flag} \"{path}\" is not a writable file path (parent directory must exist)").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        target ??= ".";
        var effectiveEco = ecosystem ?? "all";
        var effectiveAllowRestore = allowRestore;
        var effectiveTimeout = timeout ?? 30;
        var effectiveExcludePaths = new List<string>(excludePaths);
        var effectiveExcludePackages = new List<PackageExclusionRule>(excludePackages);
        var effectiveIgnoreDev = ignoreDevInPolicy;
        LicenseConfig? licenseCfg = null;
        string? loadedConfig = null;

        // Cache env defaults.
        if (!noCache && string.Equals(deps.GetEnvironmentVariable("TROMBA_NO_CACHE")?.Trim(), "1", StringComparison.Ordinal))
        {
            noCache = true;
        }

        if (!explicitCacheDir && !noCache && deps.GetEnvironmentVariable("TROMBA_CACHE_DIR") is { Length: > 0 } envCache)
        {
            cacheDir = envCache.Trim();
        }

        try
        {
            var located = RepoConfig.Locate(target, configPath, noConfig);

            if (located.Path is not null)
            {
                loadedConfig = located.Path;
                var cfg = located.Load(skipCatalog);
                if (skipCatalog) cfg.Licenses.Overrides.Clear();
                licenseCfg = cfg.Licenses;
                if (ecosystem is null && cfg.Ecosystem is not null) effectiveEco = cfg.Ecosystem;
                if (!allowRestore && cfg.AllowRestore == true) effectiveAllowRestore = true;
                if (timeout is null && cfg.Timeout is { } ctSec) effectiveTimeout = ctSec;
                if (!ignoreDevInPolicy && cfg.Policy.IgnoreDevInPolicy == true) effectiveIgnoreDev = true;
                if (!explicitCacheDir && !noCache && cacheDir is null && cfg.CacheDir is { Length: > 0 } cfgCache)
                {
                    cacheDir = Path.IsPathRooted(cfgCache) ? cfgCache : Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(located.Path))!, cfgCache));
                }

                if (!explicitCacheTtl && cfg.CacheTtl is { Length: > 0 } cfgTtl && GoDuration.TryParse(cfgTtl, out var parsedTtl) && parsedTtl > TimeSpan.Zero)
                {
                    cacheTtl = parsedTtl;
                }

                if (cfg.ExcludePaths is { Count: > 0 } ep)
                {
                    foreach (var p in ep)
                    {
                        if (!effectiveExcludePaths.Contains(p, StringComparer.Ordinal)) effectiveExcludePaths.Add(p);
                    }
                }

                if (cfg.ExcludePackages is { Count: > 0 } expPkg)
                {
                    foreach (var raw in expPkg)
                    {
                        if (PackageExclusionRule.Parse(raw) is { } r) effectiveExcludePackages.Add(r);
                    }
                }

                if (!explicitFailTiers && cfg.Licenses.FailOn is { Count: > 0 } fo)
                    foreach (var raw in fo)
                        failOnTiers.AddRange(LicenseTiers.ParseList(raw, "licenses.fail_on", m => new ConfigException(m)));
                if (!explicitDeny && cfg.Licenses.DenyLicenses is { Count: > 0 } dl) denyLicenses.AddRange(dl);
                if (!explicitAllow && cfg.Licenses.AllowLicenses is { Count: > 0 } al) allowLicenses.AddRange(al);
            }
        }
        catch (ConfigException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        void Log(string msg)
        {
            if (verbose) stderr.WriteLine($"[verbose] {msg}");
        }

        Func<string, string?>? restore = null;
        if (effectiveAllowRestore)
        {
            var opts = new ScanOptions { Target = target, TimeoutSeconds = effectiveTimeout, AllowRestore = true };
            var runner = deps.RestoreRunnerFactory?.Invoke(opts, Log) ?? new Restore.DotnetRestoreRunner(TimeSpan.FromSeconds(effectiveTimeout), Log);
            restore = csproj =>
            {
                try
                {
                    runner.RestoreAsync(csproj, ct).GetAwaiter().GetResult();
                    return null;
                }
                catch (Restore.RestoreException ex)
                {
                    return ex.Message;
                }
            };
        }

        DiscoveryResult disc;
        try
        {
            disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = target,
                Ecosystem = effectiveEco,
                ExcludePaths = effectiveExcludePaths,
                VerboseLog = Log,
                Restore = restore,
            });
        }
        catch (TargetException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (disc.Coverage.Assessed == 0)
        {
            await stderr.WriteLineAsync("error: no assessable NuGet or npm dependency inventories were found in target").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var (included, excludedPkgs) = FindingEngine.FilterExcludedPackages(disc.Occurrences, effectiveExcludePackages);
        disc.Coverage.ExcludedPackages = excludedPkgs;

        var scoped = included.Where(o =>
            !(prodOnly && o.IsDev == true)
            && !(excludeTests && (o.IsTestProject || TestProjectDetector.IsTestPath(o.ProjectPath)))
            && !(directOnly && o.DependencyContext != DependencyRelationships.Direct)).ToList();

        var operationalErrors = new List<OperationalError>(disc.OperationalErrors);
        var metadataSources = new List<string> { "local lockfiles & package caches" };
        if (licenseCfg?.Overrides.Count > 0) metadataSources.Add("config");
        Dictionary<string, PackageMetadata>? registryMeta = null;

        if (fetchMetadata && scoped.Count > 0)
        {
            if (!noCache && string.IsNullOrWhiteSpace(cacheDir) && deps.DefaultCacheDir?.Invoke() is { Length: > 0 } defaultCache && !DiskCache.InsideTarget(defaultCache, target))
            {
                cacheDir = defaultCache;
            }

            DiskCache? cache = !noCache && !string.IsNullOrWhiteSpace(cacheDir)
                ? new DiskCache(Path.GetFullPath(cacheDir), cacheTtl, deps.Clock)
                : null;
            using var http = deps.HttpHandler is { } h
                ? new HttpClient(h, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
                : new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
            var scanOpts = new ScanOptions { Target = target, TimeoutSeconds = effectiveTimeout };
            var registry = deps.RegistryFactory?.Invoke(scanOpts, Log) ?? new RegistryMetadataClient(
                new AdvisoryHttp(http, new HttpPolicy { Timeout = TimeSpan.FromSeconds(effectiveTimeout), Delay = deps.Delay, Clock = deps.Clock }),
                Log, deps.NuGetRegistrationBaseUrl, deps.NpmRegistryBaseUrl, cache);
            metadataSources.Add(registry.Name);

            var coords = scoped.Select(o => (o.Ecosystem, o.Name, o.ResolvedVersion)).Distinct().ToList();
            var (fetched, regErrors) = await registry.FetchVersionsAsync(coords, ct).ConfigureAwait(false);
            registryMeta = fetched;
            operationalErrors.AddRange(regErrors);
        }

        var summary = LicenseInventory.Build(
            scoped,
            failOnTiers,
            effectiveIgnoreDev || prodOnly,
            licenseCfg,
            denyLicenses,
            allowLicenses,
            deps.Clock(),
            registryMeta, captureLocations: htmlInteractive);

        foreach (var diagnostic in summary.CurationDiagnostics ?? [])
            await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(diagnostic)}").ConfigureAwait(false);

        if (summary.ExpiredExceptions is { } expired)
        {
            foreach (var e in expired)
            {
                await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(e.Message)}").ConfigureAwait(false);
            }
        }

        foreach (var e in operationalErrors)
        {
            await stderr.WriteLineAsync($"warning: [{e.Code}] {TerminalText.Sanitize(e.Scope)}: {TerminalText.Sanitize(e.Message)}").ConfigureAwait(false);
        }

        var assessmentStatus = operationalErrors.Count > 0 || disc.Coverage.Failed > 0
            ? AssessmentStatuses.Partial
            : AssessmentStatuses.Complete;
        var policyStatus = summary.PolicyViolations is { Count: > 0 } ? PolicyStatuses.Fail : PolicyStatuses.Pass;

        var report = new LicenseAuditReport
        {
            ToolVersion = ToolInfo.Version,
            ScanTimestamp = ScanPipeline.FormatTimestamp(deps.Clock()),
            TargetPath = Path.GetFullPath(target),
            ConfigPath = loadedConfig,
            AssessmentStatus = assessmentStatus,
            PolicyStatus = policyStatus,
            MetadataSources = metadataSources,
            AssessedFiles = disc.AssessedFiles,
            Coverage = disc.Coverage,
            Summary = summary,
            OperationalErrors = operationalErrors,
            ProdOnly = prodOnly,
            ExcludeTestProjects = excludeTests,
            DirectOnly = directOnly,
            FailOnLicense = failOnTiers,
            DenyLicenses = denyLicenses,
            AllowLicenses = allowLicenses,
        };

        if (suggest)
        {
            var catalog = loadedConfig is not null && licenseCfg?.OverridesFile is { } file ? RepoConfig.Companion(loadedConfig, file) : null;
            foreach (var dest in emits.Select(e => e.Path).Append(output))
            {
                if (dest is null) continue;
                var full = Path.GetFullPath(dest);
                if ((loadedConfig is not null && full.Equals(Path.GetFullPath(loadedConfig), StringComparison.OrdinalIgnoreCase))
                    || full.Equals(catalog, StringComparison.OrdinalIgnoreCase)
                    || (Path.GetFileName(Path.GetDirectoryName(full))?.Equals(".tromba", StringComparison.OrdinalIgnoreCase) == true
                        && new[] { "config.yaml", RepoConfig.CatalogName, RepoConfig.SuppressionName, RepoConfig.BaselineName }
                            .Contains(Path.GetFileName(full), StringComparer.OrdinalIgnoreCase)))
                    return await Usage(stderr, "suggestions cannot overwrite the config or license catalog").ConfigureAwait(false);
            }
        }

        var fileRenderOpts = new LicenseRenderOptions { HtmlInteractive = htmlInteractive, UseColor = false, IncludeLicenseTexts = includeTexts };
        foreach (var (fmt, path) in emits)
        {
            try
            {
                AtomicFile.WriteText(path, LicenseReportRenderer.Render(report, fmt, fileRenderOpts));
                Log($"wrote {fmt} license report atomically to {path}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await stderr.WriteLineAsync($"error: failed to write {fmt} report to \"{path}\": {ex.Message}").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        var useColor = !noColor && output is null && stdoutIsTerminal && deps.GetEnvironmentVariable("NO_COLOR") is null;
        var rendered = suggest ? Suggestions(summary) : LicenseReportRenderer.Render(report, format, new LicenseRenderOptions { HtmlInteractive = htmlInteractive, UseColor = useColor, IncludeLicenseTexts = includeTexts });
        try
        {
            if (output is not null)
            {
                AtomicFile.WriteText(output, rendered);
                Log($"wrote {format} license report atomically to {output}");
            }
            else
            {
                await stdout.WriteAsync(rendered).ConfigureAwait(false);
                await stdout.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: failed to write report: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        return ExitCodes.Compute(assessmentStatus, policyStatus);
    }

    /// <summary>One suggested override: a pattern rule for a family of plain UNKNOWN packages, or an exact rule for one package.</summary>
    internal sealed record SuggestedOverride(string Vendor, string Package, string Version, List<LicenseInventoryItem> Members, string? Detected);

    /// <summary>Override suggestions for unresolved packages, grouped by vendor prefix (npm scope) and major.minor.</summary>
    internal static List<SuggestedOverride> SuggestOverrides(IEnumerable<LicenseInventoryItem> packages)
    {
        static string Vendor(LicenseInventoryItem p)
        {
            var prefix = p.Ecosystem == Ecosystems.NuGet ? p.Name.Split('.')[0] : p.Name.Split('/')[0];
            return $"{p.Ecosystem}:{prefix}";
        }

        var rules = new List<SuggestedOverride>();
        var unresolved = packages.Where(p => LicenseTiers.IsUnknownMarker(p.License))
            .OrderBy(p => p.Name, StringComparer.Ordinal).ThenBy(p => p.ResolvedVersion, StringComparer.Ordinal);
        foreach (var group in unresolved.GroupBy(Vendor).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            // Plain UNKNOWN entries sharing a vendor prefix and major.minor collapse into one pattern rule.
            // Other markers need when: always, which requires an exact package and version. Dotless NuGet names stay exact.
            var families = group.GroupBy(p => p.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
                && (p.Ecosystem != Ecosystems.NuGet || p.Name.Contains('.')) ? MajorMinor(p.ResolvedVersion) : null);
            foreach (var family in families.OrderBy(f => f.Key is null).ThenBy(f => f.Key, StringComparer.Ordinal))
            {
                var members = family.ToList();
                if (family.Key is not null && members.Count > 1 && NamePattern(members) is { } pattern)
                {
                    rules.Add(new(group.Key, $"{members[0].Ecosystem}:{pattern}", family.Key + ".*", members, null));
                    continue;
                }
                foreach (var p in members)
                    rules.Add(new(group.Key, $"{p.Ecosystem}:{p.Name}", p.ResolvedVersion, [p],
                        p.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) ? null : p.License));
            }
        }
        return rules;
    }

    private static string Suggestions(LicenseSummary summary)
    {
        var text = new System.Text.StringBuilder();
        void Comment(string line) // keep YAML indentation; Sanitize trims it
        {
            var body = line.TrimStart(' ');
            text.Append("# ").Append(' ', line.Length - body.Length).Append(TerminalText.Sanitize(body).ReplaceLineEndings(" ")).Append('\n');
        }
        Comment("Review the original terms and replace placeholders before uncommenting. No policy exemptions.");
        Comment("licenses:");
        Comment("  overrides:");
        foreach (var group in SuggestOverrides(summary.Packages).GroupBy(r => r.Vendor))
        {
            Comment($"    # {group.Key} ({group.Sum(r => r.Members.Count)})");
            foreach (var rule in group)
            {
                if (rule.Members.Count > 1)
                {
                    Comment($"    # covers {rule.Members.Count}:");
                    foreach (var p in rule.Members) Comment($"    #   {p.Name} {p.ResolvedVersion}");
                }
                Comment($"    - package: {YamlParser.FormatScalar(rule.Package)}");
                Comment($"      version: {YamlParser.FormatScalar(rule.Version)}");
                Comment("      license: <verified-id>");
                Comment("      reason: <review-evidence>");
                Comment("      author: <reviewer>");
                Comment("      reference: <verification-reference>");
                if (rule.Detected is not null) Comment($"      # Verify {rule.Detected} before adding when: always");
            }
        }
        return text.ToString();
    }

    private static string? MajorMinor(string version)
    {
        var parts = version.Split('.', 3);
        return parts.Length == 3 && parts[0].Length > 0 && parts[1].Length > 0
            && parts[0].All(char.IsAsciiDigit) && parts[1].All(char.IsAsciiDigit) ? $"{parts[0]}.{parts[1]}" : null;
    }

    /// <summary>Narrowest pattern covering every member: the exact name, an npm scope, or the longest shared NuGet dotted prefix.</summary>
    private static string? NamePattern(List<LicenseInventoryItem> members)
    {
        var names = members.Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (names.Count == 1) return names[0];
        if (members[0].Ecosystem != Ecosystems.NuGet) return names[0].Split('/')[0] + "/*";
        var split = names.Select(n => n.Split('.')).ToList();
        var shared = 0;
        while (split.All(s => s.Length > shared + 1) && split.All(s => s[shared].Equals(split[0][shared], StringComparison.OrdinalIgnoreCase)))
            shared++;
        return shared == 0 ? null : string.Join('.', split[0].Take(shared)) + ".*";
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} licenses --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
