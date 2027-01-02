using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Advisory;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Enrichment;
using Tromba.Health;
using Tromba.Managed;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Reachability;
using Tromba.Render;
using Tromba.Scanning;
using Tromba.Versioning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba doctor [target] [options]</c>: checks repository, configuration, inventory coverage, baseline,
/// cache, environment, toolchains, optional Trivy integration, and opt-in <c>--network</c> endpoint reachability
/// without running a scan or mutating the repository.
/// Preserves the focused <c>tromba doctor --trivy [--trivy-path &lt;abs-path&gt;] [--json]</c> contract.
/// </summary>
internal static class DoctorCommand
{
    public const string SchemaId = "tromba-doctor/1";
    public const int DefaultNetworkTimeoutSeconds = 15;

    public const string Help = """
        tromba doctor - check repository, environment, and scanner readiness without running a scan

        USAGE
          tromba doctor [target] [options]
          tromba doctor --trivy [--trivy-path <abs-path>] [--json]

        OPTIONS
          [target]                Repository directory or supported manifest file (default: current directory)
          --config <file>         Explicit repository config file (default: auto-discover .tromba/config.yaml)
          --no-config             Ignore project settings and companion files
          --baseline <file>       Baseline JSON report to validate (default: config path or .tromba/baseline.json)
          --cache-dir <dir>       Cache directory to inspect (default: TROMBA_CACHE_DIR, config, or per-user default)
          --trivy                 Probe managed Trivy binary resolution and version compatibility
                                  (by itself without target/other flags, outputs the focused Trivy compatibility report)
          --trivy-path <path>     Explicit absolute path to the trivy executable (never relative)
          --feeds                 Verify configured private feeds with known package probes
          --portal-url <url>      Verify Tromba Portal connectivity and API key auth (default: TROMBA_PORTAL_URL)
          --api-key <key>         Tromba Portal API key (default: TROMBA_API_KEY; never printed)
          --portal-project <slug> Project slug to probe on Tromba Portal
          --network               Accepted for compatibility (network checks always run)
          --timeout <seconds>     Per-request timeout for network probes and the update check (default: 15)
          --no-color              Disable ANSI colors (also honored via NO_COLOR env var or piped output)
          --json                  Output machine-readable JSON
          -h, --help              Show this help

        CHECKS
          target                  Target path exists and is a directory or supported manifest
          config                  Load and validate .tromba/config.yaml, license overrides, and expiry dates
          inventories             Read-only manifest/lockfile discovery and coverage (never runs dotnet restore)
          baseline                Validate baseline completeness, scope, and managed comparability (when configured)
          cache                   Verify cache directory safety (outside target) and inspect entries read-only
          environment             Report set auth/proxy/cache env var names only (never prints secret values)
          trivy                   Probe Trivy when --trivy, --trivy-path, or integrations.trivy.required is set
          toolchains              Check PATH availability of dotnet, npm, pnpm, yarn (no subprocesses)
          network                 HTTPS reachability of configured OSV/GHSA/KEV/EPSS/registries (unreachable = warn)
          update                  Compares this version with the latest GitHub release and prints the upgrade command

        EXIT CODES
          0  all required checks passed (warnings and informational notices exit 0)
          2  usage error or one or more checks failed with status 'error'

        """;

    private const string UnknownsNote =
        "Doctor does not scan files, pull images, auto-install Trivy, download DBs, or test registry credentials. Registry reachability and DB freshness for your target are unknown until a scan runs.";

    private static readonly string[] SecretEnvVars = ["GITHUB_TOKEN", "TROMBA_ADO_TOKEN", "SYSTEM_ACCESSTOKEN", "TROMBA_NUGET_TOKEN", "TROMBA_NPM_TOKEN", "TROMBA_API_KEY"];
    private static readonly string[] RuntimeEnvVars = ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "TROMBA_CACHE_DIR", "TROMBA_NO_CACHE", "TRIVY_CACHE_DIR", "NO_COLOR", "TROMBA_NUGET_FEED", "TROMBA_NPM_FEED", "TROMBA_NUGET_PROBE", "TROMBA_NPM_PROBE", "TROMBA_PORTAL_URL", "TROMBA_PORTAL_PROJECT", "TROMBA_PORTAL_BRANCH", "TROMBA_PORTAL_DEFAULT_BRANCH", "TROMBA_PORTAL_STRICT", "TROMBA_PORTAL_CREATE_PROJECT"];
    private static readonly string[] ToolchainNames = ["dotnet", "npm", "pnpm", "yarn"];

    private sealed record DoctorCheck(
        string Id,
        string Category,
        string Status,
        string Summary,
        string? Detail = null,
        string? NextStep = null);

    private const string AnsiReset = "\u001b[0m";

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, bool stdoutIsTerminal, ScanDependencies deps, CancellationToken ct)
    {
        bool checkFeeds = false;
        bool checkTrivy = false;
        bool network = false;
        bool json = false;
        bool noColor = false;
        bool noConfig = false;
        string? target = null;
        string? trivyPath = null;
        string? configPath = null;
        string? baselinePath = null;
        string? cacheDir = null;
        string? portalUrl = null;
        string? apiKey = null;
        string? portalProject = null;
        int? timeoutSeconds = null;

        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;

            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--no-config":
                    noConfig = true;
                    break;
                case "--feeds":
                    if (eq > 0) return await Usage(stderr, "--feeds takes no value");
                    checkFeeds = true;
                    break;
                case "--trivy":
                    if (eq > 0)
                    {
                        return await Usage(stderr, "--trivy in 'doctor' is a flag and takes no value").ConfigureAwait(false);
                    }

                    checkTrivy = true;
                    break;
                case "--trivy-path":
                    trivyPath = Value();
                    if (string.IsNullOrWhiteSpace(trivyPath))
                    {
                        return await Usage(stderr, "--trivy-path requires an absolute executable path").ConfigureAwait(false);
                    }

                    break;
                case "--config":
                    configPath = Value();
                    if (string.IsNullOrWhiteSpace(configPath))
                    {
                        return await Usage(stderr, "--config requires a file path").ConfigureAwait(false);
                    }

                    break;
                case "--baseline":
                    baselinePath = Value();
                    if (string.IsNullOrWhiteSpace(baselinePath))
                    {
                        return await Usage(stderr, "--baseline requires a report path").ConfigureAwait(false);
                    }

                    break;
                case "--cache-dir":
                    cacheDir = Value();
                    if (string.IsNullOrWhiteSpace(cacheDir))
                    {
                        return await Usage(stderr, "--cache-dir requires a directory path").ConfigureAwait(false);
                    }

                    break;
                case "--portal-url":
                    portalUrl = Value();
                    if (string.IsNullOrWhiteSpace(portalUrl))
                    {
                        return await Usage(stderr, "--portal-url requires a URL").ConfigureAwait(false);
                    }

                    break;
                case "--api-key":
                    apiKey = Value();
                    if (string.IsNullOrWhiteSpace(apiKey))
                    {
                        return await Usage(stderr, "--api-key requires a value").ConfigureAwait(false);
                    }

                    break;
                case "--portal-project":
                    portalProject = Value();
                    if (string.IsNullOrWhiteSpace(portalProject))
                    {
                        return await Usage(stderr, "--portal-project requires a project slug").ConfigureAwait(false);
                    }

                    break;
                case "--network":
                    if (eq > 0)
                    {
                        return await Usage(stderr, "--network does not take a value").ConfigureAwait(false);
                    }

                    network = true;
                    break;
                case "--timeout":
                {
                    var raw = Value();
                    if (string.IsNullOrWhiteSpace(raw) || !int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sec) || sec < 1)
                    {
                        return await Usage(stderr, "--timeout requires a positive integer number of seconds").ConfigureAwait(false);
                    }

                    timeoutSeconds = sec;
                    break;
                }

                case "--no-color":
                    if (eq > 0)
                    {
                        return await Usage(stderr, "--no-color does not take a value").ConfigureAwait(false);
                    }

                    noColor = true;
                    break;
                case "--json":
                    if (eq > 0)
                    {
                        return await Usage(stderr, "--json does not take a value").ConfigureAwait(false);
                    }

                    json = true;
                    break;
                default:
                    if (a.StartsWith('-'))
                    {
                        return await Usage(stderr, $"unknown argument \"{a}\"").ConfigureAwait(false);
                    }

                    if (target is not null)
                    {
                        return await Usage(stderr, $"unexpected extra positional argument \"{a}\"").ConfigureAwait(false);
                    }

                    target = a;
                    break;
            }
        }

        var useColor = stdoutIsTerminal && !noColor && string.IsNullOrEmpty(deps.GetEnvironmentVariable("NO_COLOR"));

        // Preserve exact backwards-compatible output shape for `tromba doctor --trivy [--trivy-path ...] [--json]`.
        if (noConfig && configPath is not null) return await Usage(stderr, "--config and --no-config cannot be combined").ConfigureAwait(false);
        var trivyOnlyMode = checkTrivy && !checkFeeds && target is null && !network && configPath is null && baselinePath is null && cacheDir is null && portalUrl is null && apiKey is null && portalProject is null && timeoutSeconds is null;
        if (trivyOnlyMode)
        {
            return await RunTrivyOnlyAsync(trivyPath, json, useColor, stdout, stderr, deps, ct).ConfigureAwait(false);
        }

        return await RunFullAsync(
            targetArg: target ?? ".",
            configPath: configPath,
            noConfig: noConfig,
            baselinePath: baselinePath,
            cacheDir: cacheDir,
            portalUrl: portalUrl,
            apiKey: apiKey,
            portalProject: portalProject,
            explicitTrivy: checkTrivy,
            trivyPath: trivyPath,
            network: true, // always online; --network is accepted for compatibility
            checkFeeds: checkFeeds,
            timeoutSeconds: timeoutSeconds,
            json: json,
            useColor: useColor,
            stdout: stdout,
            stderr: stderr,
            deps: deps,
            ct: ct).ConfigureAwait(false);
    }

    private static async Task<int> RunTrivyOnlyAsync(string? trivyPath, bool json, bool useColor, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        var scanner = CreateTrivyScanner(trivyPath, deps);
        TrivyProbeResult probe;
        try
        {
            probe = await scanner.EnsureProbedAsync(trivyPath, targetRoot: null, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: doctor cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (json)
        {
            await stdout.WriteAsync(FormatTrivyJson(probe)).ConfigureAwait(false);
        }
        else
        {
            await stdout.WriteAsync(FormatTrivyText(probe, useColor)).ConfigureAwait(false);
        }

        return probe.Ok ? ExitCodes.Ok : ExitCodes.OperationalError;
    }

    private static async Task<int> RunFullAsync(
        string targetArg,
        string? configPath,
        bool noConfig,
        string? baselinePath,
        string? cacheDir,
        string? portalUrl,
        string? apiKey,
        string? portalProject,
        bool explicitTrivy,
        string? trivyPath,
        bool network,
        bool checkFeeds,
        int? timeoutSeconds,
        bool json,
        bool useColor,
        TextWriter stdout,
        TextWriter stderr,
        ScanDependencies deps,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var checks = new List<DoctorCheck>();

        // 1. Target check
        var (targetCheck, fullTarget, targetDir, targetValid) = CheckTarget(targetArg);
        checks.Add(targetCheck);

        // 2. Configuration check (and effective options)
        var opts = new ScanOptions
        {
            Target = targetValid ? fullTarget : targetArg,
            ConfigPath = configPath,
            Baseline = baselinePath,
            CacheDir = cacheDir,
            TrivyPath = trivyPath,
            PortalUrl = portalUrl,
            ApiKey = apiKey,
            PortalProject = portalProject,
        };
        if (noConfig) opts.ExplicitFlags.Add("--no-config");
        if (baselinePath is not null) opts.ExplicitFlags.Add("--baseline");
        if (cacheDir is not null) opts.ExplicitFlags.Add("--cache-dir");
        if (timeoutSeconds is { } explicitTimeout)
        {
            opts.TimeoutSeconds = explicitTimeout;
            opts.ExplicitFlags.Add("--timeout");
        }

        ScanPipeline.ApplyCacheEnvironment(opts, deps.GetEnvironmentVariable);
        checks.Add(CheckConfig(opts, deps.Clock()));

        // 3. Inventories check (read-only discovery; NEVER runs dotnet restore)
        CoverageSummary? currentCoverage = null;
        bool hasNuGet = false;
        bool hasNpm = false;
        bool hasUnassessedNuGet = false;
        if (targetValid)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (deps.DoctorInventoryBudget > TimeSpan.Zero) budget.CancelAfter(deps.DoctorInventoryBudget);
            else budget.Cancel(); // CancelAfter(0) fires on a timer, which a small target can outrun
            try
            {
                var disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
                {
                    Target = fullTarget,
                    Ecosystem = opts.Ecosystem,
                    ExcludePaths = opts.ExcludePaths,
                    CancellationToken = budget.Token,
                    Restore = null,
                });
                currentCoverage = disc.Coverage;
                hasNuGet = disc.Coverage.Items.Any(i => i.Ecosystem == Ecosystems.NuGet);
                hasNpm = disc.Coverage.Items.Any(i => i.Ecosystem == Ecosystems.Npm);
                hasUnassessedNuGet = disc.Coverage.Items.Any(i => i.Ecosystem == Ecosystems.NuGet && i.Status == CoverageStatuses.Unassessed);
                checks.Add(BuildInventoryCheck(disc, opts));
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                hasNuGet = hasNpm = true;
                checks.Add(new DoctorCheck("inventories", "repository", "warn",
                    $"inventory discovery stopped after {deps.DoctorInventoryBudget.TotalSeconds:0}s; target is too large to inspect (not a repository root?)",
                    NextStep: "Run doctor from a repository root, pass the repository path, or narrow it with --exclude-path / exclude_paths."));
            }
            catch (OperationCanceledException)
            {
                await stderr.WriteLineAsync("error: doctor cancelled").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
            catch (TargetException ex)
            {
                checks.Add(new DoctorCheck("inventories", "repository", "error", ex.Message,
                    NextStep: "Pass a valid repository directory or supported manifest file."));
            }
        }
        else
        {
            checks.Add(new DoctorCheck("inventories", "repository", "skipped", "skipped because target path is invalid"));
        }

        // 4. Baseline check (only when configured or --fail-on-new-only is set)
        if (opts.Baseline is not null || opts.FailOnNewOnly)
        {
            checks.Add(CheckBaseline(opts, targetValid ? fullTarget : targetArg, currentCoverage));
        }

        // 5. Cache check (read-only; never creates directories)
        checks.Add(CheckCache(opts, targetValid ? targetDir : null, deps));

        // 6. Environment check (variable names only; NEVER prints values)
        checks.Add(CheckEnvironment(opts, deps.GetEnvironmentVariable));

        // 7. Trivy integration check
        try
        {
            checks.Add(await CheckTrivyAsync(opts, explicitTrivy, trivyPath, targetValid ? targetDir : null, deps, ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: doctor cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        // 8. Toolchains check (pure PATH lookup; zero subprocesses)
        checks.Add(CheckToolchains(opts, hasNuGet, hasNpm, hasUnassessedNuGet, deps.GetEnvironmentVariable));

        // 9. Network checks, Portal check, and update check (always; unreachable endpoints warn, bounded by --timeout)
        var portalMode = false;
        var probeTimeout = timeoutSeconds ?? (opts.ExplicitFlags.Contains("--timeout") ? opts.TimeoutSeconds : DefaultNetworkTimeoutSeconds);
        try
        {
            checks.AddRange(await CheckNetworkAsync(opts, hasNuGet, hasNpm, probeTimeout, deps, ct).ConfigureAwait(false));
            (var portalCheck, portalMode) = await CheckPortalAsync(opts, targetValid ? fullTarget : targetArg, TimeSpan.FromSeconds(probeTimeout), deps, ct).ConfigureAwait(false);
            if (portalCheck is not null)
            {
                checks.Add(portalCheck);
            }
            checks.Add(await CheckUpdateAsync(TimeSpan.FromSeconds(probeTimeout), deps, ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: doctor cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (checkFeeds)
        {
            foreach (var probe in await Feeds.FeedCheck.ProbeAsync(deps, ct))
            {
                var unverified = probe.Reason.StartsWith("set-", StringComparison.Ordinal);
                checks.Add(new DoctorCheck("feeds:" + probe.Project, "feeds", probe.Reason == "read-confirmed" ? "ok" : unverified ? "warn" : "error",
                    probe.Reason, NextStep: probe.Reason switch
                    {
                        "read-confirmed" => null,
                        "feed-not-configured" => "Set TROMBA_NUGET_FEED and/or TROMBA_NPM_FEED in a trusted profile or protected CI variable.",
                        "token-not-configured" => "Map TROMBA_NUGET_TOKEN or TROMBA_NPM_TOKEN from a secret manager or CI secret.",
                        "invalid-feed-url" or "unsupported-feed-count" => "Use up to two NuGet and one npm https://pkgs.dev.azure.com Azure Artifacts endpoint without credentials or query.",
                        "untrusted-or-missing-resource" or "invalid-service-index" => "The service index points outside the configured organization or feed. Check the feed URL.",
                        "authentication-failed" => "Token rejected. Renew a Packaging Read token for this organization.",
                        "access-denied" => "Grant this identity Feed Reader access to the feed.",
                        "unconfirmed-absence" => "Feed or probe package not found. Check the organization, project, feed and probe package names.",
                        "timeout" or "feed-unreachable" or "rate-limited" => "Feed did not answer. Check network or proxy access and retry.",
                        _ when unverified => $"Settings valid, read access unverified. Set {probe.Reason[4..]} to one known approved package per feed, comma-separated.",
                        _ => "Feed response was not usable. Check the feed URL and retry.",
                    }));
            }
        }

        var hasError = checks.Any(c => c.Status == "error");
        var hasWarn = checks.Any(c => c.Status == "warn");
        var overallStatus = hasError ? "error" : hasWarn ? "warn" : "ok";

        var displayTarget = targetValid ? fullTarget : targetArg;
        if (json)
        {
            await stdout.WriteAsync(FormatFullJson(displayTarget, overallStatus, network || checkFeeds, checks)).ConfigureAwait(false);
        }
        else
        {
            await stdout.WriteAsync(FormatFullText(displayTarget, overallStatus, network || checkFeeds, portalMode, checks, useColor)).ConfigureAwait(false);
        }

        return hasError ? ExitCodes.OperationalError : ExitCodes.Ok;
    }

    private static (DoctorCheck Check, string FullTarget, string TargetDir, bool Valid) CheckTarget(string targetArg)
    {
        string full;
        try
        {
            full = Path.GetFullPath(targetArg);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return (new DoctorCheck("target", "repository", "error", $"invalid target path \"{targetArg}\": {ex.Message}",
                NextStep: "Pass a valid directory or supported manifest file."), targetArg, ".", false);
        }

        if (Directory.Exists(full))
        {
            return (new DoctorCheck("target", "repository", "ok", $"directory \"{full}\""), full, full, true);
        }

        if (File.Exists(full))
        {
            var lower = Path.GetFileName(full).ToLowerInvariant();
            if (lower.EndsWith(".csproj", StringComparison.Ordinal) || lower is "package.json" or "packages.config" or "yarn.lock" or "pnpm-lock.yaml")
            {
                var dir = Path.GetDirectoryName(full) ?? full;
                return (new DoctorCheck("target", "repository", "ok", $"manifest file \"{full}\""), full, dir, true);
            }

            return (new DoctorCheck("target", "repository", "error",
                $"unsupported target file \"{full}\"; expected a directory, *.csproj, package.json, packages.config, yarn.lock or pnpm-lock.yaml",
                NextStep: "Pass the repository directory or a supported manifest file."), full, Path.GetDirectoryName(full) ?? full, false);
        }

        return (new DoctorCheck("target", "repository", "error", $"target path does not exist: \"{full}\"",
            NextStep: "Pass an existing repository directory or supported manifest file."), full, full, false);
    }

    private static DoctorCheck CheckConfig(ScanOptions opts, DateTimeOffset now)
    {
        var notices = new List<string>();
        string? loadedPath = null;
        var companions = new List<string>();
        try
        {
            var located = RepoConfig.Locate(opts.Target, opts.ConfigPath, opts.ExplicitFlags.Contains("--no-config"));
            if (located.Path is not null)
            {
                loadedPath = Path.GetFullPath(located.Path);
                var cfg = located.Load();
                if (cfg.SuppressionsFile is { } rules) companions.Add("suppressions=" + RepoConfig.Companion(located.Path, rules));
                if (cfg.Licenses.OverridesFile is { } catalog) companions.Add("licenses=" + RepoConfig.Companion(located.Path, catalog));
                if (!cfg.HasConfigFile) loadedPath = Path.GetDirectoryName(loadedPath);
                notices.AddRange(ConfigMerger.Apply(opts, cfg, located.Path));
            }
            else
            {
                ConfigMerger.ApplyDerivedDefaults(opts);
            }
        }
        catch (ConfigException ex)
        {
            ConfigMerger.ApplyDerivedDefaults(opts);
            return new DoctorCheck("config", "configuration", "error", ex.Message,
                NextStep: "Fix the configuration file against schemas/config.v1.schema.json.");
        }

        // Validate local advisory source paths if configured.
        foreach (var src in opts.Sources)
        {
            if (src.StartsWith("local:", StringComparison.OrdinalIgnoreCase))
            {
                var localPath = src["local:".Length..].Trim();
                if (string.IsNullOrEmpty(localPath) || (!File.Exists(localPath) && !Directory.Exists(localPath)))
                {
                    return new DoctorCheck("config", "configuration", "error",
                        $"configured local advisory source does not exist: \"{localPath}\"",
                        Detail: loadedPath is not null ? $"config: {loadedPath}" : null,
                        NextStep: "Update sources in config or verify the local OSV directory/file path.");
                }
            }
        }

        // Validate reachability symbols file if configured.
        if (opts.Reachability && opts.ReachabilitySymbols is not null)
        {
            try
            {
                _ = VulnerableSymbols.LoadUserFile(opts.ReachabilitySymbols);
            }
            catch (ReachabilitySymbolsException ex)
            {
                return new DoctorCheck("config", "configuration", "error",
                    $"invalid reachability symbols file: {ex.Message}",
                    Detail: loadedPath is not null ? $"config: {loadedPath}" : null,
                    NextStep: "Fix or remove reachability.symbols in your config.");
            }
        }

        // Check expired suppressions (native + managed) and expired license package exceptions.
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var expired = new List<string>();
        foreach (var s in opts.Suppressions)
        {
            if (IsExpired(s.Expires, today))
            {
                expired.Add(string.IsNullOrWhiteSpace(s.Package)
                    ? $"suppression {s.Id.Trim()} (expired {s.Expires.Trim()})"
                    : $"suppression {s.Id.Trim()} on {s.Package.Trim()} (expired {s.Expires.Trim()})");
            }
        }

        foreach (var ms in opts.ManagedSuppressions)
        {
            if (IsExpired(ms.Expires, today))
            {
                expired.Add($"managed suppression {ms.Category.Trim()}/{ms.Rule.Trim()} on {ms.Target.Trim()} (expired {ms.Expires.Trim()})");
            }
        }

        if (opts.LicenseConfig?.Allow is { Count: > 0 } licAllows)
        {
            foreach (var la in licAllows)
            {
                if (!string.IsNullOrWhiteSpace(la.Expires) && IsExpired(la.Expires, today))
                {
                    expired.Add($"license exception {la.Package.Trim()} (expired {la.Expires.Trim()})");
                }
            }
        }

        var parts = new List<string>
        {
            $"sources={string.Join(',', opts.Sources)}",
            $"fail-on={opts.FailOn}",
        };
        parts.AddRange(companions);
        if (opts.Enrichments.Count > 0) parts.Add($"enrich={string.Join(',', opts.Enrichments)}");
        if (opts.Health.Count > 0) parts.Add($"health={string.Join(',', opts.Health)}");
        if (opts.Licenses) parts.Add("licenses=on");
        if (opts.Reachability) parts.Add("reachability=on");
        if (opts.RequiredTrivy.Count > 0) parts.Add($"trivy.required={string.Join(',', opts.RequiredTrivy)}");

        if (expired.Count > 0 || notices.Count > 0)
        {
            var detailParts = new List<string>();
            if (loadedPath is not null) detailParts.Add($"config: {loadedPath} ({string.Join(", ", parts)})");
            detailParts.AddRange(notices);
            if (expired.Count > 0)
            {
                var sample = string.Join("; ", expired.Take(5));
                if (expired.Count > 5) sample += $"; +{expired.Count - 5} more";
                detailParts.Add($"expired rules ({expired.Count}): {sample}");
            }

            var summary = expired.Count > 0
                ? $"loaded {(loadedPath ?? "defaults")} with {expired.Count} expired rule(s)"
                : $"loaded {(loadedPath ?? "defaults")} with {notices.Count} warning(s)";
            return new DoctorCheck("config", "configuration", "warn", summary,
                Detail: string.Join(" | ", detailParts),
                NextStep: expired.Count > 0
                    ? "Renew or remove expired suppressions/license exceptions in your repository config."
                    : "Review the configuration warning above.");
        }

        if (loadedPath is not null)
        {
            return new DoctorCheck("config", "configuration", "ok",
                $"loaded \"{loadedPath}\" ({string.Join(", ", parts)})");
        }

        return new DoctorCheck("config", "configuration", "info",
            $"no {RepoConfig.FileName} found (using defaults: {string.Join(", ", parts)})",
            NextStep: $"Run '{ToolInfo.Name} init' to create a repository configuration if needed.");
    }

    private static DoctorCheck BuildInventoryCheck(DiscoveryResult disc, ScanOptions opts)
    {
        var cov = disc.Coverage;
        if (cov.Discovered == 0)
        {
            var note = opts.RequiredTrivy.Count > 0
                ? $"no NuGet or npm manifests discovered (managed Trivy categories configured: {string.Join(", ", opts.RequiredTrivy)})"
                : "no supported NuGet or npm manifests discovered";
            return new DoctorCheck("inventories", "repository", "warn", note,
                NextStep: "Verify the target directory contains *.csproj, packages.config, or package.json files (and check exclude_paths).");
        }

        var gaps = cov.Unassessed + cov.Unsupported + cov.Failed;
        var summary = $"{cov.Assessed}/{cov.Discovered} assessed ({cov.CoveragePercent.ToString("0.#", CultureInfo.InvariantCulture)}% scan coverage, {disc.Occurrences.Count} package occurrences)";
        if (gaps == 0)
        {
            return new DoctorCheck("inventories", "repository", "ok", summary);
        }

        var gapCounts = new List<string>();
        if (cov.Unassessed > 0) gapCounts.Add($"{cov.Unassessed} unassessed");
        if (cov.Unsupported > 0) gapCounts.Add($"{cov.Unsupported} unsupported");
        if (cov.Failed > 0) gapCounts.Add($"{cov.Failed} failed");
        if (cov.Excluded > 0) gapCounts.Add($"{cov.Excluded} excluded");

        var gapItems = cov.Items
            .Where(i => i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported or CoverageStatuses.Failed)
            .Take(5)
            .Select(i => $"{i.ProjectPath} ({i.Status}{(string.IsNullOrWhiteSpace(i.Reason) ? "" : ": " + i.Reason)})")
            .ToList();
        var more = gaps > gapItems.Count ? $"; +{gaps - gapItems.Count} more" : "";

        var hints = new List<string>();
        if (cov.Items.Any(i => i.Ecosystem == Ecosystems.NuGet && i.Status == CoverageStatuses.Unassessed))
        {
            hints.Add("run 'dotnet restore' (or pass --allow-restore)");
        }

        if (cov.Items.Any(i => i.Ecosystem == Ecosystems.Npm && i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported))
        {
            hints.Add("generate/upgrade lockfiles (npm install --package-lock-only, pnpm install --lockfile-only, or yarn install)");
        }

        if (opts.FailOnUnassessed)
        {
            hints.Add("note: policy.fail_on_unassessed is enabled and will fail scans until resolved");
        }
        else if (opts.MinCoverage > 0 && cov.CoveragePercent < opts.MinCoverage)
        {
            hints.Add($"note: coverage {cov.CoveragePercent:0.#}% is below policy.min_coverage ({opts.MinCoverage:0.#}%)");
        }

        return new DoctorCheck(
            "inventories",
            "repository",
            "warn",
            $"{summary}; {string.Join(", ", gapCounts)}",
            Detail: string.Join("; ", gapItems) + more,
            NextStep: hints.Count > 0 ? string.Join("; ", hints) + "." : "Inspect failed/unsupported manifests above.");
    }

    private static DoctorCheck CheckBaseline(ScanOptions opts, string fullTarget, CoverageSummary? currentCoverage)
    {
        if (opts.Baseline is null)
        {
            return new DoctorCheck("baseline", "policy", "error",
                "fail_on_new_only is enabled without a baseline file",
                NextStep: "Pass --baseline <report.json> or set 'baseline:' in .tromba/config.yaml.");
        }

        BaselineData data;
        try
        {
            data = Baseline.LoadForScan(opts.Baseline, opts.AutomaticBaseline, out var scope);
            if (scope is not null && (currentCoverage is null || !scope.Matches(fullTarget, currentCoverage)))
                return new DoctorCheck("baseline", "policy", opts.FailOnNewOnly ? "error" : "warn",
                    $"Automatic baseline '{opts.Baseline}' cannot be compared against this target and project scope.");
        }
        catch (BaselineException ex)
        {
            return new DoctorCheck("baseline", "policy", "error", ex.Message,
                NextStep: $"Generate a complete full-scope baseline: '{ToolInfo.Name} scan --report-scope full --format json --output baseline.json'.");
        }

        if (opts.FailOnNewOnly && opts.RequiredTrivy.Count > 0)
        {
            var scopes = opts.RequiredTrivy
                .Where(ManagedCategories.IsFilesystem)
                .Select(c => (ManagedEngines.Trivy, c, fullTarget))
                .ToList();
            if (scopes.Count > 0)
            {
                var incomparable = Baseline.CheckManagedComparability(scopes, data);
                if (incomparable.Count > 0)
                {
                    return new DoctorCheck("baseline", "policy", "error",
                        $"baseline \"{opts.Baseline}\" lacks comparable complete managed run(s) for {string.Join(", ", incomparable)}",
                        NextStep: $"Regenerate the baseline with --trivy {string.Join(',', opts.RequiredTrivy)} --report-scope full.");
                }
            }
        }

        var managedCount = data.ManagedRuns?.Count ?? 0;
        var extra = managedCount > 0 ? $", {managedCount} managed run(s)" : "";
        return new DoctorCheck("baseline", "policy", "ok",
            $"valid complete full {(opts.AutomaticBaseline ? "automatic " : "")}baseline \"{opts.Baseline}\" ({data.Findings.Count} native finding(s){extra})");
    }

    private static DoctorCheck CheckCache(ScanOptions opts, string? targetDir, ScanDependencies deps)
    {
        if (opts.NoCache)
        {
            return new DoctorCheck("cache", "cache", "info", "disk cache disabled (TROMBA_NO_CACHE)");
        }

        string? dir = opts.CacheDir;
        var explicitSource = opts.ExplicitFlags.Contains("--cache-dir")
            ? "--cache-dir"
            : !string.IsNullOrWhiteSpace(deps.GetEnvironmentVariable("TROMBA_CACHE_DIR"))
                ? "TROMBA_CACHE_DIR"
                : dir is not null
                    ? "config cache_dir"
                    : null;

        if (dir is null)
        {
            dir = DiskCache.DefaultUserDir(deps.GetEnvironmentVariable);
            if (dir is null)
            {
                return new DoctorCheck("cache", "cache", "info",
                    "per-user cache directory could not be resolved; scans run uncached",
                    NextStep: "Pass --cache-dir <dir> or set TROMBA_CACHE_DIR to enable caching.");
            }
        }

        string fullDir;
        try
        {
            fullDir = Path.GetFullPath(dir);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new DoctorCheck("cache", "cache", "error", $"invalid cache directory \"{dir}\": {ex.Message}",
                NextStep: "Pass a valid directory outside the repository.");
        }

        if (targetDir is not null && DiskCache.IsWithin(fullDir, targetDir))
        {
            return new DoctorCheck("cache", "cache", "error",
                $"cache directory \"{fullDir}\" lies inside scanned target \"{targetDir}\" (violates zero-mutation guarantee)",
                NextStep: "Move the cache directory outside the scanned repository.");
        }

        CacheInfo info;
        try
        {
            info = new DiskCache(fullDir, opts.CacheTtl, deps.Clock).Stats();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new DoctorCheck("cache", "cache", "error", $"cannot inspect cache \"{fullDir}\": {ex.Message}",
                NextStep: "Ensure the cache path is a readable/writable directory (not a file).");
        }

        var origin = explicitSource ?? "per-user default, shared by all repositories";
        if (!info.Exists)
        {
            return new DoctorCheck(
                "cache",
                "cache",
                "ok",
                $"ready ({origin}): \"{info.Dir}\" (will be created on first cached scan)");
        }

        var statsSummary = $"{info.ValidEntries} valid, {info.ExpiredEntries} expired, {info.CorruptEntries} corrupt ({FormatSize(info.TotalBytes)}) in \"{info.Dir}\" ({origin})";
        if (info.CorruptEntries > 0)
        {
            return new DoctorCheck("cache", "cache", "warn", statsSummary,
                NextStep: $"Run '{ToolInfo.Name} cache clean --expired-only' to remove corrupt or expired entries.");
        }

        return new DoctorCheck("cache", "cache", "ok", statsSummary);
    }

    private static DoctorCheck CheckEnvironment(ScanOptions opts, Func<string, string?> getEnv)
    {
        // Presence only: NEVER read or emit environment variable values.
        var setSecrets = SecretEnvVars.Where(v => !string.IsNullOrWhiteSpace(getEnv(v))).ToList();
        var setRuntime = RuntimeEnvVars.Where(v => !string.IsNullOrWhiteSpace(getEnv(v))).ToList();
        var allSet = setSecrets.Concat(setRuntime).ToList();

        var summary = allSet.Count > 0
            ? $"set (values redacted): {string.Join(", ", allSet)}"
            : "no Tromba auth, proxy, or cache environment variables set";

        var usesGhsa = opts.Sources.Any(s => string.Equals(s, "ghsa", StringComparison.OrdinalIgnoreCase));
        var hasGithubToken = setSecrets.Contains("GITHUB_TOKEN", StringComparer.Ordinal);
        if (usesGhsa && !hasGithubToken)
        {
            return new DoctorCheck(
                "environment",
                "environment",
                "warn",
                "ghsa source is configured without GITHUB_TOKEN (unauthenticated GitHub API limit is 60 req/hr)",
                Detail: summary,
                NextStep: "Set GITHUB_TOKEN in your environment to avoid GitHub Advisory API rate limits.");
        }

        return new DoctorCheck("environment", "environment", "ok", summary);
    }

    /// <returns>The check, null without portal settings, and whether a scan would use the portal, reachable or not.</returns>
    private static async Task<(DoctorCheck? Check, bool PortalMode)> CheckPortalAsync(
        ScanOptions opts,
        string displayTarget,
        TimeSpan timeout,
        ScanDependencies deps,
        CancellationToken ct)
    {
        var rawUrl = !string.IsNullOrWhiteSpace(opts.PortalUrl)
            ? opts.PortalUrl.Trim()
            : deps.GetEnvironmentVariable("TROMBA_PORTAL_URL")?.Trim();
        var rawKey = !string.IsNullOrWhiteSpace(opts.ApiKey)
            ? opts.ApiKey.Trim()
            : deps.GetEnvironmentVariable("TROMBA_API_KEY")?.Trim();
        var rawUserToken = deps.GetEnvironmentVariable("TROMBA_USER_TOKEN")?.Trim();

        if (string.IsNullOrWhiteSpace(rawUrl) && string.IsNullOrWhiteSpace(rawKey) && string.IsNullOrWhiteSpace(rawUserToken))
        {
            return (null, false);
        }

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return (new DoctorCheck(
                "portal",
                "integrations",
                "warn",
                string.IsNullOrWhiteSpace(rawKey)
                    ? "TROMBA_USER_TOKEN is set without TROMBA_PORTAL_URL / --portal-url"
                    : "TROMBA_API_KEY is set without TROMBA_PORTAL_URL / --portal-url",
                NextStep: "Set TROMBA_PORTAL_URL (or pass --portal-url <url>) to enable Tromba Portal sync."), false);
        }

        var portalWarnings = new List<string>();
        var context = PortalContext.Resolve(opts, displayTarget, null, deps.GetEnvironmentVariable, portalWarnings, allowUserPat: true);
        if (context is null)
        {
            return (new DoctorCheck(
                "portal",
                "integrations",
                "warn",
                portalWarnings.FirstOrDefault() ?? "portal configuration is incomplete",
                NextStep: "Set TROMBA_PORTAL_URL (http/https) with TROMBA_API_KEY (or TROMBA_USER_TOKEN for read-only policy sync)."), false);
        }

        using var http = deps.HttpHandler is { } h
            ? new HttpClient(h, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
            : new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        var probe = await PortalClient.ProbeAsync(context, http, timeout, ct).ConfigureAwait(false);
        return (new DoctorCheck("portal", "integrations", probe.Status, probe.Summary, probe.Detail, probe.NextStep), true);
    }

    private static async Task<DoctorCheck> CheckTrivyAsync(
        ScanOptions opts,
        bool explicitTrivy,
        string? trivyPath,
        string? targetDir,
        ScanDependencies deps,
        CancellationToken ct)
    {
        var required = explicitTrivy || trivyPath is not null || opts.RequiredTrivy.Count > 0;
        if (!required)
        {
            // Pure PATH lookup without spawning subprocesses when Trivy is optional.
            var resolved = TrivyProbe.ResolveExecutable(null, targetDir, deps.GetEnvironmentVariable);
            return resolved.Ok
                ? new DoctorCheck("trivy", "integrations", "info",
                    $"optional Trivy binary found on PATH at \"{resolved.ExecutablePath}\" (version not probed)",
                    NextStep: $"Run '{ToolInfo.Name} doctor --trivy' to verify version compatibility (>= {TrivyProbe.MinimumSupportedVersion}).")
                : new DoctorCheck("trivy", "integrations", "info",
                    "optional Trivy binary not found on PATH (only needed for --trivy secrets|iac|containers)");
        }

        var scanner = CreateTrivyScanner(trivyPath, deps);
        var probe = await scanner.EnsureProbedAsync(trivyPath, targetDir, ct).ConfigureAwait(false);
        if (!probe.Ok)
        {
            var reason = opts.RequiredTrivy.Count > 0
                ? $" (required by config: {string.Join(", ", opts.RequiredTrivy)})"
                : "";
            return new DoctorCheck(
                "trivy",
                "integrations",
                "error",
                $"[{probe.ProblemCode ?? "TRIVY_PROBE_FAILED"}] {probe.ProblemMessage}{reason}",
                NextStep: $"Install Trivy >= {TrivyProbe.MinimumSupportedVersion} on PATH or pass --trivy-path <absolute-path>.");
        }

        var detailParts = new List<string>();
        if (!string.IsNullOrEmpty(probe.ExecutablePath)) detailParts.Add($"executable: {probe.ExecutablePath}");
        if (opts.RequiredTrivy.Count > 0) detailParts.Add($"required categories: {string.Join(", ", opts.RequiredTrivy)}");
        if (probe.Metadata?.DbUpdatedAt is { } dbAt) detailParts.Add($"vuln DB updated: {dbAt}");
        return new DoctorCheck(
            "trivy",
            "integrations",
            "ok",
            $"Trivy {probe.Version} compatible (min {TrivyProbe.MinimumSupportedVersion})",
            Detail: detailParts.Count > 0 ? string.Join(" | ", detailParts) : null);
    }

    private static DoctorCheck CheckToolchains(
        ScanOptions opts,
        bool hasNuGet,
        bool hasNpm,
        bool hasUnassessedNuGet,
        Func<string, string?> getEnv)
    {
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var tool in ToolchainNames)
        {
            if (FindOnPath(tool, getEnv) is { } path)
            {
                found[tool] = path;
            }
        }

        var foundList = found.Count > 0
            ? string.Join(", ", found.Keys)
            : "none";

        if (opts.AllowRestore && !found.ContainsKey("dotnet"))
        {
            return new DoctorCheck(
                "toolchains",
                "environment",
                "warn",
                $"allow_restore is enabled, but 'dotnet' was not found on PATH (found: {foundList})",
                NextStep: "Install the .NET SDK or ensure 'dotnet' is on PATH.");
        }

        if (hasUnassessedNuGet && !found.ContainsKey("dotnet"))
        {
            return new DoctorCheck(
                "toolchains",
                "environment",
                "warn",
                $"unassessed NuGet project(s) present, but 'dotnet' was not found on PATH (found: {foundList})",
                NextStep: "Install the .NET SDK to restore NuGet projects.");
        }

        var neededMissing = new List<string>();
        if (hasNuGet && !found.ContainsKey("dotnet")) neededMissing.Add("dotnet");
        if (hasNpm && !found.ContainsKey("npm") && !found.ContainsKey("pnpm") && !found.ContainsKey("yarn")) neededMissing.Add("npm/pnpm/yarn");

        if (neededMissing.Count > 0)
        {
            return new DoctorCheck(
                "toolchains",
                "environment",
                "info",
                $"detected ecosystem tool(s) not on PATH: {string.Join(", ", neededMissing)} (found: {foundList}; not required for read-only scans of restored lockfiles)");
        }

        var status = found.Count > 0 ? "ok" : "info";
        var summary = found.Count > 0
            ? $"found on PATH: {foundList}"
            : "no dotnet/npm/pnpm/yarn toolchains found on PATH (not required for read-only scans)";
        return new DoctorCheck("toolchains", "environment", status, summary);
    }

    private static async Task<DoctorCheck> CheckUpdateAsync(TimeSpan timeout, ScanDependencies deps, CancellationToken ct)
    {
        try
        {
            var latest = await UpdateCommand.FetchLatestAsync(deps, timeout, ct).ConfigureAwait(false);
            if (SemVer.Compare(ToolInfo.Version, latest) >= 0)
                return new DoctorCheck("update", "update", "ok", $"{ToolInfo.Version} is up to date (latest release {latest})");
            var (channel, command) = UpdateCommand.UpgradeCommand(Environment.ProcessPath ?? "", AppContext.BaseDirectory, latest, deps.GetEnvironmentVariable);
            return new DoctorCheck("update", "update", "warn", $"{latest} is available (installed {ToolInfo.Version}, {channel})", NextStep: command);
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Text.Json.JsonException or InvalidOperationException or KeyNotFoundException
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new DoctorCheck("update", "update", "warn", "latest release could not be checked",
                Detail: ex is OperationCanceledException ? "timed out" : ex.Message, NextStep: $"Check access to api.github.com, or see {UpdateCommand.ReleasesPage}.");
        }
    }

    private static async Task<List<DoctorCheck>> CheckNetworkAsync(
        ScanOptions opts,
        bool hasNuGet,
        bool hasNpm,
        int timeoutSeconds,
        ScanDependencies deps,
        CancellationToken ct)
    {
        var probes = new List<(string Id, string Label, HttpMethod Method, string Url, string? JsonBody)>();

        if (opts.Sources.Any(s => string.Equals(s, "osv", StringComparison.OrdinalIgnoreCase)))
        {
            var baseUrl = (string.IsNullOrWhiteSpace(deps.OsvBaseUrl) ? OsvHttpProvider.DefaultBaseUrl : deps.OsvBaseUrl).Trim().TrimEnd('/');
            probes.Add(("network:osv", "OSV API", HttpMethod.Post, $"{baseUrl}/querybatch", """{"queries":[]}"""));
        }

        if (opts.Sources.Any(s => string.Equals(s, "ghsa", StringComparison.OrdinalIgnoreCase)))
        {
            var baseUrl = (string.IsNullOrWhiteSpace(deps.GhsaBaseUrl) ? GhsaProvider.DefaultBaseUrl : deps.GhsaBaseUrl).Trim().TrimEnd('/');
            probes.Add(("network:ghsa", "GitHub Advisory API", HttpMethod.Get, $"{baseUrl}/advisories?per_page=1", null));
        }

        if (opts.Enrichments.Contains(EnrichmentKinds.Kev, StringComparer.Ordinal))
        {
            var feedUrl = (string.IsNullOrWhiteSpace(deps.KevFeedUrl) ? KevEnricher.DefaultFeedUrl : deps.KevFeedUrl).Trim();
            probes.Add(("network:kev", "CISA KEV feed", HttpMethod.Head, feedUrl, null));
        }

        if (opts.Enrichments.Contains(EnrichmentKinds.Epss, StringComparer.Ordinal))
        {
            var baseUrl = (string.IsNullOrWhiteSpace(deps.EpssBaseUrl) ? EpssEnricher.DefaultBaseUrl : deps.EpssBaseUrl).Trim().TrimEnd('/');
            probes.Add(("network:epss", "FIRST EPSS API", HttpMethod.Get, $"{baseUrl}?cve=CVE-2021-44228", null));
        }

        if (opts.Health.Any(HealthKinds.NeedsRegistry))
        {
            var checkNuGet = opts.Ecosystem is "all" or "nuget" && (hasNuGet || !hasNpm);
            var checkNpm = opts.Ecosystem is "all" or "npm" && (hasNpm || !hasNuGet);
            if (checkNuGet)
            {
                var baseUrl = (string.IsNullOrWhiteSpace(deps.NuGetRegistrationBaseUrl) ? RegistryMetadataClient.DefaultNuGetBase : deps.NuGetRegistrationBaseUrl).Trim().TrimEnd('/');
                probes.Add(("network:nuget", "NuGet registry", HttpMethod.Head, $"{baseUrl}/newtonsoft.json/index.json", null));
            }

            if (checkNpm)
            {
                var baseUrl = (string.IsNullOrWhiteSpace(deps.NpmRegistryBaseUrl) ? RegistryMetadataClient.DefaultNpmBase : deps.NpmRegistryBaseUrl).Trim().TrimEnd('/');
                probes.Add(("network:npm", "npm registry", HttpMethod.Head, $"{baseUrl}/lodash", null));
            }
        }

        if (probes.Count == 0)
        {
            return
            [
                new DoctorCheck("network", "network", "info", "no remote endpoints configured (all configured sources are local)"),
            ];
        }

        using var http = deps.HttpHandler is { } h
            ? new HttpClient(h, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
            : new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"{ToolInfo.Name}/{ToolInfo.Version}");

        var results = new List<DoctorCheck>(probes.Count);
        foreach (var (id, label, method, url, jsonBody) in probes)
        {
            ct.ThrowIfCancellationRequested();
            results.Add(await ProbeEndpointAsync(http, id, label, method, url, jsonBody, timeoutSeconds, ct).ConfigureAwait(false));
        }

        return results;
    }

    private static async Task<DoctorCheck> ProbeEndpointAsync(
        HttpClient http,
        string id,
        string label,
        HttpMethod method,
        string url,
        string? jsonBody,
        int timeoutSeconds,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        var sw = Stopwatch.StartNew();

        try
        {
            using var req = new HttpRequestMessage(method, url);
            if (id == "network:ghsa")
            {
                req.Headers.Accept.ParseAdd("application/vnd.github+json");
            }

            if (jsonBody is not null)
            {
                req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
            }

            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            sw.Stop();
            var code = (int)resp.StatusCode;
            var statusDesc = $"HTTP {code} {resp.ReasonPhrase ?? resp.StatusCode.ToString()} ({sw.ElapsedMilliseconds}ms)";

            if (code is >= 200 and < 400)
            {
                return new DoctorCheck(id, "network", "ok", $"{label} reachable: {statusDesc}", Detail: url);
            }

            if (code is 401 or 403 or 429)
            {
                var next = id == "network:ghsa"
                    ? "Set GITHUB_TOKEN or wait for rate-limit reset."
                    : "Check corporate proxy authentication, firewall rules, or API rate limits.";
                return new DoctorCheck(id, "network", "warn", $"{label} returned {statusDesc}", Detail: url, NextStep: next);
            }

            return new DoctorCheck(id, "network", "error", $"{label} returned {statusDesc}",
                Detail: url,
                NextStep: "Verify service availability, corporate proxy (HTTPS_PROXY), or TLS inspection certificates.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sw.Stop();
            return new DoctorCheck(id, "network", "warn",
                $"{label} timed out after {timeoutSeconds}s",
                Detail: url,
                NextStep: "Check firewall/proxy connectivity or increase --timeout.");
        }
        catch (HttpRequestException ex)
        {
            sw.Stop();
            return new DoctorCheck(id, "network", "warn",
                $"{label} unreachable: {ex.Message}",
                Detail: url,
                NextStep: "Check DNS, TLS certificates, firewall rules, or HTTP_PROXY/HTTPS_PROXY.");
        }
        catch (UriFormatException ex)
        {
            return new DoctorCheck(id, "network", "error",
                $"{label} has an invalid endpoint URL: {ex.Message}",
                Detail: url);
        }
    }

    private static TrivyScanner CreateTrivyScanner(string? trivyPath, ScanDependencies deps)
    {
        if (deps.ManagedScannerFactory is { } factory)
        {
            var opts = new ScanOptions { Trivy = [ManagedCategories.Secrets], TrivyPath = trivyPath };
            return factory(opts, _ => { }) as TrivyScanner ?? new TrivyScanner(getEnv: deps.GetEnvironmentVariable);
        }

        return new TrivyScanner(getEnv: deps.GetEnvironmentVariable);
    }

    private static bool IsExpired(string expires, DateOnly today) =>
        DateOnly.TryParseExact(expires.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)
        && end < today;

    private static string? FindOnPath(string toolName, Func<string, string?> getEnv)
    {
        var pathEnv = getEnv("PATH") ?? "";
        var win = OperatingSystem.IsWindows();
        var sep = win ? ';' : ':';
        string[] names = win ? [$"{toolName}.exe", $"{toolName}.cmd", $"{toolName}.bat", toolName] : [toolName];
        foreach (var rawDir in pathEnv.Split(sep, StringSplitOptions.RemoveEmptyEntries))
        {
            var dir = rawDir.Trim().Trim('"');
            if (dir.Length == 0 || dir == "." || !Path.IsPathFullyQualified(dir))
            {
                continue;
            }

            foreach (var name in names)
            {
                try
                {
                    var candidate = Path.Combine(dir, name);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                }
            }
        }

        return null;
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{(bytes / 1024.0).ToString("0.0", CultureInfo.InvariantCulture)} KiB",
        _ => $"{(bytes / (1024.0 * 1024.0)).ToString("0.0", CultureInfo.InvariantCulture)} MiB",
    };

    private static string Paint(string text, string code, bool useColor) =>
        useColor ? $"\u001b[{code}m{text}{AnsiReset}" : text;

    private static string[] RenderLogoLines(bool useColor)
    {
        // Mirrors assets/brand/tromba-icon.svg: teal shield with elephant head, eyes, and curled trunk.
        string S(string t) => Paint(t, "1;36", useColor); // bright teal/cyan shield & eyes
        string E(string t) => Paint(t, "36", useColor);   // elephant silhouette
        return
        [
            $"  {S("___---___")}  ",
            $" {S("/")}  {E(".---.")}  {S("\\")} ",
            $"{S("|")} {E("(|")} {S("o o")} {E("|)")} {S("|")}",
            $" {S("\\")}  {E("\\   /")}  {S("/")} ",
            $"  {S("'.")} {E("| |_|")}{S("'")}  ",
            $"    {S("'._.'")}    ",
        ];
    }

    private static string FormatFullText(string target, string overallStatus, bool networkChecked, bool portalMode, IReadOnlyList<DoctorCheck> checks, bool useColor)
    {
        var sb = new StringBuilder();
        var logo = RenderLogoLines(useColor);
        var statusCode = overallStatus switch
        {
            "ok" => "1;32",
            "warn" => "1;33",
            _ => "1;31",
        };
        var modeText = portalMode ? "portal" : networkChecked ? "offline + network" : "offline (use --network to probe endpoints)";
        var headerLines = new[]
        {
            $"{Paint(ToolInfo.Name, "1;36", useColor)} {Paint("doctor", "1", useColor)} {Paint($"({ToolInfo.Version})", "2", useColor)}",
            Paint("NuGet & npm dependency security preflight", "2", useColor),
            $"{Paint("Target:", "2", useColor)} {TerminalText.Sanitize(target)}",
            $"{Paint("Mode:", "2", useColor)}   {Paint(modeText, portalMode || networkChecked ? "36" : "2", useColor)}",
            $"{Paint("Status:", "2", useColor)} {Paint(overallStatus, statusCode, useColor)}",
            "",
        };

        for (var i = 0; i < logo.Length; i++)
        {
            var right = headerLines[i];
            if (right.Length > 0)
            {
                sb.Append("  ").Append(logo[i]).Append("   ").Append(right);
            }
            else
            {
                sb.Append("  ").Append(logo[i].TrimEnd());
            }

            sb.AppendLine();
        }

        sb.AppendLine();

        foreach (var c in checks)
        {
            var (rawTag, tagCode) = c.Status switch
            {
                "ok" => ("[OK]  ", "1;32"),
                "warn" => ("[WARN]", "1;33"),
                "error" => ("[ERR] ", "1;31"),
                "info" => ("[INFO]", "36"),
                _ => ("[SKIP]", "2"),
            };
            sb.AppendLine($"  {Paint(rawTag, tagCode, useColor)} {Paint($"{c.Id,-14}", "1", useColor)} {TerminalText.Sanitize(c.Summary)}");
            if (!string.IsNullOrWhiteSpace(c.Detail))
            {
                sb.AppendLine($"         {"",-14} {Paint(TerminalText.Sanitize(c.Detail), "2", useColor)}");
            }

            if (!string.IsNullOrWhiteSpace(c.NextStep))
            {
                sb.AppendLine($"         {"",-14} {Paint("Next:", "36", useColor)} {TerminalText.Sanitize(c.NextStep)}");
            }
        }

        var ok = checks.Count(c => c.Status == "ok");
        var warn = checks.Count(c => c.Status == "warn");
        var err = checks.Count(c => c.Status == "error");
        var info = checks.Count(c => c.Status == "info");
        var skip = checks.Count(c => c.Status == "skipped");
        sb.AppendLine();
        sb.AppendLine(
            $"{Paint("Summary:", "1", useColor)} " +
            $"{Paint($"{ok} ok", ok > 0 ? "1;32" : "2", useColor)}, " +
            $"{Paint($"{warn} warn", warn > 0 ? "1;33" : "2", useColor)}, " +
            $"{Paint($"{err} error", err > 0 ? "1;31" : "2", useColor)}, " +
            $"{Paint($"{info} info", info > 0 ? "36" : "2", useColor)}, " +
            $"{Paint($"{skip} skipped", "2", useColor)}");
        return sb.ToString();
    }

    private static string FormatFullJson(string target, string overallStatus, bool networkChecked, IReadOnlyList<DoctorCheck> checks)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("schema", SchemaId);
            w.WriteString("toolVersion", ToolInfo.Version);
            w.WriteString("status", overallStatus);
            w.WriteString("target", target);
            w.WriteBoolean("networkChecked", networkChecked);

            w.WriteStartObject("summary");
            w.WriteNumber("ok", checks.Count(c => c.Status == "ok"));
            w.WriteNumber("warn", checks.Count(c => c.Status == "warn"));
            w.WriteNumber("error", checks.Count(c => c.Status == "error"));
            w.WriteNumber("info", checks.Count(c => c.Status == "info"));
            w.WriteNumber("skipped", checks.Count(c => c.Status == "skipped"));
            w.WriteEndObject();

            w.WriteStartArray("checks");
            foreach (var c in checks)
            {
                w.WriteStartObject();
                w.WriteString("id", c.Id);
                w.WriteString("category", c.Category);
                w.WriteString("status", c.Status);
                w.WriteString("summary", c.Summary);
                if (!string.IsNullOrWhiteSpace(c.Detail)) w.WriteString("detail", c.Detail);
                if (!string.IsNullOrWhiteSpace(c.NextStep)) w.WriteString("nextStep", c.NextStep);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    private static string FormatTrivyText(TrivyProbeResult p, bool useColor)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{Paint(ToolInfo.Name, "1;36", useColor)} {Paint("doctor --trivy", "1", useColor)}");
        sb.AppendLine($"  Status:              {(p.Ok ? Paint("ok (compatible)", "1;32", useColor) : Paint("failed", "1;31", useColor))}");
        sb.AppendLine($"  Minimum supported:   {TrivyProbe.MinimumSupportedVersion}");
        if (!string.IsNullOrEmpty(p.ExecutablePath))
        {
            sb.AppendLine($"  Executable:          {TerminalText.Sanitize(p.ExecutablePath)}");
        }

        if (!string.IsNullOrEmpty(p.Version))
        {
            sb.AppendLine($"  Detected version:    {Paint(TerminalText.Sanitize(p.Version), "1", useColor)}");
        }

        if (p.Metadata is { } md)
        {
            sb.AppendLine($"  Vulnerability DB:    {TerminalText.Sanitize(md.DbUpdatedAt ?? "unknown (not reported or not yet downloaded)")}");
            if (!string.IsNullOrEmpty(md.JavaDbUpdatedAt))
            {
                sb.AppendLine($"  Java DB:             {TerminalText.Sanitize(md.JavaDbUpdatedAt)}");
            }

            if (!string.IsNullOrEmpty(md.CheckBundleDigest))
            {
                sb.AppendLine($"  Check bundle:        {TerminalText.Sanitize(md.CheckBundleDigest)}");
            }
        }

        if (!p.Ok)
        {
            sb.AppendLine($"  Problem:             {Paint($"[{TerminalText.Sanitize(p.ProblemCode ?? "TRIVY_PROBE_FAILED")}] {TerminalText.Sanitize(p.ProblemMessage)}", "1;31", useColor)}");
            sb.AppendLine($"  Next step:           {Paint("Install Trivy >= 0.58.0 on PATH or pass --trivy-path <absolute-path>.", "36", useColor)}");
        }

        sb.AppendLine($"  Not checked:         {Paint(UnknownsNote, "2", useColor)}");
        return sb.ToString();
    }

    private static string FormatTrivyJson(TrivyProbeResult p)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("engine", ManagedEngines.Trivy);
            w.WriteString("status", p.Ok ? "ok" : "error");
            w.WriteString("minimumVersion", TrivyProbe.MinimumSupportedVersion);
            if (!string.IsNullOrEmpty(p.ExecutablePath)) w.WriteString("executablePath", p.ExecutablePath);
            if (!string.IsNullOrEmpty(p.Version)) w.WriteString("version", p.Version);
            if (p.Metadata is { } md)
            {
                w.WriteStartObject("metadata");
                if (md.DbUpdatedAt is not null) w.WriteString("dbUpdatedAt", md.DbUpdatedAt);
                if (md.JavaDbUpdatedAt is not null) w.WriteString("javaDbUpdatedAt", md.JavaDbUpdatedAt);
                if (md.CheckBundleDigest is not null) w.WriteString("checkBundleDigest", md.CheckBundleDigest);
                w.WriteEndObject();
            }

            if (!p.Ok)
            {
                w.WriteString("problemCode", p.ProblemCode ?? "TRIVY_PROBE_FAILED");
                w.WriteString("problemMessage", p.ProblemMessage ?? "trivy probe failed");
            }

            w.WriteStartArray("unknowns");
            w.WriteStringValue("registryAccess");
            w.WriteStringValue("networkReachability");
            w.WriteStringValue("targetDbFreshness");
            w.WriteEndArray();
            w.WriteString("note", UnknownsNote);
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} doctor --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
