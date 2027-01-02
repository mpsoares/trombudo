using System.Globalization;
using Tromba.Advisory;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Enrichment;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Portal;

namespace Tromba.Scanning;

public sealed class ScanOutcome
{
    public required AssessmentReport Report { get; init; }
    /// <summary>Non-fatal warnings for stderr (config notices, expired suppressions).</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];
    /// <summary>All active findings before display filters (for interactive triage).</summary>
    public List<Finding> AllActiveFindings { get; init; } = [];
    /// <summary>All active managed findings before display filters (for interactive triage and full-report export).</summary>
    public List<ManagedFinding>? AllActiveManagedFindings { get; init; }
    internal Action? RefreshBaseline { get; init; }

    public AssessmentReport FullReport()
    {
        var fullManaged = Report.Managed is null ? null : (AllActiveManagedFindings ?? Report.Managed.Findings);
        return ReportViews.Project(Report,
            FindingSorter.Sort(AllActiveFindings, Report.Metadata.EffectiveOptions.Sort), AllActiveFindings.Count, [],
            visibleManaged: fullManaged is null ? null : [.. fullManaged],
            totalManaged: fullManaged?.Count);
    }

    public void ApplySuppressions(List<Finding> remaining, IReadOnlyList<SuppressedFinding> suppressed, IReadOnlyList<SuppressionDecision> decisions)
    {
        if (suppressed.Count == 0) return;
        Report.SuppressedFindings = [.. Report.SuppressedFindings ?? [], .. suppressed];
        Report.SuppressionDecisions = [.. Report.SuppressionDecisions, .. decisions];
        if (!ReferenceEquals(remaining, AllActiveFindings))
        {
            AllActiveFindings.Clear();
            AllActiveFindings.AddRange(remaining);
        }
        RefreshBaseline?.Invoke();
        if (Report.Health is { } health && health.Checks.Contains(HealthKinds.Malicious))
        {
            Report.Health = Health.PackageHealth.Refresh(health, Health.HealthOptions.From(Report.Metadata.EffectiveOptions), AllActiveFindings);
        }
        ReportViews.Evaluate(Report, AllActiveFindings, Report.Managed is null ? null : AllActiveManagedFindings);
    }

    public List<PackageOccurrence> Occurrences { get; init; } = [];
    public List<Inventory.ContextGraph> Graphs { get; init; } = [];
    /// <summary>Portal upload summary when Tromba Portal sync succeeded.</summary>
    public PortalUploadSummary? PortalUpload { get; init; }
    /// <summary>Set when the portal decided which packages are allowed.</summary>
    public PortalPackageSummary? PortalPackages { get; init; }
    /// <summary>The portal decides which findings may be ignored, so a rule of the repository is only a request.</summary>
    public bool PortalDecidesSuppressions { get; init; }
    /// <summary>Fatal pre-scan error (target/config/baseline): caller fails fast with exit 2 and never writes --output.</summary>
    public string? FatalError { get; init; }
}

public sealed class ScanDependencies
{
    public Func<DateTimeOffset> Clock { get; init; } = () => DateTimeOffset.UtcNow;
    /// <summary>Upper bound for doctor's read-only inventory walk, so a huge non-repository target cannot stall it.</summary>
    public TimeSpan DoctorInventoryBudget { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Override provider construction (tests). Default: build from ScanOptions.Sources.</summary>
    public Func<ScanOptions, Func<DateTimeOffset>, Action<string>, IAdvisoryProvider>? ProviderFactory { get; init; }
    /// <summary>HTTP transport for network providers (tests inject a mock). Default: a per-scan SocketsHttpHandler.</summary>
    public HttpMessageHandler? HttpHandler { get; init; }
    /// <summary>Retry backoff sleep (tests inject a no-op).</summary>
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;
    /// <summary>Environment lookup (GITHUB_TOKEN).</summary>
    public Func<string, string?> GetEnvironmentVariable { get; init; } = Environment.GetEnvironmentVariable;
    /// <summary>Cache directory used when no flag, environment variable or config sets one (CLI: the per-user cache; tests: none).</summary>
    public Func<string?>? DefaultCacheDir { get; init; }
    /// <summary>Override enricher construction (tests). Default: built from ScanOptions.Enrichments.</summary>
    public Func<ScanOptions, Action<string>, IReadOnlyList<IEnricher>>? EnricherFactory { get; init; }
    public string? KevFeedUrl { get; init; }
    public string? EpssBaseUrl { get; init; }
    public string? OsvBaseUrl { get; init; }
    public string? GhsaBaseUrl { get; init; }
    public string? NuGetRegistrationBaseUrl { get; init; }
    public string? NpmRegistryBaseUrl { get; init; }
    /// <summary>Override the registry metadata source for health checks (tests).</summary>
    public Func<ScanOptions, Action<string>, Health.IRegistryMetadataSource>? RegistryFactory { get; init; }
    /// <summary>Override the opt-in restore runner (tests inject a fake; the default suite never starts dotnet restore).</summary>
    public Func<ScanOptions, Action<string>, Restore.IRestoreRunner>? RestoreRunnerFactory { get; init; }
    /// <summary>Override the subprocess runner `fix --verify` uses for restore/build/install (tests inject a fake).</summary>
    public Func<Fix.IToolRunner>? ToolRunnerFactory { get; init; }
    /// <summary>Override the managed-scanner invocation seam (tests inject a fake; ordinary tests never launch Trivy).</summary>
    public Func<ScanOptions, Action<string>, Managed.IManagedScanner>? ManagedScannerFactory { get; init; }
    /// <summary>Override the interactive AI Fix diff approval callback (tests/TUI inject a handler).</summary>
    public Func<Fix.AiFixApprovalRequest, CancellationToken, Task<bool>>? ConfirmAiFix { get; init; }
}

public static class ScanPipeline
{
    public const string ScopeDisclaimer =
        "Results apply strictly to the assessed local dependency inventories listed in this report, queried against the configured advisory source at the scan timestamp. Excluded, unassessed, unsupported, failed, and unresolved items are outside scanned coverage.";

    public const string AssessmentBoundary =
        "A finding indicates that an exact resolved package version matches a published advisory. Code reachability was not evaluated for this scan (enable with --reachability). Tromba does not evaluate exploitability or upgrade compatibility.";

    public const string AssessmentBoundaryWithReachability =
        "A finding indicates that an exact resolved package version matches a published advisory. Static reachability (--reachability) is a best-effort, conservative analysis of build outputs (NuGet IL) and source imports (npm); 'unreachable' means no static path was found, not that exploitation is impossible. Tromba does not evaluate exploitability or upgrade compatibility.";

    /// <summary>Assessment-boundary footer text matching whether reachability analysis was requested for this scan.</summary>
    public static string BoundaryFor(ScanOptions opts) => opts.Reachability ? AssessmentBoundaryWithReachability : AssessmentBoundary;

    public static string FormatTimestamp(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string? SourceRevision(string target, Func<string, string?> env)
    {
        foreach (var (root, revision) in new[] { ("GITHUB_WORKSPACE", "GITHUB_SHA"), ("BUILD_SOURCESDIRECTORY", "BUILD_SOURCEVERSION"), ("CI_PROJECT_DIR", "CI_COMMIT_SHA") })
        {
            if (env(root) is { Length: > 0 } dir && Path.IsPathFullyQualified(dir) && DiskCache.IsWithin(target, dir)
                && env(revision) is { Length: 40 or 64 } sha && sha.All(char.IsAsciiHexDigit)) return sha;
        }

        return null;
    }

    public static async Task<ScanOutcome> ExecuteAsync(ScanOptions opts, ScanDependencies deps, Action<string> verbose, CancellationToken ct,
        Action<ScanProgress>? progress = null)
    {
        ct.ThrowIfCancellationRequested();
        var tracker = progress is null ? null : new ScanProgressTracker(deps.Clock, progress);
        tracker?.Stage(ScanStage.Discovery, "Reading configuration");
        var scanTs = FormatTimestamp(deps.Clock());
        string displayTarget;
        try
        {
            displayTarget = Path.GetFullPath(opts.Target);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            displayTarget = opts.Target;
        }

        // Environment cache defaults sit between explicit flags and repository config.
        ApplyCacheEnvironment(opts, deps.GetEnvironmentVariable);

        // Repository config (explicit --config or discovered) is merged before anything reads the options.
        var warnings = new List<string>();
        RepoConfig.Located located;
        try
        {
            located = RepoConfig.Locate(opts.Target, opts.ConfigPath, opts.ExplicitFlags.Contains("--no-config"));
            if (located.Path is not null)
            {
                warnings.AddRange(ConfigMerger.Apply(opts, located.Load(opts.ExplicitFlags.Contains("--no-license-overrides")), located.Path));
                verbose($"project settings anchored at {located.Path}");
            }
            else
            {
                ConfigMerger.ApplyDerivedDefaults(opts);
            }
        }
        catch (ConfigException ex)
        {
            return Fatal("CONFIG_ERROR", opts.ConfigPath, ex.Message);
        }

        ApplyDefaultCache(opts, deps, verbose);

        if (opts.EnforceRequiredManaged && opts.RequiredTrivy.Count > 0)
        {
            var missing = opts.RequiredTrivy.Where(c => !opts.Trivy.Contains(c, StringComparer.Ordinal)).ToList();
            if (missing.Count > 0)
            {
                var needed = string.Join(',', opts.Trivy.Concat(missing).Distinct(StringComparer.Ordinal));
                return Fatal("MANAGED_SCAN_REQUIRED", opts.ConfigPath,
                    $"repository config requires managed Trivy categories ({string.Join(", ", opts.RequiredTrivy)}); re-run with --trivy {needed}");
            }
        }

        if (opts.Trivy.Count > 0)
        {
            if (opts.Trivy.Any(ManagedCategories.IsFilesystem) && !Directory.Exists(displayTarget))
            {
                return Fatal("MANAGED_TARGET_UNSUPPORTED", opts.Target,
                    $"managed filesystem categories ({string.Join(", ", opts.Trivy.Where(ManagedCategories.IsFilesystem))}) require a directory target");
            }
        }

        BaselineData? baselineData = null;
        Baseline.Scope? automaticScope = null;
        if (opts.Baseline is not null)
        {
            try
            {
                baselineData = Baseline.LoadForScan(opts.Baseline, opts.AutomaticBaseline, out automaticScope);
                verbose($"loaded baseline report from {opts.Baseline} ({baselineData.Findings.Count} native baseline findings)");
            }
            catch (BaselineException ex)
            {
                return Fatal("BASELINE_ERROR", opts.Baseline, ex.Message);
            }
        }
        else if (opts.FailOnNewOnly)
        {
            return Fatal("BASELINE_ERROR", null, "--fail-on-new-only requires --baseline <report.json> (or baseline in config)");
        }

        if (opts.Trivy.Count > 0 && baselineData is not null && opts.FailOnNewOnly)
        {
            var requestedScopes = new List<(string Engine, string Category, string Target)>();
            foreach (var cat in opts.Trivy)
            {
                if (cat == ManagedCategories.Containers)
                {
                    foreach (var img in opts.Images) requestedScopes.Add((ManagedEngines.Trivy, cat, img));
                    foreach (var tar in opts.ImageArchives) requestedScopes.Add((ManagedEngines.Trivy, cat, tar));
                }
                else
                {
                    requestedScopes.Add((ManagedEngines.Trivy, cat, displayTarget));
                }
            }

            var incomparable = Baseline.CheckManagedComparability(requestedScopes, baselineData);
            if (incomparable.Count > 0)
            {
                return Fatal("MANAGED_BASELINE_INCOMPARABLE", opts.Baseline,
                    $"--fail-on-new-only cannot compare managed scans against \"{opts.Baseline}\": baseline lacks comparable complete run(s) for {string.Join(", ", incomparable)}");
            }
        }

        List<Reachability.UserSymbolEntry> userSymbols = [];
        if (opts.Reachability && opts.ReachabilitySymbols is not null)
        {
            try
            {
                userSymbols = Reachability.VulnerableSymbols.LoadUserFile(opts.ReachabilitySymbols);
                verbose($"loaded {userSymbols.Count} reachability symbol entries from {opts.ReachabilitySymbols}");
            }
            catch (Reachability.ReachabilitySymbolsException ex)
            {
                return Fatal("REACHABILITY_SYMBOLS_ERROR", opts.ReachabilitySymbols, ex.Message);
            }
        }

        ScanOutcome Fatal(string code, string? scope, string message)
        {
            var r = new AssessmentReport
            {
                Metadata = new ReportMetadata
                {
                    SchemaVersion = ToolInfo.SchemaVersion,
                    ToolVersion = ToolInfo.Version,
                    ScanTimestamp = scanTs,
                    TargetPath = displayTarget,
                    ConfigPath = opts.ConfigPath,
                    EffectiveOptions = opts.ToEffectiveOptions(),
                    ScopeDisclaimer = ScopeDisclaimer,
                    AssessmentBoundary = BoundaryFor(opts),
                },
            };
            r.OperationalErrors.Add(new OperationalError { Code = code, Scope = scope, Message = message });
            return new ScanOutcome { Report = r, FatalError = message, Warnings = warnings };
        }

        DiskCache? cache = null;
        if (opts.CacheEnabled)
        {
            cache = new DiskCache(Path.GetFullPath(opts.CacheDir!), opts.CacheTtl, deps.Clock);
            verbose($"local disk cache enabled (dir={cache.Dir}, ttl={GoDuration.FormatGo(cache.Ttl)})");
        }

        using var gc = new GcOnExit(cache, verbose);
        using var http = CreateHttpClient(deps);
        var portalContext = opts.NoPortal ? null : PortalContext.Resolve(opts, displayTarget, SourceRevision(displayTarget, deps.GetEnvironmentVariable), deps.GetEnvironmentVariable, warnings, allowUserPat: true);
        PortalEffectivePolicy? portalPolicy = null;
        PortalPackageSummary? portalPackages = null;
        List<SuppressionRule>? portalSuppressions = null; // Null when the portal does not decide: none is used, or it gave no policy.
        var licenseExceptions = opts.LicenseConfig?.Allow?.ToList(); // Before the portal's are added.
        var checkPackages = false;
        var portalProjectMissing = false;
        var localLicenseSettings = LocalLicenseSettings(opts);
        var skipPortalUpload = false;

        ScanOutcome MissingPortalProject(PortalContext context, string? warning)
        {
            const string code = "PORTAL_PROJECT_NOT_FOUND";
            return Fatal(code, context.BaseUri.ToString(), $"[{code}] --portal-strict enabled: {warning}");
        }

        if (portalContext is not null)
        {
            // Zero-network license discovery ensures full SBOM SPDX licenses are exposed to the Portal.
            opts.Licenses = true;
            var sync = await PortalClient.FetchPolicyAsync(
                portalContext,
                http,
                PortalTimeout(opts),
                PolicyCache(opts, deps, portalContext, verbose),
                verbose,
                ct,
                deps.Delay).ConfigureAwait(false);
            var projectMissingBlocksStrict = sync.ProjectMissing && !portalContext.CreateProject;
            skipPortalUpload = portalContext.UsesUserPat || projectMissingBlocksStrict;
            if (projectMissingBlocksStrict && portalContext.Strict)
            {
                return MissingPortalProject(portalContext, sync.Warning);
            }
            if (sync.Warning is not null)
            {
                if (portalContext.Strict && sync.Degraded)
                {
                    return Fatal("PORTAL_SYNC_ERROR", portalContext.BaseUri.ToString(), $"--portal-strict enabled: {sync.Warning}");
                }
                warnings.Add(sync.Warning);
            }
            checkPackages = !sync.Degraded;
            portalProjectMissing = sync.ProjectMissing;
            if (sync.Degraded) warnings.Add(PortalClient.NotChecked);
            if (sync.Policy is not null)
            {
                portalPolicy = sync.Policy;
                portalSuppressions = PortalClient.ApplyPolicy(opts, sync.Policy, deps.Clock());
                if (opts.ExcludeAdvisories.Count > 0)
                {
                    warnings.Add($"excluded advisories are not used, because the portal decides which findings may be ignored: {string.Join(", ", opts.ExcludeAdvisories)}. Request a suppression in the portal instead");
                    opts.ExcludeAdvisories = [];
                }
            }
        }
        SuppressionOutcome Suppress(IReadOnlyList<Finding> findings) => portalSuppressions is null
            ? Suppressions.Apply(findings, opts.Suppressions, deps.Clock())
            : Suppressions.ApplyApproved(findings, portalSuppressions, opts.Suppressions, deps.Clock());

        var policy = NetworkPolicy(opts, deps, tracker);
        IAdvisoryProvider provider;
        if (deps.ProviderFactory is { } factory)
        {
            provider = factory(opts, deps.Clock, verbose);
            if (cache is not null && !opts.Sources.All(IsLocalSource))
            {
                provider = new CachedAdvisoryProvider(provider, cache, verbose, policy.AdvisoryBatch);
            }
        }
        else
        {
            provider = BuildProvider(opts, deps, http, verbose, cache, policy);
        }
        var report = new AssessmentReport
        {
            Metadata = new ReportMetadata
            {
                SchemaVersion = ToolInfo.SchemaVersion,
                ToolVersion = ToolInfo.Version,
                ScanTimestamp = scanTs,
                TargetPath = displayTarget,
                ConfigPath = opts.ConfigPath,
                AdvisorySource = opts.LicensesOnly ? "" : provider.Name,
                EffectiveOptions = opts.ToEffectiveOptions(),
                ScopeDisclaimer = ScopeDisclaimer,
                AssessmentBoundary = BoundaryFor(opts),
            },
        };

        verbose($"starting scan of target \"{opts.Target}\" (ecosystem={opts.Ecosystem}, allow-restore={(opts.AllowRestore ? "true" : "false")})");
        Func<string, string?>? restore = null;
        if (opts.AllowRestore)
        {
            var runner = deps.RestoreRunnerFactory?.Invoke(opts, verbose) ?? new Restore.DotnetRestoreRunner(TimeSpan.FromSeconds(opts.TimeoutSeconds), verbose);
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

        tracker?.Stage(ScanStage.Discovery, opts.AllowRestore ? "Finding manifests · dotnet restore enabled" : "Looking for manifests and lockfiles");
        DiscoveryResult disc;
        try
        {
            disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = opts.Target, Ecosystem = opts.Ecosystem, ExcludePaths = opts.ExcludePaths,
                VerboseLog = verbose, Restore = restore, CancellationToken = ct,
                InventoryProgress = tracker is null ? null : (done, total) => tracker.Stage(ScanStage.Inventory, "Manifest files", done, total),
            });
        }
        catch (TargetException ex)
        {
            report.OperationalErrors.Add(new OperationalError { Code = "TARGET_ERROR", Scope = opts.Target, Message = ex.Message });
            return new ScanOutcome { Report = report, FatalError = ex.Message, Warnings = warnings };
        }

        if (automaticScope is not null && !automaticScope.Matches(opts.Target, disc.Coverage))
        {
            var message = $"Automatic baseline '{opts.Baseline}' has a different target or project scope. Pass --baseline explicitly or use --no-baseline.";
            if (opts.FailOnNewOnly) return Fatal("BASELINE_ERROR", opts.Baseline, message);
            warnings.Add(message + " Skipped comparison.");
            baselineData = null;
            opts.Baseline = null;
            opts.AutomaticBaseline = false;
            report.Metadata.EffectiveOptions.Baseline = null;
            report.Metadata.EffectiveOptions.AutomaticBaseline = false;
        }
        report.Metadata.AssessedFiles = disc.AssessedFiles;
        report.Metadata.SourceRevision = SourceRevision(displayTarget, deps.GetEnvironmentVariable);
        report.Metadata.AssessmentId = ReportViews.Identity(report.Metadata);
        report.Coverage = disc.Coverage;
        report.OperationalErrors.AddRange(disc.OperationalErrors);

        if (opts.CheckFeeds)
        {
            report.Feeds = await Feeds.FeedCheck.RunAsync(disc, deps, ct);
            if (report.Feeds.ExitCode == 2)
                report.OperationalErrors.Add(new OperationalError { Code = "FEED_INCOMPLETE", Scope = opts.Target, Message = report.Feeds.Summary() });
        }

        // Opt-in, zero-network license inventory (npm lockfile metadata + local NuGet .nuspec), before package exclusion.
        if (opts.Licenses)
        {
            var ignoreDevLic = opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly);
            // The config file belongs to the repository, so only the flags may exempt dev-only packages from the portal's answer.
            bool ByFlag(string flag, bool value) => value && opts.ExplicitFlags.Contains(flag);
            var ignoreDevByFlag = ByFlag("--ignore-dev-in-policy", opts.IgnoreDevInPolicy)
                || (ByFlag("--filter-affects-policy", opts.FilterAffectsPolicy) && ByFlag("--prod-only", opts.ProdOnly));
            report.Licenses = LicenseInventory.Build(disc.Occurrences, opts.FailOnLicense, ignoreDevLic, opts.LicenseConfig, opts.DenyLicenses, opts.AllowLicenses, deps.Clock());
            warnings.AddRange(report.Licenses.CurationDiagnostics ?? []);
            if (report.Licenses.ExpiredExceptions is { } expiredLic)
            {
                warnings.AddRange(expiredLic.Select(e => e.Message));
            }

            // Only the portal knows its package decisions. Its answer replaces the verdict above, which stays as the fallback.
            if (checkPackages && report.Licenses.Packages.Count > 0)
            {
                var portalRules = new PortalLicenseRules(portalPolicy, deps.Clock());
                var check = await PortalClient.CheckPackagesAsync(portalContext!, report.Licenses.Packages.Select(p => PortalClient.ToQuestion(p, portalRules)).ToList(), portalProjectMissing,
                    http, PortalTimeout(opts), verbose, ct, deps.Delay).ConfigureAwait(false);
                if (check.Warning is not null)
                {
                    if (portalContext!.Strict)
                    {
                        return Fatal("PORTAL_SYNC_ERROR", portalContext.BaseUri.ToString(), $"--portal-strict enabled: {check.Warning}");
                    }
                    // The repository supplies the list, so a refused one must not pass as an outage.
                    if (check.Rejected)
                        report.OperationalErrors.Add(new OperationalError { Code = "PORTAL_CHECK_REJECTED", Scope = portalContext.BaseUri.ToString(), Message = check.Warning });
                    else
                        warnings.Add(check.Warning);
                }
                if (check.Answers is not null)
                {
                    portalPackages = PortalClient.ApplyAnswers(report.Licenses, check.Answers, portalRules,
                        LicenseInventory.TierOverrides(opts.LicenseConfig), ignoreDevByFlag);
                    if (ignoreDevLic && !ignoreDevByFlag) localLicenseSettings.Add(opts.IgnoreDevInPolicy ? "ignore_dev_in_policy" : "filter_affects_policy");
                    if (localLicenseSettings.Count > 0)
                    {
                        warnings.Add($"local license settings are not used, because the portal decides which packages are allowed: {string.Join(", ", localLicenseSettings)}");
                    }
                }
            }
        }

        var (queryable, excludedPkgs) = FindingEngine.FilterExcludedPackages(disc.Occurrences, opts.ExcludePackages);
        report.Coverage.ExcludedPackages = excludedPkgs;

        var hasManaged = opts.Trivy.Count > 0;
        if (report.Coverage.Assessed == 0 && !hasManaged)
        {
            report.OperationalErrors.Add(new OperationalError { Code = "NO_ASSESSABLE_PROJECTS", Scope = opts.Target, Message = "no assessable NuGet or npm dependency inventories were found in target" });
            tracker?.Stage(ScanStage.Rendering, "Preparing results");
            report.SuppressionDecisions = Suppress([]).Decisions;
            ReportViews.Evaluate(report, []);
            report.Metadata.Providers.AddRange(new QueryResult().Evidence(provider.Name, 0).Select(p => p with { CheckedAt = scanTs }));
            return new ScanOutcome { Report = report, Occurrences = disc.Occurrences, Graphs = disc.Graphs, Warnings = warnings };
        }

        var query = new QueryResult();
        var active = new List<Finding>();
        var excludedFindings = new List<Finding>();
        var excludedForPortal = new SuppressionOutcome([], [], []);
        var nativeRan = report.Coverage.Assessed > 0 && !opts.LicensesOnly;

        if (nativeRan)
        {
            var coords = queryable.Select(o => o.Coordinate).Distinct().ToList();
            verbose($"querying {provider.Name} for {coords.Count} unique package coordinates");
            var work = coords.Count * (deps.ProviderFactory is null ? Math.Max(1, opts.Sources.Count) : 1);
            tracker?.Stage(ScanStage.Advisories, "Package lookups across sources", 0, work);
            query = await provider.QueryAsync(coords, ct).ConfigureAwait(false);
            report.Metadata.Providers.AddRange(query.Evidence(provider.Name, coords.Count).Select(p => p with { CheckedAt = scanTs }));
            tracker?.Stage(ScanStage.Advisories, "Package lookups across sources", work, work, report.Metadata.Providers.Sum(p => p.CacheHits));
            ct.ThrowIfCancellationRequested();
            report.Metadata.WithdrawnFiltered = query.WithdrawnFiltered;
            report.OperationalErrors.AddRange(query.OperationalErrors);

            var all = FindingEngine.BuildFindings(queryable, query);
            if (report.Feeds is { } feeds)
                await Feeds.FeedRemediation.PlanAsync(feeds, all, provider, deps,
                    !query.Partial && !query.Failed && query.OperationalErrors.Count == 0, ct);
            var (kept, excludedAdvisories) = FindingEngine.ExcludeAdvisories(all, opts.ExcludeAdvisories);
            active = kept;
            var activeSet = active.ToHashSet();
            excludedFindings = all.Count == active.Count ? [] : all.Where(f => !activeSet.Contains(f)).ToList();
            report.Coverage.ExcludedAdvisories = excludedAdvisories;

            if (opts.Suppressions.Count > 0 || portalSuppressions is { Count: > 0 })
            {
                var sup = Suppress(active);
                report.SuppressionDecisions = sup.Decisions;
                active = sup.Active;
                report.SuppressedFindings = sup.Suppressed.Count > 0 ? sup.Suppressed : null;
                report.ExpiredSuppressions = sup.Expired.Count > 0 ? sup.Expired : null;
                warnings.AddRange(sup.Expired.Select(e => e.Message));
                var notApproved = sup.Decisions.Where(d => d.Status == "Not approved").Select(d => d.Package is null ? d.Id : $"{d.Id} ({d.Package})").ToList();
                if (notApproved.Count > 0)
                {
                    warnings.Add($"{notApproved.Count} suppression rule(s) of the repository are not approved in the portal, so their findings still count: {string.Join(", ", notApproved)}");
                }
            }

            if (portalContext is not null && portalSuppressions is null && (report.SuppressedFindings?.Count ?? 0) + excludedFindings.Count is > 0 and var hidden)
            {
                warnings.Add($"the portal's policy is not available: the repository's own suppressions and exclusions hid {hidden} finding(s) without the portal's approval");
            }

            // The portal decides what may be ignored. An advisory excluded or suppressed here was still found, so it is uploaded
            // with the same threat data as any other. The local gate uses only the active findings.
            List<Finding> toEnrich = [.. active];
            if (portalContext is not null && !skipPortalUpload)
            {
                excludedForPortal = Suppress(excludedFindings);
                toEnrich.AddRange(excludedForPortal.Active);
                toEnrich.AddRange((report.SuppressedFindings ?? []).Concat(excludedForPortal.Suppressed).Select(s => s.Finding));
            }

            // Threat intelligence runs on all active findings (before display filters) so KEV/EPSS gates see everything.
            var enrichers = deps.EnricherFactory?.Invoke(opts, verbose) ?? BuildEnrichers(opts, deps, http, verbose, cache, policy);
            var enriched = 0;
            foreach (var enricher in enrichers)
            {
                tracker?.Stage(ScanStage.Enrichment, enricher.Name, enriched, enrichers.Count, report.Metadata.Providers.Sum(p => p.CacheHits));
                (report.Metadata.EnrichmentSources ??= []).Add(enricher.Name);
                var errors = await enricher.EnrichAsync(toEnrich, ct).ConfigureAwait(false);
                report.OperationalErrors.AddRange(errors);
                var reads = enricher switch { CachedEnricher cached => cached.Reads, KevEnricher kev => kev.Reads, _ => null };
                var status = errors.Count > 0 ? AssessmentStatuses.Partial
                    : toEnrich.Any(f => EnrichmentKinds.Cves(f).Any()) ? AssessmentStatuses.Complete : "not-queried";
                report.Metadata.Providers.Add(new ProviderEvidence(enricher.Name, "enrichment", status, scanTs, reads?.Hits ?? 0, reads?.Oldest));
                enriched++;
                tracker?.Stage(ScanStage.Enrichment, enricher.Name, enriched, enrichers.Count, report.Metadata.Providers.Sum(p => p.CacheHits));
            }

            ct.ThrowIfCancellationRequested();
            tracker?.Stage(ScanStage.Analysis, "Evaluating findings and coverage", hits: report.Metadata.Providers.Sum(p => p.CacheHits));
            if (opts.Reachability)
            {
                Reachability.ReachabilityAnalyzer.Apply(toEnrich, new Reachability.ReachabilityInput
                {
                    RootDir = disc.RootDir,
                    Occurrences = disc.Occurrences,
                    Query = query,
                    UserSymbols = userSymbols,
                    Verbose = verbose,
                    Progress = (i, n, project) => tracker?.Stage(ScanStage.Analysis, $"Reachability: {project}", i, n),
                }, ct);
            }

            // Package health (supply-chain signals) over the queryable inventory and all active findings.
            if (opts.Health.Count > 0)
            {
                tracker?.Stage(ScanStage.Analysis, "Checking package health");
                Health.IRegistryMetadataSource? registry = null;
                if (opts.Health.Any(HealthKinds.NeedsRegistry))
                {
                    registry = deps.RegistryFactory?.Invoke(opts, verbose) ?? new Health.RegistryMetadataClient(
                        new AdvisoryHttp(http, policy),
                        verbose, deps.NuGetRegistrationBaseUrl, deps.NpmRegistryBaseUrl, cache);
                    (report.Metadata.EnrichmentSources ??= []).Add(registry.Name);
                }

                var (health, healthErrors) = await Health.PackageHealth.RunAsync(queryable, active,
                    Health.HealthOptions.From(report.Metadata.EffectiveOptions), registry, deps.Clock(), ct).ConfigureAwait(false);
                report.Health = health;
                report.OperationalErrors.AddRange(healthErrors);
                if (registry is not null)
                {
                    var reads = (registry as Health.RegistryMetadataClient)?.Reads;
                    report.Metadata.Providers.Add(new ProviderEvidence(registry.Name, "registry",
                        healthErrors.Count > 0 ? AssessmentStatuses.Partial : queryable.Count > 0 ? AssessmentStatuses.Complete : "not-queried",
                        scanTs, reads?.Hits ?? 0, reads?.Oldest));
                }
            }
        }
        else
        {
            report.SuppressionDecisions = Suppress([]).Decisions;
        }

        if (hasManaged)
        {
            ct.ThrowIfCancellationRequested();
            var managedScanner = deps.ManagedScannerFactory?.Invoke(opts, verbose) ?? new Managed.TrivyScanner(verbose: verbose);
            var managedRequests = new List<Managed.ManagedScanRequest>();
            foreach (var cat in opts.Trivy)
            {
                if (cat == ManagedCategories.Containers)
                {
                    foreach (var img in opts.Images)
                    {
                        managedRequests.Add(new Managed.ManagedScanRequest(ManagedEngines.Trivy, cat, img, displayTarget, [], opts.TrivyPath, IsImageArchive: false));
                    }

                    foreach (var tar in opts.ImageArchives)
                    {
                        managedRequests.Add(new Managed.ManagedScanRequest(ManagedEngines.Trivy, cat, tar, displayTarget, [], opts.TrivyPath, IsImageArchive: true));
                    }
                }
                else
                {
                    managedRequests.Add(new Managed.ManagedScanRequest(ManagedEngines.Trivy, cat, displayTarget, displayTarget, opts.ExcludePaths, opts.TrivyPath));
                }
            }

            var managedRuns = new List<ManagedRun>(managedRequests.Count);
            var managedFindings = new List<ManagedFinding>();
            for (var i = 0; i < managedRequests.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                var req = managedRequests[i];
                tracker?.Stage(ScanStage.Analysis, $"Managed Trivy ({req.Category})", i, managedRequests.Count);
                var mRes = await managedScanner.ExecuteAsync(req, ct).ConfigureAwait(false);
                managedRuns.Add(mRes.Run);
                managedFindings.AddRange(mRes.Findings);
                if (mRes.Errors is { Count: > 0 })
                {
                    report.OperationalErrors.AddRange(mRes.Errors);
                }

                report.Metadata.Providers.Add(new ProviderEvidence(
                    mRes.Run.Id, "managed", mRes.Run.Status, scanTs, 0, mRes.Run.EngineMetadata?.DbUpdatedAt));
            }

            var orderedManaged = Managed.TrivyDecoder.SortFindings(managedFindings);
            var activeManaged = orderedManaged;
            ManagedSuppressionOutcome? managedSup = null;
            if (opts.ManagedSuppressions.Count > 0)
            {
                managedSup = Suppressions.ApplyManaged(orderedManaged, opts.ManagedSuppressions, deps.Clock());
                activeManaged = managedSup.Active;
                warnings.AddRange(managedSup.Expired.Select(e => e.Message));
            }

            report.Managed = new ManagedScanSection
            {
                Runs = managedRuns,
                Findings = activeManaged,
                Metrics = ManagedMetrics.Compute(activeManaged, activeManaged.Count),
                SuppressedFindings = managedSup is { Suppressed.Count: > 0 } ? managedSup.Suppressed : null,
                ExpiredSuppressions = managedSup is { Expired.Count: > 0 } ? managedSup.Expired : null,
                SuppressionDecisions = managedSup?.Decisions ?? [],
            };

            if (!nativeRan && report.Coverage.Discovered == 0 && managedRuns.Count > 0 && managedRuns.All(r => r.Status == ManagedRunStatuses.Inapplicable))
            {
                report.OperationalErrors.Add(new OperationalError
                {
                    Code = "NO_ASSESSABLE_PROJECTS",
                    Scope = opts.Target,
                    Message = "no assessable native inventories or applicable managed IaC files were found in target",
                });
            }
        }

        var allActiveManaged = report.Managed is null ? null : new List<ManagedFinding>(report.Managed.Findings);

        var managedFailed = report.Managed?.Runs.Any(r => r.Status == ManagedRunStatuses.Failed) == true;
        var allManagedFailed = report.Managed is { Runs.Count: > 0 } ms && ms.Runs.All(r => r.Status == ManagedRunStatuses.Failed);
        var noApplicableAnywhere = !nativeRan && report.Coverage.Discovered == 0 && report.Managed is { Runs.Count: > 0 } mr && mr.Runs.All(r => r.Status == ManagedRunStatuses.Inapplicable);
        report.AssessmentStatus = (nativeRan && query.Failed && (!hasManaged || allManagedFailed)) || (!nativeRan && (allManagedFailed || noApplicableAnywhere))
            ? AssessmentStatuses.Failed
            : (nativeRan && (query.Failed || query.Partial)) || managedFailed || report.OperationalErrors.Count > 0 || report.Coverage.Failed > 0
                ? AssessmentStatuses.Partial
                : AssessmentStatuses.Complete;

        // After enrichment and assessment status, so existing findings that newly entered CISA KEV are detected
        // and incomplete/failed scans never claim missing baseline findings were resolved.
        Action? refreshBaseline = null;
        if (baselineData is not null)
        {
            var advisoryIncomplete = query.Failed || query.Partial;
            var baselinePath = opts.Baseline!;
            var assessedProjects = report.Coverage.Items
                .Where(i => i.Status == CoverageStatuses.Assessed)
                .Select(i => i.ProjectPath.Trim().Replace('\\', '/'))
                .ToHashSet(StringComparer.Ordinal);
            refreshBaseline = () =>
            {
                report.BaselineSummary = Baseline.Apply(
                    active,
                    baselineData.Findings,
                    baselinePath,
                    report.AssessmentStatus,
                    advisoryIncomplete: advisoryIncomplete,
                    assessedProjects: assessedProjects,
                    suppressed: report.SuppressedFindings?.Select(s => s.Finding).ToList(),
                    excluded: excludedFindings,
                    excludedPackages: report.Coverage.ExcludedPackages);
                if (report.Managed is not null && allActiveManaged is not null)
                {
                    report.Managed.BaselineSummary = Baseline.ApplyManaged(
                        report.Managed.Runs,
                        allActiveManaged,
                        report.Managed.SuppressedFindings,
                        baselineData);
                }
            };
            refreshBaseline();
        }

        ct.ThrowIfCancellationRequested();
        tracker?.Stage(ScanStage.Rendering, "Preparing results", hits: report.Metadata.Providers.Sum(p => p.CacheHits));
        ReportViews.Evaluate(report, active, report.Managed is null ? null : allActiveManaged);

        PortalUploadSummary? portalUpload = null;
        if (portalContext is not null && !skipPortalUpload)
        {
            var uploadActive = active.Concat(excludedForPortal.Active).ToList();
            var uploadPayload = PortalClient.BuildUploadRequest(
                portalContext,
                disc.Occurrences,
                uploadActive,
                [.. report.SuppressedFindings ?? [], .. excludedForPortal.Suppressed],
                report.Licenses,
                opts.Suppressions,
                deps.Clock(),
                portalPolicy,
                licenseExceptions,
                PortalClient.DescribeAssessment(report, uploadActive.Count, opts.LicensesOnly),
                report.Coverage.ExcludedPackages,
                report.Coverage.Items.Where(i => i.Status != CoverageStatuses.Assessed).Select(i => i.ProjectPath).Concat(disc.OtherEcosystemManifests));
            var upload = await PortalClient.PushScanAsync(
                portalContext,
                uploadPayload,
                http,
                PortalTimeout(opts),
                verbose,
                ct,
                deps.Delay).ConfigureAwait(false);
            if (upload.Warning is not null)
            {
                if (portalContext.Strict && upload.Degraded)
                {
                    if (upload.ProjectMissing)
                    {
                        return MissingPortalProject(portalContext, upload.Warning);
                    }
                    return Fatal("PORTAL_UPLOAD_ERROR", portalContext.BaseUri.ToString(), $"--portal-strict enabled: {upload.Warning}");
                }
                warnings.Add(upload.Warning);
            }
            else if (upload.Response is { } resp)
            {
                portalUpload = new PortalUploadSummary(
                    ProjectUrl: portalContext.BuildProjectUiUrl(resp.ProjectId),
                    ProjectSlug: resp.ProjectSlug,
                    ProjectId: resp.ProjectId,
                    ScanId: resp.ScanId,
                    DefaultBranchUpdated: resp.DefaultBranchUpdated,
                    PackageCount: uploadPayload.Packages.Count,
                    FindingCount: uploadPayload.Findings.Count,
                    ProjectCreated: resp.ProjectCreated);
            }
        }

        report.OperationalErrors = report.OperationalErrors
            .Select((e, i) => (e, i)).OrderBy(x => x.e.Code, StringComparer.Ordinal).ThenBy(x => x.e.Scope ?? "", StringComparer.Ordinal)
            .ThenBy(x => x.e.Message, StringComparer.Ordinal).ThenBy(x => x.i).Select(x => x.e).ToList();

        return new ScanOutcome
        {
            Report = report,
            AllActiveFindings = active,
            AllActiveManagedFindings = allActiveManaged,
            RefreshBaseline = refreshBaseline,
            Occurrences = disc.Occurrences,
            Graphs = disc.Graphs,
            PortalUpload = portalUpload,
            PortalPackages = portalPackages,
            PortalDecidesSuppressions = portalSuppressions is not null,
            Warnings = warnings,
        };
    }

    /// <summary>The repository's license settings that decide the gate, read before the portal's policy is merged into them.</summary>
    private static List<string> LocalLicenseSettings(ScanOptions opts)
    {
        var names = new List<string>();
        if (opts.FailOnLicense.Count > 0) names.Add("fail_on");
        if (opts.DenyLicenses.Count > 0) names.Add("deny_licenses");
        if (opts.AllowLicenses.Count > 0) names.Add("allow_licenses");
        if (opts.LicenseConfig?.Allow is { Count: > 0 }) names.Add("allow");
        if (opts.LicenseConfig?.Overrides is { Count: > 0 }) names.Add("overrides");
        return names;
    }

    /// <summary>One HttpClient per scan; HttpClient.Timeout is disabled because --timeout is enforced per request.</summary>
    internal static HttpClient CreateHttpClient(ScanDependencies deps) =>
        deps.HttpHandler is { } h
            ? new HttpClient(h, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
            : new HttpClient(new SocketsHttpHandler { AutomaticDecompression = System.Net.DecompressionMethods.All, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };

    public static IReadOnlyList<IEnricher> BuildEnrichers(ScanOptions opts, ScanDependencies deps, HttpClient httpClient, Action<string> verbose, DiskCache? cache = null, HttpPolicy? policy = null)
    {
        var http = new AdvisoryHttp(httpClient, policy ?? NetworkPolicy(opts, deps, null));
        IEnricher Epss()
        {
            IEnricher e = new EpssEnricher(http, verbose, deps.EpssBaseUrl);
            return cache is null ? e : new CachedEnricher(e, cache, verbose);
        }

        // A cache the scanned repository can write to could hold a catalog without the entry that matters. Same rule as the policy cache.
        var kevCache = opts.CacheDirFromConfig || (opts.CacheDir is { } dir && DiskCache.InsideTarget(dir, opts.Target)) ? null : cache;
        return opts.Enrichments.Select(e => e switch
        {
            // KEV caches the whole catalog; EPSS caches per CVE set.
            EnrichmentKinds.Kev => (IEnricher)new KevEnricher(http, verbose, deps.KevFeedUrl, kevCache),
            EnrichmentKinds.Epss => Epss(),
            _ => throw new NotSupportedException($"enrichment \"{e}\" is not supported"),
        }).ToList();
    }

    public static IAdvisoryProvider BuildProvider(ScanOptions opts, ScanDependencies deps, HttpClient httpClient, Action<string> verbose, DiskCache? cache = null, HttpPolicy? policy = null)
    {
        IAdvisoryProvider Cached(IAdvisoryProvider p) => cache is null ? p : new CachedAdvisoryProvider(p, cache, verbose, policy?.AdvisoryBatch);
        var http = new AdvisoryHttp(httpClient, policy ?? NetworkPolicy(opts, deps, null));
        var providers = new List<IAdvisoryProvider>();
        foreach (var src in opts.Sources)
        {
            if (src.StartsWith("local:", StringComparison.OrdinalIgnoreCase))
            {
                providers.Add(new LocalOsvProvider(src["local:".Length..].Trim(), deps.Clock, verbose));
            }
            else if (string.Equals(src, "osv", StringComparison.OrdinalIgnoreCase))
            {
                providers.Add(Cached(new OsvHttpProvider(http, deps.Clock, verbose, deps.OsvBaseUrl)));
            }
            else if (string.Equals(src, "ghsa", StringComparison.OrdinalIgnoreCase))
            {
                providers.Add(Cached(new GhsaProvider(http, deps.Clock, deps.GetEnvironmentVariable("GITHUB_TOKEN"), verbose, deps.GhsaBaseUrl)));
            }
            else
            {
                throw new NotSupportedException($"advisory source \"{src}\" is not supported");
            }
        }

        return CompositeProvider.Create(providers);
    }

    private static bool IsLocalSource(string s) => s.StartsWith("local:", StringComparison.OrdinalIgnoreCase);

    private static HttpPolicy NetworkPolicy(ScanOptions opts, ScanDependencies deps, ScanProgressTracker? tracker) => new()
    {
        Timeout = TimeSpan.FromSeconds(opts.TimeoutSeconds), Delay = deps.Delay, Clock = deps.Clock,
        Retrying = tracker is null ? null : tracker.Retry,
        AdvisoryBatch = tracker is null ? null : tracker.Batch,
    };

    public static bool IsTruthy(string? v) => v?.Trim().ToLowerInvariant() is "1" or "true" or "yes" or "on";

    /// <summary>TROMBA_NO_CACHE (truthy) disables and TROMBA_CACHE_DIR enables caching, unless --cache-dir/--no-cache was given.</summary>
    public static void ApplyCacheEnvironment(ScanOptions o, Func<string, string?> env)
    {
        if (o.ExplicitFlags.Contains("--cache-dir") || o.ExplicitFlags.Contains("--no-cache"))
        {
            return;
        }

        if (IsTruthy(env("TROMBA_NO_CACHE")))
        {
            o.NoCache = true;
            o.CacheDir = null;
        }
        else if (env("TROMBA_CACHE_DIR") is { } d && d.Trim().Length > 0)
        {
            o.CacheDir = d.Trim();
        }
    }

    internal static void ApplyDefaultCache(ScanOptions opts, ScanDependencies deps, Action<string> verbose)
    {
        if (opts.NoCache || opts.CacheEnabled || deps.DefaultCacheDir?.Invoke() is not { Length: > 0 } defaultCache) return;
        if (DiskCache.InsideTarget(defaultCache, opts.Target)) verbose($"per-user cache \"{defaultCache}\" lies inside the scanned target; caching disabled");
        else opts.CacheDir = defaultCache;
    }

    /// <summary>Opportunistic, bounded cache GC after a cached scan (at most once per 24h).</summary>
    private readonly struct GcOnExit(DiskCache? cache, Action<string> verbose) : IDisposable
    {
        public void Dispose()
        {
            if (cache?.MaybeGc() is { } r && (r.RemovedEntries > 0 || r.RemovedTemp > 0))
            {
                verbose($"local disk cache GC: removed {r.RemovedEntries} entries, {r.RemovedTemp} temp files ({r.FreedBytes} bytes)");
            }
        }
    }

    /// <summary>
    /// The cache for the portal's policy. The repository could commit a forged policy, so never one inside it or chosen by its
    /// config, which does not set the lifetime either.
    /// </summary>
    internal static DiskCache? PolicyCache(ScanOptions opts, ScanDependencies deps, PortalContext portal, Action<string> verbose)
    {
        if (!opts.CacheEnabled) return null;
        var dir = opts.CacheDirFromConfig ? deps.DefaultCacheDir?.Invoke() : opts.CacheDir;
        if (string.IsNullOrWhiteSpace(dir)) return null;
        if (DiskCache.InsideTarget(dir, portal.RepoRoot ?? opts.Target))
        {
            verbose($"portal policy is not cached: \"{dir}\" lies inside the repository");
            return null;
        }

        return new DiskCache(Path.GetFullPath(dir), opts.ExplicitFlags.Contains("--cache-ttl") ? opts.CacheTtl : DiskCache.DefaultTtl, deps.Clock);
    }

    /// <summary>The config file belongs to the repository. It may raise the portal timeout, not force one that skips the package check.</summary>
    internal static TimeSpan PortalTimeout(ScanOptions opts) => TimeSpan.FromSeconds(
        opts.ExplicitFlags.Contains("--timeout") ? opts.TimeoutSeconds : Math.Max(opts.TimeoutSeconds, new ScanOptions().TimeoutSeconds));
}
