using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Scanning;

/// <summary>Validated scan options (CLI flags after defaults). Fields not yet consumed are carried for report parity.</summary>
public sealed class ScanOptions
{
    public string Target { get; set; } = ".";
    /// <summary>Flags given explicitly on the command line (config values never override these).</summary>
    public HashSet<string> ExplicitFlags { get; } = new(StringComparer.Ordinal);
    /// <summary>--config path (explicit); after resolution, the config actually loaded.</summary>
    public string? ProjectAnchor { get; set; }
    public string? SuppressionsFile { get; set; }
    public string? ConfigPath { get; set; }
    public bool AutomaticBaseline { get; set; }
    public string? Baseline { get; set; }
    public bool FailOnNewOnly { get; set; }
    /// <summary>Time-bounded suppressions from the repository config.</summary>
    public List<Config.SuppressionRule> Suppressions { get; set; } = [];
    public Config.LicenseConfig? LicenseConfig { get; set; }
    public bool Licenses { get; set; }
    /// <summary>License audit without vulnerability, enrichment, health, reachability or managed lookups (TUI "Licenses only").</summary>
    public bool LicensesOnly { get; set; }
    /// <summary>Asks no portal and sends nothing to one, also when the environment names one.</summary>
    public bool NoPortal { get; set; }
    /// <summary>License tiers that fail the policy (permissive, weak-copyleft, strong-copyleft, proprietary, unknown).</summary>
    public List<string> FailOnLicense { get; set; } = [];
    /// <summary>SPDX ids that always violate the license policy (--deny-license / licenses.deny_licenses).</summary>
    public List<string> DenyLicenses { get; set; } = [];
    /// <summary>SPDX ids exempt from the tier gate (--allow-license / licenses.allow_licenses).</summary>
    public List<string> AllowLicenses { get; set; } = [];
    /// <summary>--reachability: static reachability of vulnerable packages/symbols from first-party code.</summary>
    public bool Reachability { get; set; }
    /// <summary>--reachability-symbols: user-supplied advisory → vulnerable symbol map (JSON).</summary>
    public string? ReachabilitySymbols { get; set; }
    /// <summary>--hide-unreachable: display filter dropping findings proven statically unreachable.</summary>
    public bool HideUnreachable { get; set; }
    /// <summary>--ignore-unreachable-in-policy: unreachable findings do not fail severity/EPSS gates (KEV still does).</summary>
    public bool IgnoreUnreachableInPolicy { get; set; }
    /// <summary>Package-health checks (--health): malicious, deprecated, unlisted, abandoned, typosquat.</summary>
    public List<string> Health { get; set; } = [];
    /// <summary>Abandonment threshold in days (--abandoned-after).</summary>
    public int AbandonedAfterDays { get; set; } = global::Tromba.Health.PackageHealth.DefaultAbandonedAfterDays;
    /// <summary>Health kinds that fail the policy (--fail-on-health).</summary>
    public List<string> FailOnHealth { get; set; } = [];
    /// <summary>Explicitly selected managed Trivy categories (--trivy): secrets, iac, containers.</summary>
    public List<string> Trivy { get; set; } = [];
    /// <summary>Caller-supplied remote OCI image references (--image); requires --trivy containers.</summary>
    public List<string> Images { get; set; } = [];
    /// <summary>Caller-supplied local OCI image tar archives (--image-tar); requires --trivy containers.</summary>
    public List<string> ImageArchives { get; set; } = [];
    /// <summary>Caller-supplied absolute path to the Trivy executable (--trivy-path); never read from repo config.</summary>
    public string? TrivyPath { get; set; }
    /// <summary>Categories required by repository config (integrations.trivy.required); validates selection, never grants execution.</summary>
    public List<string> RequiredTrivy { get; set; } = [];
    /// <summary>Typed managed suppressions from trivy.suppressions in suppressions.yaml.</summary>
    public List<Config.ManagedSuppressionRule> ManagedSuppressions { get; set; } = [];
    /// <summary>False for non-assessment commands like fix so integrations.trivy.required never blocks native fix workflows.</summary>
    public bool EnforceRequiredManaged { get; set; } = true;
    public string Ecosystem { get; set; } = "all";
    public List<string> Sources { get; set; } = [];
    /// <summary>kev | epss, in request order.</summary>
    public List<string> Enrichments { get; set; } = [];
    /// <summary>The config file names the enrichments, "none" included.</summary>
    public bool EnrichmentsConfigured { get; set; }
    /// <summary>
    /// KEV filters and gates are meaningless without the catalog. A VEX document needs it to call an unreachable vulnerability
    /// "not affected", so it is loaded for one unless the user chose the enrichments.
    /// </summary>
    public bool NeedsKev => KevOnly || FailOnKev
        || (Reachability && !EnrichmentsConfigured && !ExplicitFlags.Contains("--enrich")
            && Emits.Select(e => e.Format).Append(Format).Any(Render.ReportFormats.IsVex));
    public bool HtmlInteractive { get; set; }
    public string Format { get; set; } = "table";
    public string ReportScope { get; set; } = "current";
    public string? Output { get; set; }
    /// <summary>--emit: extra reports rendered from the same scan (CLI only; not part of the report's effective options).</summary>
    public List<ReportEmit> Emits { get; set; } = [];
    /// <summary>--sbom-clean: a CycloneDX SBOM without vulnerabilities.</summary>
    public bool SbomClean { get; set; }
    /// <summary>--vex-author: author of an OpenVEX document (default Tromba).</summary>
    public string? VexAuthor { get; set; }
    /// <summary>--vex-sbom-serial: serialNumber of the SBOM that VEX documents refer to, when it was not written by this run.</summary>
    public string? VexSbomSerial { get; set; }
    /// <summary>--output-dir for split work-item reports (requires SplitBy).</summary>
    public string? OutputDir { get; set; }
    /// <summary>service | package.</summary>
    public string? SplitBy { get; set; }
    public string FailOn { get; set; } = "high";
    public bool FailOnUnknown { get; set; }
    public bool FailOnFixableOnly { get; set; }
    public bool IgnoreDevInPolicy { get; set; }
    public bool FailOnUnassessed { get; set; }
    public double MinCoverage { get; set; }
    public bool FilterAffectsPolicy { get; set; }
    public bool FailOnKev { get; set; }
    public double FailOnEpss { get; set; }

    public List<string> Severities { get; set; } = [];
    public string? MinSeverity { get; set; }
    public bool FixableOnly { get; set; }
    public bool UnfixableOnly { get; set; }
    public bool KevOnly { get; set; }
    public double MinEpss { get; set; }
    public bool ProdOnly { get; set; }
    public bool ExcludeOptional { get; set; }
    public bool ExcludeTestProjects { get; set; }
    public bool QuickWinsOnly { get; set; }
    public bool DirectOnly { get; set; }
    public List<string> ExcludeAdvisories { get; set; } = [];

    public string GroupBy { get; set; } = "finding";
    public string View { get; set; } = "compact";
    public string Sort { get; set; } = "cvss";
    public int Limit { get; set; }
    public string ShowCoverage { get; set; } = "summary";
    public int MaxWidth { get; set; } = 140;

    public List<string> ExcludePaths { get; set; } = [];
    public List<PackageExclusionRule> ExcludePackages { get; set; } = [];
    public int TimeoutSeconds { get; set; } = 30;
    /// <summary>Disk cache directory (null = caching off in CLI mode).</summary>
    public string? CacheDir { get; set; }
    /// <summary><see cref="CacheDir"/> comes from the repository's config, so the repository may supply what is in it.</summary>
    public bool CacheDirFromConfig { get; set; }
    /// <summary>--no-cache / TROMBA_NO_CACHE: disables caching unconditionally.</summary>
    public bool NoCache { get; set; }
    public TimeSpan CacheTtl { get; set; } = Cache.DiskCache.DefaultTtl;

    public bool CacheEnabled => !NoCache && !string.IsNullOrWhiteSpace(CacheDir);
    /// <summary>--allow-restore / config allow_restore: run 'dotnet restore' for a .csproj lacking assets and lock file.</summary>
    public bool CheckFeeds { get; set; }
    public bool AllowRestore { get; set; }
    public bool NoColor { get; set; }
    public bool Verbose { get; set; }

    /// <summary>--portal-url (or TROMBA_PORTAL_URL): Tromba Portal base URL for policy sync and scan upload.</summary>
    public string? PortalUrl { get; set; }
    /// <summary>--api-key (or TROMBA_API_KEY): Pipeline API key for Tromba Portal. Never serialized into reports.</summary>
    public string? ApiKey { get; set; }
    /// <summary>--portal-project (or TROMBA_PORTAL_PROJECT): Override project slug sent to Tromba Portal.</summary>
    public string? PortalProject { get; set; }
    /// <summary>--portal-branch (or TROMBA_PORTAL_BRANCH): Override git branch sent to Tromba Portal.</summary>
    public string? PortalBranch { get; set; }
    /// <summary>--portal-default-branch (or TROMBA_PORTAL_DEFAULT_BRANCH): Override project default branch sent to Tromba Portal.</summary>
    public string? PortalDefaultBranch { get; set; }
    /// <summary>--portal-strict (or TROMBA_PORTAL_STRICT): Fail closed (exit 2) if Portal policy sync, package check or scan upload fails.</summary>
    public bool PortalStrict { get; set; }
    /// <summary>--portal-create-project (or TROMBA_PORTAL_CREATE_PROJECT): Allow a global key to create a missing project.</summary>
    public bool PortalCreateProject { get; set; }

    public EffectiveOptions ToEffectiveOptions() => new()
    {
        Ecosystem = Ecosystem,
        Sources = Sources.Count > 0 ? [.. Sources] : null,
        Enrichments = Enrichments.Count > 0 ? [.. Enrichments] : null,
        Format = Format,
        Output = Output,
        OutputDir = OutputDir,
        SplitBy = SplitBy,
        FailOn = FailOn,
        FailOnUnknown = FailOnUnknown,
        FailOnFixableOnly = FailOnFixableOnly,
        IgnoreDevInPolicy = IgnoreDevInPolicy,
        FailOnUnassessed = FailOnUnassessed,
        MinCoverage = MinCoverage,
        FilterAffectsPolicy = FilterAffectsPolicy,
        Baseline = Baseline,
        AutomaticBaseline = AutomaticBaseline,
        SuppressionsFile = ProjectAnchor is not null && SuppressionsFile is { } rules ? Tromba.Config.RepoConfig.Companion(ProjectAnchor, rules) : null,
        LicenseCatalog = ProjectAnchor is not null && LicenseConfig?.OverridesFile is { } catalog ? Tromba.Config.RepoConfig.Companion(ProjectAnchor, catalog) : null,
        FailOnNewOnly = FailOnNewOnly,
        Licenses = Licenses,
        FailOnLicense = FailOnLicense.Count > 0 ? [.. FailOnLicense] : null,
        DenyLicenses = DenyLicenses.Count > 0 ? [.. DenyLicenses] : null,
        AllowLicenses = AllowLicenses.Count > 0 ? [.. AllowLicenses] : null,
        Reachability = Reachability,
        ReachabilitySymbols = ReachabilitySymbols,
        HideUnreachable = HideUnreachable,
        IgnoreUnreachableInPolicy = IgnoreUnreachableInPolicy,
        Health = Health.Count > 0 ? [.. Health] : null,
        AbandonedAfterDays = Health.Contains(HealthKinds.Abandoned) ? AbandonedAfterDays : 0,
        FailOnHealth = FailOnHealth.Count > 0 ? [.. FailOnHealth] : null,
        Trivy = Trivy.Count > 0 ? [.. Trivy] : null,
        Images = Images.Count > 0 ? [.. Images] : null,
        ImageArchives = ImageArchives.Count > 0 ? [.. ImageArchives] : null,
        ConfigPath = ConfigPath,
        FailOnKev = FailOnKev,
        FailOnEpss = FailOnEpss,
        Severities = Severities.Count > 0 ? [.. Severities] : null,
        MinSeverity = MinSeverity,
        FixableOnly = FixableOnly,
        UnfixableOnly = UnfixableOnly,
        KevOnly = KevOnly,
        MinEpss = MinEpss,
        ProdOnly = ProdOnly,
        ExcludeOptional = ExcludeOptional,
        ExcludeTestProjects = ExcludeTestProjects,
        QuickWinsOnly = QuickWinsOnly,
        DirectOnly = DirectOnly,
        GroupBy = GroupBy,
        View = View,
        Sort = Sort,
        Limit = Limit,
        ShowCoverage = ShowCoverage,
        MaxWidth = MaxWidth,
        ExcludePaths = [.. ExcludePaths],
        ExcludePackages = ExcludePackages.Select(p => p.Raw).ToList(),
        ExcludeAdvisories = ExcludeAdvisories.Count > 0 ? [.. ExcludeAdvisories] : null,
        AllowRestore = AllowRestore,
        CacheDir = CacheEnabled ? CacheDir : null,
        CacheTtl = CacheEnabled ? Config.GoDuration.FormatGo(CacheTtl) : null,
        TimeoutSeconds = TimeoutSeconds,
        NoColor = NoColor,
        Verbose = Verbose,
    };
}

/// <summary>One <c>--emit &lt;format&gt;=&lt;file&gt;</c> request: an extra report rendered from the same scan.</summary>
public sealed record ReportEmit(string Format, string Path, bool Full = false);
