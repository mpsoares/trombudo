using System.Globalization;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public enum FieldKind
{
    Text,
    Bool,
    Choice,
    Button,
}

/// <summary>One configuration-screen field: how it is shown, which CLI flag validates it and where it is saved in YAML.</summary>
public sealed class ConfigField
{
    public required string Id { get; init; }
    public required string Label { get; init; }
    public required string Section { get; init; }
    public required FieldKind Kind { get; init; }
    /// <summary>CLI flag whose parser validates the value (null: positional target, button).</summary>
    public string? Flag { get; init; }
    public string[] Choices { get; init; } = [];
    /// <summary>YAML key path for "save config" (null: not persisted).</summary>
    public string[]? ConfigKey { get; init; }
    public bool IsList { get; init; }
    public Func<ScanOptions, string> Read { get; init; } = _ => "";
    /// <summary>Bool fields: applies the value to the options after parsing (CLI flags can only switch a bool on).</summary>
    public Action<ScanOptions, bool>? Write { get; init; }
    public string Hint { get; init; } = "";
}

/// <summary>
/// The editable scan configuration. Values are strings; a scan is built by turning modified or originally explicit fields into
/// CLI arguments and running them through <see cref="ArgParser"/>, so the TUI validates exactly like the CLI does.
/// </summary>
public sealed class ConfigForm
{
    public const string Target = "target";
    public const string CacheDir = "cache-dir";
    public const string Run = "run";

    private static string B(bool v) => v ? "true" : "false";
    private static string N(double v) => v > 0 ? v.ToString("0.#####", CultureInfo.InvariantCulture) : "";
    private static string L(IEnumerable<string> v) => string.Join(",", v);

    public static readonly IReadOnlyList<ConfigField> Fields =
    [
        new() { Id = Target, Label = "Target", Section = "Scan", Kind = FieldKind.Text, Read = o => o.Target, Hint = "repository folder or manifest" },
        new() { Id = "ecosystem", Label = "Ecosystem", Section = "Scan", Kind = FieldKind.Choice, Flag = "--ecosystem", Choices = ["all", "nuget", "npm"], ConfigKey = ["ecosystem"], Read = o => o.Ecosystem },
        new() { Id = "source", Label = "Advisory sources", Section = "Scan", Kind = FieldKind.Text, Flag = "--source", ConfigKey = ["sources"], IsList = true, Read = o => L(o.Sources), Hint = "osv, ghsa, local:<path> (comma-separated)" },
        new() { Id = "enrich", Label = "Enrichments", Section = "Scan", Kind = FieldKind.Choice, Flag = "--enrich", Choices = ["none", "kev", "epss", "all"], ConfigKey = ["enrich"], IsList = true, Read = o => o.Enrichments.Count == 0 ? "none" : o.Enrichments.Count == 2 ? "all" : o.Enrichments[0] },
        new() { Id = "allow-restore", Label = "Allow dotnet restore", Section = "Scan", Kind = FieldKind.Bool, Flag = "--allow-restore", ConfigKey = ["allow_restore"], Read = o => B(o.AllowRestore), Write = (o, v) => o.AllowRestore = v },
        new() { Id = "licenses", Label = "License inventory", Section = "Scan", Kind = FieldKind.Bool, Flag = "--licenses", ConfigKey = ["licenses", "enabled"], Read = o => B(o.Licenses), Write = (o, v) => o.Licenses = v || o.FailOnLicense.Count > 0 || o.DenyLicenses.Count > 0 },
        new() { Id = "reachability", Label = "Reachability analysis", Section = "Scan", Kind = FieldKind.Bool, Flag = "--reachability", ConfigKey = ["reachability", "enabled"], Read = o => B(o.Reachability), Write = (o, v) => o.Reachability = v || o.ReachabilitySymbols is not null || o.HideUnreachable || o.IgnoreUnreachableInPolicy },
        new() { Id = "reachability-symbols", Label = "Reachability symbols", Section = "Scan", Kind = FieldKind.Text, Flag = "--reachability-symbols", ConfigKey = ["reachability", "symbols"], Read = o => o.ReachabilitySymbols ?? "", Hint = "JSON: advisory id -> vulnerable symbols" },
        new() { Id = "health", Label = "Package health", Section = "Scan", Kind = FieldKind.Text, Flag = "--health", ConfigKey = ["health", "checks"], IsList = true, Read = o => L(o.Health), Hint = "all, or malicious, deprecated, unlisted, abandoned, typosquat" },
        new() { Id = "timeout", Label = "Timeout (s)", Section = "Scan", Kind = FieldKind.Text, Flag = "--timeout", ConfigKey = ["timeout"], Read = o => o.TimeoutSeconds.ToString(CultureInfo.InvariantCulture) },
        new() { Id = "config", Label = "Config path", Section = "Scan", Kind = FieldKind.Text, Flag = "--config", Read = o => o.ConfigPath ?? "", Hint = "empty: discover .tromba/config.yaml" },
        new() { Id = CacheDir, Label = "Cache dir", Section = "Scan", Kind = FieldKind.Text, Flag = "--cache-dir", Read = o => o.CacheEnabled ? o.CacheDir! : "", Hint = "empty: caching off" },
        new() { Id = "cache-ttl", Label = "Cache TTL", Section = "Scan", Kind = FieldKind.Text, Flag = "--cache-ttl", Read = o => GoDuration.Format(o.CacheTtl) },

        new() { Id = "min-severity", Label = "Min severity", Section = "Triage filters", Kind = FieldKind.Choice, Flag = "--min-severity", Choices = ["", "low", "medium", "high", "critical"], ConfigKey = ["filters", "min_severity"], Read = o => o.MinSeverity ?? "" },
        new() { Id = "severity", Label = "Severities", Section = "Triage filters", Kind = FieldKind.Text, Flag = "--severity", IsList = true, Read = o => L(o.Severities), Hint = "exact list: critical, high, medium, low, unknown" },
        new() { Id = "fixable-only", Label = "Fixable only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--fixable-only", ConfigKey = ["filters", "fixable_only"], Read = o => B(o.FixableOnly), Write = (o, v) => o.FixableOnly = v },
        new() { Id = "unfixable-only", Label = "Unfixable only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--unfixable-only", ConfigKey = ["filters", "unfixable_only"], Read = o => B(o.UnfixableOnly), Write = (o, v) => o.UnfixableOnly = v },
        new() { Id = "quick-wins-only", Label = "Quick wins only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--quick-wins-only", ConfigKey = ["filters", "quick_wins_only"], Read = o => B(o.QuickWinsOnly), Write = (o, v) => o.QuickWinsOnly = v },
        new() { Id = "prod-only", Label = "Prod only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--prod-only", ConfigKey = ["filters", "prod_only"], Read = o => B(o.ProdOnly), Write = (o, v) => o.ProdOnly = v },
        new() { Id = "exclude-test-projects", Label = "Exclude test projects", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--exclude-test-projects", ConfigKey = ["filters", "exclude_test_projects"], Read = o => B(o.ExcludeTestProjects), Write = (o, v) => o.ExcludeTestProjects = v },
        new() { Id = "direct-only", Label = "Direct only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--direct-only", ConfigKey = ["filters", "direct_only"], Read = o => B(o.DirectOnly), Write = (o, v) => o.DirectOnly = v },
        new() { Id = "exclude-optional", Label = "Exclude optional", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--exclude-optional", ConfigKey = ["filters", "exclude_optional"], Read = o => B(o.ExcludeOptional), Write = (o, v) => o.ExcludeOptional = v },
        new() { Id = "kev-only", Label = "KEV only", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--kev-only", ConfigKey = ["filters", "kev_only"], Read = o => B(o.KevOnly), Write = (o, v) => o.KevOnly = v },
        new() { Id = "hide-unreachable", Label = "Hide unreachable", Section = "Triage filters", Kind = FieldKind.Bool, Flag = "--hide-unreachable", ConfigKey = ["reachability", "hide_unreachable"], Read = o => B(o.HideUnreachable), Write = (o, v) => o.HideUnreachable = v },
        new() { Id = "min-epss", Label = "Min EPSS (0-1)", Section = "Triage filters", Kind = FieldKind.Text, Flag = "--min-epss", ConfigKey = ["filters", "min_epss"], Read = o => N(o.MinEpss) },
        new() { Id = "group-by", Label = "Group by", Section = "Triage filters", Kind = FieldKind.Choice, Flag = "--group-by", Choices = ["package", "finding", "project"], ConfigKey = ["filters", "group_by"], Read = o => o.GroupBy },
        new() { Id = "sort", Label = "Sort", Section = "Triage filters", Kind = FieldKind.Choice, Flag = "--sort", Choices = ["cvss", "epss", "count", "package", "severity", "reachability"], ConfigKey = ["filters", "sort"], Read = o => o.Sort },

        new() { Id = "baseline", Label = "Baseline report", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--baseline", ConfigKey = ["baseline"], Read = o => o.Baseline ?? "", Hint = "previous JSON report" },
        new() { Id = "fail-on-new-only", Label = "Fail on new only", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--fail-on-new-only", ConfigKey = ["policy", "fail_on_new_only"], Read = o => B(o.FailOnNewOnly), Write = (o, v) => o.FailOnNewOnly = v },
        new() { Id = "fail-on", Label = "Fail on", Section = "Policy & baseline", Kind = FieldKind.Choice, Flag = "--fail-on", Choices = ["low", "medium", "high", "critical", "none"], ConfigKey = ["policy", "fail_on"], Read = o => o.FailOn },
        new() { Id = "fail-on-unknown", Label = "Fail on unknown", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--fail-on-unknown", ConfigKey = ["policy", "fail_on_unknown"], Read = o => B(o.FailOnUnknown), Write = (o, v) => o.FailOnUnknown = v },
        new() { Id = "fail-on-fixable-only", Label = "Fail on fixable only", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--fail-on-fixable-only", ConfigKey = ["policy", "fail_on_fixable_only"], Read = o => B(o.FailOnFixableOnly), Write = (o, v) => o.FailOnFixableOnly = v },
        new() { Id = "fail-on-kev", Label = "Fail on KEV", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--fail-on-kev", ConfigKey = ["policy", "fail_on_kev"], Read = o => B(o.FailOnKev), Write = (o, v) => o.FailOnKev = v },
        new() { Id = "fail-on-epss", Label = "Fail on EPSS (0-1)", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--fail-on-epss", ConfigKey = ["policy", "fail_on_epss"], Read = o => N(o.FailOnEpss) },
        new() { Id = "ignore-dev-in-policy", Label = "Ignore dev in policy", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--ignore-dev-in-policy", ConfigKey = ["policy", "ignore_dev_in_policy"], Read = o => B(o.IgnoreDevInPolicy), Write = (o, v) => o.IgnoreDevInPolicy = v },
        new() { Id = "ignore-unreachable-in-policy", Label = "Ignore unreachable in policy", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--ignore-unreachable-in-policy", ConfigKey = ["reachability", "ignore_unreachable_in_policy"], Read = o => B(o.IgnoreUnreachableInPolicy), Write = (o, v) => o.IgnoreUnreachableInPolicy = v },
        new() { Id = "fail-on-unassessed", Label = "Fail on unassessed", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--fail-on-unassessed", ConfigKey = ["policy", "fail_on_unassessed"], Read = o => B(o.FailOnUnassessed), Write = (o, v) => o.FailOnUnassessed = v },
        new() { Id = "min-coverage", Label = "Min coverage %", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--min-coverage", ConfigKey = ["policy", "min_coverage"], Read = o => N(o.MinCoverage) },
        new() { Id = "fail-on-license", Label = "Fail on license tiers", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--fail-on-license", ConfigKey = ["licenses", "fail_on"], IsList = true, Read = o => L(o.FailOnLicense), Hint = "permissive, weak-copyleft, strong-copyleft, proprietary, unknown" },
        new() { Id = "deny-license", Label = "Deny licenses", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--deny-license", ConfigKey = ["licenses", "deny_licenses"], IsList = true, Read = o => L(o.DenyLicenses), Hint = "SPDX ids that always fail, e.g. AGPL-3.0-only" },
        new() { Id = "allow-license", Label = "Allow licenses", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--allow-license", ConfigKey = ["licenses", "allow_licenses"], IsList = true, Read = o => L(o.AllowLicenses), Hint = "SPDX ids exempt from the tier gate" },
        new() { Id = "fail-on-health", Label = "Fail on health signals", Section = "Policy & baseline", Kind = FieldKind.Text, Flag = "--fail-on-health", ConfigKey = ["health", "fail_on"], IsList = true, Read = o => L(o.FailOnHealth), Hint = "malicious, deprecated, unlisted, abandoned, typosquat" },
        new() { Id = "filter-affects-policy", Label = "Filters affect policy", Section = "Policy & baseline", Kind = FieldKind.Bool, Flag = "--filter-affects-policy", ConfigKey = ["policy", "filter_affects_policy"], Read = o => B(o.FilterAffectsPolicy), Write = (o, v) => o.FilterAffectsPolicy = v },

        new() { Id = "exclude-path", Label = "Exclude paths", Section = "Exclusions", Kind = FieldKind.Text, Flag = "--exclude-path", ConfigKey = ["exclude_paths"], IsList = true, Read = o => L(o.ExcludePaths), Hint = "globs, comma-separated" },
        new() { Id = "exclude-package", Label = "Exclude packages", Section = "Exclusions", Kind = FieldKind.Text, Flag = "--exclude-package", ConfigKey = ["exclude_packages"], IsList = true, Read = o => L(o.ExcludePackages.Select(p => p.Raw)), Hint = "nuget:<glob> or npm:<glob>" },
        new() { Id = "exclude-advisory", Label = "Exclude advisories", Section = "Exclusions", Kind = FieldKind.Text, Flag = "--exclude-advisory", ConfigKey = ["exclude_advisories"], IsList = true, Read = o => L(o.ExcludeAdvisories) },

        // Run-only managed scanner options: ConfigKey is intentionally null so binary paths and opt-in flags are never saved to source control.
        new() { Id = "trivy", Label = "Trivy categories", Section = "Managed scanners (per run)", Kind = FieldKind.Text, Flag = "--trivy", IsList = true, Read = o => L(o.Trivy), Hint = "secrets, iac, containers (per-run opt-in; never saved)" },
        new() { Id = "image", Label = "Container images", Section = "Managed scanners (per run)", Kind = FieldKind.Text, Flag = "--image", IsList = true, Read = o => L(o.Images), Hint = "remote OCI refs, comma-separated (requires containers)" },
        new() { Id = "image-tar", Label = "Image tar archives", Section = "Managed scanners (per run)", Kind = FieldKind.Text, Flag = "--image-tar", IsList = true, Read = o => L(o.ImageArchives), Hint = "local OCI tar paths, comma-separated (requires containers)" },
        new() { Id = "trivy-path", Label = "Trivy executable", Section = "Managed scanners (per run)", Kind = FieldKind.Text, Flag = "--trivy-path", Read = o => o.TrivyPath ?? "", Hint = "absolute path to trivy binary (never saved)" },

        new() { Id = "check-feeds", Label = "Check private feeds", Section = "Private feeds (per run)", Kind = FieldKind.Bool, Flag = "--check-feeds", Read = o => B(o.CheckFeeds), Write = (o, v) => o.CheckFeeds = v, Hint = "Use trusted Azure Artifacts environment settings" },

        // Run-only AI Fix options: Flag and ConfigKey are intentionally null so AI choices and credentials are never saved or passed to scan.
        new() { Id = "ai-provider", Label = "AI provider", Section = "AI Fix (per run)", Kind = FieldKind.Choice, Choices = ["off", "portal", "direct"], Read = _ => "off", Hint = "off, portal (PAT), or direct (OpenAI-compatible); never saved" },
        new() { Id = "ai-scope", Label = "AI scope", Section = "AI Fix (per run)", Kind = FieldKind.Choice, Choices = ["upgrades", "security", "all"], Read = _ => "upgrades", Hint = "upgrades (compile repair), security, or all" },
        new() { Id = "ai-max-upgrade", Label = "AI upgrade limit", Section = "AI Fix (per run)", Kind = FieldKind.Choice, Choices = ["patch", "minor", "major"], Read = _ => "minor", Hint = "maximum deterministic upgrade level" },
        new() { Id = "ai-security-source", Label = "AI security source", Section = "AI Fix (per run)", Kind = FieldKind.Choice, Choices = ["auto", "portal", "local-diff"], Read = _ => "auto", Hint = "auto (portal then local-diff), portal, or local-diff" },
        new() { Id = "ai-portal-project", Label = "AI portal project", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "Portal project slug (or TROMBA_PORTAL_PROJECT)" },
        new() { Id = "ai-target-branch", Label = "AI branch / base", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "optional Git base branch/ref for local-diff" },
        new() { Id = "ai-findings", Label = "AI finding IDs", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "optional comma-separated Portal finding UUIDs" },
        new() { Id = "ai-portal-url", Label = "AI portal URL", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "Portal base URL (or TROMBA_PORTAL_URL)" },
        new() { Id = "ai-endpoint", Label = "AI direct endpoint", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "OpenAI-compatible base URL (https:// or loopback http://)" },
        new() { Id = "ai-model", Label = "AI direct model", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "", Hint = "model name for direct provider (or TROMBA_AI_MODEL)" },
        new() { Id = "ai-tests", Label = "AI test mode", Section = "AI Fix (per run)", Kind = FieldKind.Choice, Choices = ["auto", "require", "skip"], Read = _ => "auto", Hint = "auto-detect tests, require tests, or skip tests" },
        new() { Id = "ai-max-retries", Label = "AI max retries", Section = "AI Fix (per run)", Kind = FieldKind.Text, Read = _ => "2", Hint = "0-3 AI repair attempts per phase" },

        new() { Id = Run, Label = "[ Run scan ]", Section = "", Kind = FieldKind.Button },
    ];

    private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);
    private readonly HashSet<string> _explicitFlags;

    public HashSet<string> Modified { get; } = new(StringComparer.Ordinal);
    public int Cursor { get; set; }
    public string? LoadedConfigPath { get; set; }

    private readonly string _reportScope;
    private readonly Func<string, string?> _env;
    private bool _repositoryChanged;
    private bool _cacheDirFromConfig;

    public ConfigForm(ScanOptions display, IEnumerable<string> explicitFlags, Func<string, string?>? env = null)
    {
        _env = env ?? Environment.GetEnvironmentVariable;
        _reportScope = display.ReportScope;
        _cacheDirFromConfig = display.CacheDirFromConfig;
        _explicitFlags = new HashSet<string>(explicitFlags, StringComparer.Ordinal);
        foreach (var f in Fields.Where(f => f.Kind != FieldKind.Button))
        {
            _values[f.Id] = f.Read(display);
        }

        _values["ai-portal-url"] = _env("TROMBA_PORTAL_URL")?.Trim() ?? "";
        _values["ai-portal-project"] = _env("TROMBA_PORTAL_PROJECT")?.Trim() ?? "";
        _values["ai-endpoint"] = _env("TROMBA_AI_ENDPOINT")?.Trim() ?? "";
        _values["ai-model"] = _env("TROMBA_AI_MODEL")?.Trim() ?? "";
    }

    public string this[string id]
    {
        get => _values.GetValueOrDefault(id, "");
        set
        {
            if (!string.Equals(_values.GetValueOrDefault(id, ""), value, StringComparison.Ordinal))
            {
                _values[id] = value;
                Modified.Add(id);
                if (id is Target or "config") _repositoryChanged = true;
            }
        }
    }

    public bool Bool(string id) => this[id] == "true";

    public ConfigField Current => Fields[Math.Clamp(Cursor, 0, Fields.Count - 1)];

    public void Toggle(ConfigField f, bool? displayedValue = null)
    {
        this[f.Id] = B(!(displayedValue ?? Bool(f.Id)));
        // Turning off a profile default may leave the underlying field unchanged.
        Modified.Add(f.Id);
    }

    public void Cycle(ConfigField f, int dir)
    {
        var idx = Array.IndexOf(f.Choices, this[f.Id]);
        idx = idx < 0 ? 0 : (idx + dir + f.Choices.Length) % f.Choices.Length;
        this[f.Id] = f.Choices[idx];
    }

    private bool ExplicitCache => Modified.Contains(CacheDir) || _explicitFlags.Contains("--cache-dir") || _explicitFlags.Contains("--no-cache");

    private bool Applies(ConfigField f) => f.Id == CacheDir ? ExplicitCache
        : Modified.Contains(f.Id) || (f.Flag is not null && _explicitFlags.Contains(f.Flag));

    /// <summary>Validated options for a scan; throws <see cref="UsageException"/> with a user-facing message.</summary>
    public ScanOptions BuildOptions()
    {
        RefreshRepository();
        return ReadOptions(refreshing: false);
    }

    private ScanOptions ReadOptions(bool refreshing)
    {
        var target = this[Target].Trim();
        if (target.Length == 0)
        {
            throw new UsageException("target path cannot be empty");
        }

        var args = new List<string> { "scan", target };
        args.AddRange(_explicitFlags.Where(f => f is "--no-config" or "--no-baseline" or "--no-license-overrides"));
        foreach (var f in Fields.Where(f => f.Kind is FieldKind.Text or FieldKind.Choice && f.Flag is not null && f.Id != CacheDir))
        {
            var v = this[f.Id].Trim();
            if (v.Length == 0 || !Applies(f))
            {
                continue;
            }

            if (f.Id is "image" or "image-tar")
            {
                foreach (var item in v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                {
                    args.Add(f.Flag!);
                    args.Add(item);
                }
            }
            else
            {
                args.Add(f.Flag!);
                args.Add(v);
            }
        }

        ScanOptions o;
        try
        {
            o = ArgParser.Parse(args).Options;
            o.ReportScope = _reportScope;
        }
        catch (UsageException ex)
        {
            throw new UsageException(Friendly(ex.Message));
        }

        foreach (var f in Fields.Where(f => f.Kind == FieldKind.Bool && Applies(f)))
        {
            f.Write!(o, Bool(f.Id));
            o.ExplicitFlags.Add(f.Flag!);
        }

        // During refresh, carry only explicit cache choices across repositories.
        if (!refreshing || ExplicitCache)
        {
            var cache = this[CacheDir].Trim();
            o.NoCache = cache.Length == 0;
            o.CacheDir = o.NoCache ? null : cache;
            o.CacheDirFromConfig = _cacheDirFromConfig && !ExplicitCache;
            o.ExplicitFlags.Add(o.NoCache ? "--no-cache" : "--cache-dir");
        }

        if (o.FixableOnly && o.UnfixableOnly)
        {
            throw new UsageException("Fixable only and Unfixable only cannot both be enabled");
        }

        if (!refreshing && o.FailOnNewOnly && string.IsNullOrWhiteSpace(o.Baseline) && string.IsNullOrWhiteSpace(this["baseline"]))
        {
            throw new UsageException("Fail on new only requires a Baseline report path");
        }

        ConfigMerger.ApplyDerivedDefaults(o);
        return o;
    }

    private static string Friendly(string parserMessage)
    {
        foreach (var f in Fields.Where(f => f.Flag is not null))
        {
            if (parserMessage.Contains(f.Flag! + " ", StringComparison.Ordinal) || parserMessage.EndsWith(f.Flag!, StringComparison.Ordinal)
                || parserMessage.Contains(f.Flag! + "\"", StringComparison.Ordinal))
            {
                return $"{f.Label}: {parserMessage}";
            }
        }

        return parserMessage;
    }

    /// <summary>Use the explicit path, the current target's config or a new <c>.tromba/config.yaml</c> in the target folder.</summary>
    public string ResolveSavePath()
    {
        var target = this[Target].Trim();
        var path = Modified.Contains("config") || _explicitFlags.Contains("--config") ? this["config"] : null;
        if (RepoConfig.Locate(target, path).Path is { } config)
        {
            return Path.GetFullPath(config);
        }

        var root = Path.GetFullPath(target.Length > 0 ? target : ".");
        if (File.Exists(root))
        {
            root = Path.GetDirectoryName(root) ?? root;
        }

        return Path.Combine(root, RepoConfig.FileName);
    }

    // Moving to another target must not carry over implicit settings from the previous repository.
    public void RefreshRepository()
    {
        if (!_repositoryChanged) return;
        var o = ReadOptions(refreshing: true);
        ScanPipeline.ApplyCacheEnvironment(o, _env);
        var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
        if (located.Path is { } path && (located.Optional || File.Exists(path))) ConfigMerger.Apply(o, located.Load(), path);
        ApplyDisplayDefaults(o, _env);
        LoadedConfigPath = located.Path;
        _cacheDirFromConfig = o.CacheDirFromConfig;
        foreach (var field in Fields.Where(f => f.Kind != FieldKind.Button && !Applies(f) && !f.Id.StartsWith("ai-", StringComparison.Ordinal)))
            _values[field.Id] = field.Read(o);
        _repositoryChanged = false;
    }

    /// <summary>Persist the persisted fields with comment-preserving edits; validates first. Returns the written path.</summary>
    public string Save()
    {
        var o = BuildOptions();
        var dest = ResolveSavePath();
        var ed = YamlEditor.Load(dest);
        foreach (var f in Fields.Where(f => f.ConfigKey is not null))
        {
            if (f.Id == "baseline" && !Applies(f)) continue;
            var raw = this[f.Id].Trim();
            switch (f.Kind)
            {
                case FieldKind.Bool:
                    ed.Set(f.ConfigKey!, f.Id switch { "licenses" => o.Licenses, "reachability" => o.Reachability, _ => Bool(f.Id) });
                    break;
                case FieldKind.Choice when f.Id == "enrich":
                    ed.Set(f.ConfigKey!, raw switch { "none" => new List<string>(), "all" => ["kev", "epss"], _ => new List<string> { raw } });
                    break;
                case FieldKind.Choice or FieldKind.Text when f.IsList:
                    ed.Set(f.ConfigKey!, raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList());
                    break;
                case FieldKind.Text when f.Id == "timeout":
                    ed.Set(f.ConfigKey!, o.TimeoutSeconds);
                    break;
                case FieldKind.Text when f.Id is "min-epss" or "fail-on-epss" or "min-coverage":
                    if (raw.Length > 0)
                    {
                        ed.Set(f.ConfigKey!, double.Parse(raw, NumberStyles.Float, CultureInfo.InvariantCulture));
                    }

                    break;
                default:
                    if (raw.Length > 0)
                    {
                        ed.Set(f.ConfigKey!, raw);
                    }

                    break;
            }
        }

        ed.Save(dest);
        LoadedConfigPath = dest;
        return dest;
    }

    /// <summary>
    /// Initial display options: CLI arguments, then environment cache defaults and the repository config (the same merge the scan
    /// performs), then TUI defaults (group by package, per-user cache unless disabled or inside the target).
    /// </summary>
    public static (ConfigForm Form, string? Error, IReadOnlyList<string> Warnings) Create(IReadOnlyList<string> cliArgs, Func<string, string?> env)
    {
        var parsed = ArgParser.Parse(cliArgs);
        var o = parsed.Options;
        var explicitFlags = o.ExplicitFlags.ToList();
        string? error = null;
        var warnings = new List<string>();
        string? loaded = null;
        ScanPipeline.ApplyCacheEnvironment(o, env);
        try
        {
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            if (located.Path is not null)
            {
                warnings.AddRange(ConfigMerger.Apply(o, located.Load(), located.Path));
                loaded = Path.GetFullPath(located.Path);
            }
        }
        catch (ConfigException ex)
        {
            error = ex.Message;
        }

        try
        {
            o.Target = Path.GetFullPath(o.Target);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // keep as typed; the scan reports the target error
        }

        ApplyDisplayDefaults(o, env);
        var form = new ConfigForm(o, explicitFlags, env) { LoadedConfigPath = loaded };
        return (form, error, warnings);
    }

    private static void ApplyDisplayDefaults(ScanOptions o, Func<string, string?> env)
    {
        if (!o.ExplicitFlags.Contains("--group-by") && o.GroupBy == "finding")
        {
            o.GroupBy = "package";
        }

        if (!o.NoCache && !o.CacheEnabled)
        {
            try
            {
                o.CacheDir = DiskCache.ResolveDefaultDir(o.Target, env);
            }
            catch (Exception ex) when (ex is CacheInsideTargetException or InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                o.CacheDir = null;
            }
        }
    }
}
