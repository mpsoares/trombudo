using System.Globalization;
using Tromba.IO;

namespace Tromba.Config;

public sealed class ConfigException : Exception
{
    public ConfigException()
    {
    }

    public ConfigException(string message) : base(message)
    {
    }

    public ConfigException(string message, Exception inner) : base(message, inner)
    {
    }
}

public sealed class FilterConfig
{
    public string? MinSeverity { get; set; }
    public bool? ProdOnly { get; set; }
    public bool? ExcludeTestProjects { get; set; }
    public bool? QuickWinsOnly { get; set; }
    public bool? DirectOnly { get; set; }
    public bool? ExcludeOptional { get; set; }
    public bool? FixableOnly { get; set; }
    public bool? UnfixableOnly { get; set; }
    public bool? KevOnly { get; set; }
    public double? MinEpss { get; set; }
    public string? GroupBy { get; set; }
    public string? Sort { get; set; }
}

public sealed class PolicyConfig
{
    public string? FailOn { get; set; }
    public bool? FailOnUnknown { get; set; }
    public bool? FailOnFixableOnly { get; set; }
    public bool? FailOnKev { get; set; }
    public double? FailOnEpss { get; set; }
    public bool? IgnoreDevInPolicy { get; set; }
    public bool? FailOnUnassessed { get; set; }
    public double? MinCoverage { get; set; }
    public bool? FilterAffectsPolicy { get; set; }
    public bool? FailOnNewOnly { get; set; }
}

public sealed class SuppressionRule
{
    public string Id { get; set; } = "";
    public string? Package { get; set; }
    /// <summary>Optional VEX disposition: risk-accepted (default) | mitigated | not-affected | false-positive.</summary>
    public string? Kind { get; set; }
    public string Reason { get; set; } = "";
    public string? Author { get; set; }
    /// <summary>YYYY-MM-DD (UTC); the rule is active through the end of that day.</summary>
    public string Expires { get; set; } = "";
}

/// <summary>Package-scoped license exception (<c>licenses.allow</c>); optional expiry mirrors suppressions.</summary>
public sealed class LicenseAllowRule
{
    public string Package { get; set; } = "";
    /// <summary>The one version an approval in the portal covers; null for all. Not a config key.</summary>
    public string? Version { get; set; }
    public string? Reason { get; set; }
    public string? Author { get; set; }
    /// <summary>Optional YYYY-MM-DD (UTC); the exception is active through the end of that day, then warns and exempts nothing.</summary>
    public string? Expires { get; set; }
}

public sealed class ReachabilityConfig
{
    public bool? Enabled { get; set; }
    public string? Symbols { get; set; }
    public bool? HideUnreachable { get; set; }
    public bool? IgnoreUnreachableInPolicy { get; set; }
}

public sealed class HealthConfig
{
    /// <summary>"all", "none" or check names.</summary>
    public List<string>? Checks { get; set; }
    public int? AbandonedAfterDays { get; set; }
    public List<string>? FailOn { get; set; }
}

/// <summary>Time-bounded exception scoped strictly to a managed Trivy finding; never accepts raw secret material.</summary>
public sealed class ManagedSuppressionRule
{
    /// <summary>secrets | iac | containers.</summary>
    public string Category { get; set; } = "";
    /// <summary>Scanner rule or advisory identifier (e.g. DS-0002, aws-access-key-id, CVE-2024-9001).</summary>
    public string Rule { get; set; } = "";
    /// <summary>Repository-relative path (secrets/iac) or container image reference (containers).</summary>
    public string Target { get; set; } = "";
    /// <summary>Optional IaC resource identifier.</summary>
    public string? Resource { get; set; }
    /// <summary>Optional container package name or pkgType:name.</summary>
    public string? Package { get; set; }
    /// <summary>Optional disposition: risk-accepted (default) | mitigated | not-affected | false-positive.</summary>
    public string? Kind { get; set; }
    public string Reason { get; set; } = "";
    public string? Author { get; set; }
    /// <summary>YYYY-MM-DD (UTC); active through the end of that day.</summary>
    public string Expires { get; set; } = "";
}

public sealed class TrivyIntegrationConfig
{
    /// <summary>Categories the caller must explicitly select via --trivy (never enables execution by itself).</summary>
    public List<string>? Required { get; set; }
    /// <summary>Typed managed suppressions; native package suppressions never suppress managed findings.</summary>
    public List<ManagedSuppressionRule> Suppressions { get; set; } = [];
}

public sealed class IntegrationsConfig
{
    public TrivyIntegrationConfig Trivy { get; set; } = new();
}

public sealed class LicenseConfig
{
    public string? OverridesFile { get; set; }
    public List<LicenseOverride> Overrides { get; set; } = [];
    public bool? Enabled { get; set; }
    public List<string>? FailOn { get; set; }
    /// <summary>SPDX id → tier overrides, in file order.</summary>
    public List<KeyValuePair<string, string>>? Tiers { get; set; }
    public List<LicenseAllowRule>? Allow { get; set; }
    /// <summary>SPDX ids (or "id WITH exception") that always violate, regardless of tier.</summary>
    public List<string>? DenyLicenses { get; set; }
    /// <summary>SPDX ids (or "id WITH exception") that never violate a tier gate.</summary>
    public List<string>? AllowLicenses { get; set; }
}

/// <summary>Repository configuration (<c>.tromba/config.yaml</c>). Unknown keys and bad values are errors.</summary>
public sealed class RepoConfig
{
    public const string FileName = ".tromba/config.yaml";
    public const string CatalogName = "licenses.yaml";
    public const string SuppressionName = "suppressions.yaml";
    public const string BaselineName = "baseline.json";
    public string? SuppressionsFile { get; set; }
    public bool AutomaticBaseline { get; private set; }
    public bool HasConfigFile { get; private set; } = true;
    public const string SchemaUrl = "https://raw.githubusercontent.com/mpsoares/tromba/main/schemas/config.v1.schema.json";
    public const string SchemaHeader = "# yaml-language-server: $schema=" + SchemaUrl;

    public static readonly string[] LicenseTiers = ["permissive", "weak-copyleft", "strong-copyleft", "proprietary", "unknown"];

    public string? Ecosystem { get; set; }
    public List<string>? Sources { get; set; }
    public List<string>? Enrich { get; set; }
    public List<string>? ExcludePaths { get; set; }
    public List<string>? ExcludePackages { get; set; }
    public List<string>? ExcludeAdvisories { get; set; }
    public bool? AllowRestore { get; set; }
    public int? Timeout { get; set; }
    public string? CacheDir { get; set; }
    public string? CacheTtl { get; set; }
    public string? Baseline { get; set; }
    public FilterConfig Filters { get; set; } = new();
    public PolicyConfig Policy { get; set; } = new();
    public List<SuppressionRule> Suppressions { get; set; } = [];
    public LicenseConfig Licenses { get; set; } = new();
    public ReachabilityConfig Reachability { get; set; } = new();
    public HealthConfig Health { get; set; } = new();
    public IntegrationsConfig Integrations { get; set; } = new();

    // Path anchors companion files even when config.yaml itself is absent.
    public sealed record Located(string? Path, bool Optional = false)
    {
        public RepoConfig Load(bool skipCatalog = false) => LoadFile(Path!, Optional, skipCatalog);
    }

    public static Located Locate(string target, string? explicitPath, bool disabled = false)
    {
        if (disabled) return new(null);
        if (!string.IsNullOrWhiteSpace(explicitPath)) return new(explicitPath.Trim());
        var dir = Path.GetFullPath(string.IsNullOrWhiteSpace(target) ? "." : target);
        if (File.Exists(dir)) dir = Path.GetDirectoryName(dir)!;
        for (var cur = dir; cur is not null; cur = Path.GetDirectoryName(cur))
        {
            foreach (var legacy in new[] { "tromba.yaml", ".tromba.yaml" }.Select(n => Path.Combine(cur, n)).Where(File.Exists))
                throw new ConfigException($"{legacy} is no longer read. Move it to {Path.Combine(cur, FileName)} (suppressions go in {SuppressionName}) or delete it.");
            var folder = Path.Combine(cur, ".tromba");
            if (Directory.Exists(folder))
            {
                CheckFolder(folder);
                return new(Path.Combine(folder, "config.yaml"), true);
            }
            if (Directory.Exists(Path.Combine(cur, ".git")) || File.Exists(Path.Combine(cur, ".git"))) break;
        }
        return new(null);
    }

    public static void CheckFolder(string folder)
    {
        if (new DirectoryInfo(folder).LinkTarget is not null)
            throw new ConfigException($"project directory cannot be a link: {folder}");
    }

    public static string Companion(string config, string file) =>
        Path.GetFullPath(file, Path.GetDirectoryName(Path.GetFullPath(config))!);

    private static bool Present(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new ConfigException($"expected a regular project file: {path}");
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return false; }
    }

    private static string ReadYaml(string file) =>
        new System.Text.UTF8Encoding(false, true).GetString(FileUtil.ReadStripped(file).Span);

    public static RepoConfig LoadFile(string path, bool optional = false, bool skipCatalog = false)
    {
        try
        {
            var missing = optional && !Present(path);
            var cfg = ParseFile(missing ? "" : ReadYaml(path), path, skipCatalog);
            cfg.HasConfigFile = !missing;
            return cfg;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or YamlException or ConfigException)
        {
            throw new ConfigException($"invalid config \"{path}\": {ex.Message}", ex);
        }
    }

    public static RepoConfig ParseFile(string text, string path, bool skipCatalog = false)
    {
        var cfg = Parse(text);
        cfg.Validate();
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        bool Discover(string name) => Path.GetFileName(folder) == ".tromba" && Present(Path.Combine(folder, name));
        if (cfg.SuppressionsFile is null && Discover(SuppressionName)) cfg.SuppressionsFile = SuppressionName;
        if (cfg.SuppressionsFile is { } rules)
        {
            try
            {
                var parsed = ParseSuppressions(ReadYaml(LicenseOverride.CatalogPath(path, rules)));
                cfg.Suppressions = parsed.Suppressions;
                cfg.Integrations.Trivy.Suppressions = parsed.Integrations.Trivy.Suppressions;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or ConfigException or YamlException)
            {
                throw new ConfigException($"suppressions_file '{rules}': {ex.Message}", ex);
            }
        }
        if (cfg.Baseline is null && Discover(BaselineName))
        {
            cfg.Baseline = BaselineName;
            cfg.AutomaticBaseline = true;
        }
        if (skipCatalog) return cfg;
        if (cfg.Licenses.OverridesFile is null && Discover(CatalogName)) cfg.Licenses.OverridesFile = CatalogName;
        if (cfg.Licenses.OverridesFile is { } file)
        {
            try
            {
                cfg.ApplyCatalog(ReadYaml(LicenseOverride.CatalogPath(path, file)), file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or ConfigException or YamlException)
            {
                throw new ConfigException($"licenses.overrides_file '{file}': {ex.Message}", ex);
            }
        }
        return cfg;
    }

    public void ApplyCatalog(string yaml, string file)
    {
        var root = YamlParser.Parse(yaml) ?? throw new ConfigException("empty catalog");
        var reader = new Reader();
        foreach (var (key, node) in reader.Map(root, "catalog"))
            if (key is not ("tiers" or "overrides")) throw reader.Unknown(node, "catalog", key);
        var shared = ReadLicenses(reader, root);
        new RepoConfig { Licenses = shared }.Validate();
        var tiers = (shared.Tiers ?? []).ToDictionary(t => t.Key.Trim(), t => t.Value, StringComparer.OrdinalIgnoreCase);
        foreach (var t in Licenses.Tiers ?? []) tiers[t.Key.Trim()] = t.Value;
        Licenses.Tiers = tiers.ToList();
        Licenses.Overrides.AddRange(shared.Overrides.Select(o => o with { Catalog = file }));
    }

    public static RepoConfig ParseSuppressions(string text)
    {
        var cfg = new RepoConfig();
        var r = new Reader();
        var root = YamlParser.Parse(text) ?? throw new ConfigException("empty suppression file");
        foreach (var (key, value) in r.Map(root, ""))
        {
            if (key == "suppressions") cfg.Suppressions = ReadSuppressions(r, value);
            else if (key == "trivy")
            {
                foreach (var (name, node) in r.Map(value, "trivy"))
                {
                    if (name != "suppressions") throw r.Unknown(node, "trivy", name);
                    cfg.Integrations.Trivy.Suppressions = ReadManagedSuppressions(r, node, "trivy.suppressions");
                }
            }
            else throw r.Unknown(value, "", key);
        }
        cfg.Validate();
        return cfg;
    }

    public static RepoConfig Parse(string text)
    {
        var root = YamlParser.Parse(text);
        var cfg = new RepoConfig();
        if (root is null || root is YamlScalar { Value: null })
        {
            return cfg;
        }

        var r = new Reader();
        foreach (var (key, value) in r.Map(root, ""))
        {
            switch (key)
            {
                case "ecosystem": cfg.Ecosystem = r.Str(value, key); break;
                case "sources": cfg.Sources = r.StrList(value, key); break;
                case "enrich": cfg.Enrich = r.StrList(value, key); break;
                case "exclude_paths": cfg.ExcludePaths = r.StrList(value, key); break;
                case "exclude_packages": cfg.ExcludePackages = r.StrList(value, key); break;
                case "exclude_advisories": cfg.ExcludeAdvisories = r.StrList(value, key); break;
                case "allow_restore": cfg.AllowRestore = r.Bool(value, key); break;
                case "timeout": cfg.Timeout = r.Int(value, key); break;
                case "cache_dir": cfg.CacheDir = r.Str(value, key); break;
                case "cache_ttl": cfg.CacheTtl = r.Str(value, key); break;
                case "baseline": cfg.Baseline = r.Str(value, key); break;
                case "filters": cfg.Filters = ReadFilters(r, value); break;
                case "policy": cfg.Policy = ReadPolicy(r, value); break;
                case "suppressions_file": cfg.SuppressionsFile = r.Str(value, key)?.Trim() ?? ""; break;
                case "suppressions": throw new ConfigException("put suppressions in suppressions.yaml");
                case "licenses": cfg.Licenses = ReadLicenses(r, value); break;
                case "reachability": cfg.Reachability = ReadReachability(r, value); break;
                case "health": cfg.Health = ReadHealth(r, value); break;
                case "integrations": cfg.Integrations = ReadIntegrations(r, value); break;
                default: throw r.Unknown(value, "", key);
            }
        }

        return cfg;
    }

    private static FilterConfig ReadFilters(Reader r, YamlNode node)
    {
        var f = new FilterConfig();
        foreach (var (key, v) in r.Map(node, "filters"))
        {
            var path = "filters." + key;
            switch (key)
            {
                case "min_severity": f.MinSeverity = r.Str(v, path); break;
                case "prod_only": f.ProdOnly = r.Bool(v, path); break;
                case "exclude_test_projects": f.ExcludeTestProjects = r.Bool(v, path); break;
                case "quick_wins_only": f.QuickWinsOnly = r.Bool(v, path); break;
                case "direct_only": f.DirectOnly = r.Bool(v, path); break;
                case "exclude_optional": f.ExcludeOptional = r.Bool(v, path); break;
                case "fixable_only": f.FixableOnly = r.Bool(v, path); break;
                case "unfixable_only": f.UnfixableOnly = r.Bool(v, path); break;
                case "kev_only": f.KevOnly = r.Bool(v, path); break;
                case "min_epss": f.MinEpss = r.Double(v, path); break;
                case "group_by": f.GroupBy = r.Str(v, path); break;
                case "sort": f.Sort = r.Str(v, path); break;
                default: throw r.Unknown(v, "filters", key);
            }
        }

        return f;
    }

    private static HealthConfig ReadHealth(Reader r, YamlNode node)
    {
        var h = new HealthConfig();
        foreach (var (key, v) in r.Map(node, "health"))
        {
            var path = "health." + key;
            switch (key)
            {
                case "checks": h.Checks = r.StrList(v, path); break;
                case "abandoned_after_days": h.AbandonedAfterDays = r.Int(v, path); break;
                case "fail_on": h.FailOn = r.StrList(v, path); break;
                default: throw r.Unknown(v, "health", key);
            }
        }

        foreach (var (list, path) in new[] { (h.Checks, "health.checks"), (h.FailOn, "health.fail_on") })
        {
            if (list is not null && global::Tromba.Health.PackageHealth.ParseKinds(string.Join(',', list), path).Error is { } err)
            {
                throw new ConfigException(err);
            }
        }

        if (h.AbandonedAfterDays is < 1)
        {
            throw new ConfigException("health.abandoned_after_days must be >= 1");
        }

        return h;
    }

    private static IntegrationsConfig ReadIntegrations(Reader r, YamlNode node)
    {
        var ic = new IntegrationsConfig();
        foreach (var (key, v) in r.Map(node, "integrations"))
        {
            switch (key)
            {
                case "trivy":
                    foreach (var (tk, tv) in r.Map(v, "integrations.trivy"))
                    {
                        switch (tk)
                        {
                            case "required": ic.Trivy.Required = r.StrList(tv, "integrations.trivy.required"); break;
                            case "suppressions": throw new ConfigException("put trivy.suppressions in suppressions.yaml");
                            default: throw r.Unknown(tv, "integrations.trivy", tk);
                        }
                    }

                    break;
                default: throw r.Unknown(v, "integrations", key);
            }
        }

        return ic;
    }

    private static List<ManagedSuppressionRule> ReadManagedSuppressions(Reader r, YamlNode node, string path)
    {
        var list = new List<ManagedSuppressionRule>();
        var items = r.Seq(node, path);
        for (var i = 0; i < items.Count; i++)
        {
            var prefix = $"{path}[{i}]";
            var rule = new ManagedSuppressionRule();
            foreach (var (key, v) in r.Map(items[i], prefix))
            {
                var field = prefix + "." + key;
                switch (key)
                {
                    case "category": rule.Category = r.Str(v, field) ?? ""; break;
                    case "rule": rule.Rule = r.Str(v, field) ?? ""; break;
                    case "target": rule.Target = r.Str(v, field) ?? ""; break;
                    case "resource": rule.Resource = r.Str(v, field); break;
                    case "package": rule.Package = r.Str(v, field); break;
                    case "kind": rule.Kind = r.Str(v, field); break;
                    case "reason": rule.Reason = r.Str(v, field) ?? ""; break;
                    case "author": rule.Author = r.Str(v, field); break;
                    case "expires": rule.Expires = r.Str(v, field) ?? ""; break;
                    default: throw r.Unknown(v, prefix, key);
                }
            }

            list.Add(rule);
        }

        return list;
    }

    private static PolicyConfig ReadPolicy(Reader r, YamlNode node)
    {
        var p = new PolicyConfig();
        foreach (var (key, v) in r.Map(node, "policy"))
        {
            var path = "policy." + key;
            switch (key)
            {
                case "fail_on": p.FailOn = r.Str(v, path); break;
                case "fail_on_unknown": p.FailOnUnknown = r.Bool(v, path); break;
                case "fail_on_fixable_only": p.FailOnFixableOnly = r.Bool(v, path); break;
                case "fail_on_kev": p.FailOnKev = r.Bool(v, path); break;
                case "fail_on_epss": p.FailOnEpss = r.Double(v, path); break;
                case "ignore_dev_in_policy": p.IgnoreDevInPolicy = r.Bool(v, path); break;
                case "fail_on_unassessed": p.FailOnUnassessed = r.Bool(v, path); break;
                case "min_coverage": p.MinCoverage = r.Double(v, path); break;
                case "filter_affects_policy": p.FilterAffectsPolicy = r.Bool(v, path); break;
                case "fail_on_new_only": p.FailOnNewOnly = r.Bool(v, path); break;
                default: throw r.Unknown(v, "policy", key);
            }
        }

        return p;
    }

    private static List<SuppressionRule> ReadSuppressions(Reader r, YamlNode node)
    {
        var list = new List<SuppressionRule>();
        var items = r.Seq(node, "suppressions");
        for (var i = 0; i < items.Count; i++)
        {
            var prefix = $"suppressions[{i}]";
            var rule = new SuppressionRule();
            foreach (var (key, v) in r.Map(items[i], prefix))
            {
                var path = prefix + "." + key;
                switch (key)
                {
                    case "id": rule.Id = r.Str(v, path) ?? ""; break;
                    case "package": rule.Package = r.Str(v, path); break;
                    case "kind": rule.Kind = r.Str(v, path); break;
                    case "reason": rule.Reason = r.Str(v, path) ?? ""; break;
                    case "author": rule.Author = r.Str(v, path); break;
                    case "expires": rule.Expires = r.Str(v, path) ?? ""; break;
                    default: throw r.Unknown(v, prefix, key);
                }
            }

            list.Add(rule);
        }

        return list;
    }

    private static ReachabilityConfig ReadReachability(Reader r, YamlNode node)
    {
        var c = new ReachabilityConfig();
        foreach (var (key, v) in r.Map(node, "reachability"))
        {
            var path = "reachability." + key;
            switch (key)
            {
                case "enabled": c.Enabled = r.Bool(v, path); break;
                case "symbols": c.Symbols = r.Str(v, path); break;
                case "hide_unreachable": c.HideUnreachable = r.Bool(v, path); break;
                case "ignore_unreachable_in_policy": c.IgnoreUnreachableInPolicy = r.Bool(v, path); break;
                default: throw r.Unknown(v, "reachability", key);
            }
        }

        return c;
    }

    private static LicenseConfig ReadLicenses(Reader r, YamlNode node)
    {
        var l = new LicenseConfig();
        foreach (var (key, v) in r.Map(node, "licenses"))
        {
            var path = "licenses." + key;
            switch (key)
            {
                case "enabled": l.Enabled = r.Bool(v, path); break;
                case "fail_on": l.FailOn = r.StrList(v, path); break;
                case "deny_licenses": l.DenyLicenses = r.StrList(v, path); break;
                case "allow_licenses": l.AllowLicenses = r.StrList(v, path); break;
                case "overrides_file": l.OverridesFile = r.Str(v, path)?.Trim() ?? ""; break;
                case "overrides":
                    foreach (var item in r.Seq(v, path))
                    {
                        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                        foreach (var (name, value) in r.Map(item, path))
                        {
                            if (name is not ("package" or "license" or "version" or "when" or "reason" or "author" or "reference" or "review_by" or "expires"))
                                throw r.Unknown(value, path, name);
                            fields[name] = r.Str(value, path + "." + name)?.Trim() ?? "";
                        }
                        string? Get(string name) => fields.GetValueOrDefault(name);
                        l.Overrides.Add(new LicenseOverride(Get("package") ?? "", Get("license") ?? "", Get("reason") ?? "",
                            Get("version"), Get("when") ?? "unknown-only", Get("author"), Get("reference"), Get("review_by"), Get("expires")));
                    }
                    break;
                case "tiers":
                    l.Tiers = r.Map(v, path).Select(e => new KeyValuePair<string, string>(e.Key, r.Str(e.Value, path + "." + e.Key) ?? "")).ToList();
                    break;
                case "allow":
                {
                    l.Allow = [];
                    var items = r.Seq(v, path);
                    for (var i = 0; i < items.Count; i++)
                    {
                        var prefix = $"{path}[{i}]";
                        var rule = new LicenseAllowRule();
                        foreach (var (k2, v2) in r.Map(items[i], prefix))
                        {
                            switch (k2)
                            {
                                case "package": rule.Package = r.Str(v2, prefix + ".package") ?? ""; break;
                                case "reason": rule.Reason = r.Str(v2, prefix + ".reason"); break;
                                case "author": rule.Author = r.Str(v2, prefix + ".author"); break;
                                case "expires": rule.Expires = r.Str(v2, prefix + ".expires"); break;
                                default: throw r.Unknown(v2, prefix, k2);
                            }
                        }

                        l.Allow.Add(rule);
                    }

                    break;
                }

                default: throw r.Unknown(v, "licenses", key);
            }
        }

        return l;
    }

    /// <summary>Semantic validation (enum, range, date, duration, contradiction). Throws <see cref="ConfigException"/>.</summary>
    public void Validate()
    {
        static ConfigException E(string m) => new(m);
        static string? Norm(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim().ToLowerInvariant();

        if (Norm(Ecosystem) is { } eco && eco is not ("all" or "nuget" or "npm"))
        {
            throw E($"invalid ecosystem \"{Ecosystem}\" (expected all, nuget, or npm)");
        }

        for (var i = 0; i < (Sources?.Count ?? 0); i++)
        {
            foreach (var part in Sources![i].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                var lower = part.ToLowerInvariant();
                if (lower is "osv" or "ghsa")
                {
                    continue;
                }

                if (!lower.StartsWith("local:", StringComparison.Ordinal))
                {
                    throw E($"sources[{i}] \"{Sources[i]}\": expected osv, ghsa, or local:<path>");
                }

                if (part["local:".Length..].Trim().Length == 0)
                {
                    throw E($"sources[{i}] \"{Sources[i]}\": expected local:<file-or-dir-path>");
                }
            }
        }

        for (var i = 0; i < (Enrich?.Count ?? 0); i++)
        {
            foreach (var part in Enrich![i].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (part.ToLowerInvariant() is not ("none" or "kev" or "epss" or "all"))
                {
                    throw E($"enrich[{i}] \"{Enrich[i]}\": expected none, kev, epss, or all");
                }
            }
        }

        for (var i = 0; i < (ExcludePackages?.Count ?? 0); i++)
        {
            if (Engine.PackageExclusionRule.Parse(ExcludePackages![i]) is null)
            {
                throw E($"exclude_packages[{i}] \"{ExcludePackages[i]}\": expected <ecosystem:pattern> with ecosystem nuget or npm (e.g., npm:lodash, nuget:Foo.*)");
            }
        }

        if (Timeout is <= 0 or > 3600)
        {
            throw E($"timeout must be an integer between 1 and 3600, got {Timeout}");
        }

        if (!string.IsNullOrWhiteSpace(CacheTtl) && (!GoDuration.TryParse(CacheTtl.Trim(), out var ttl) || ttl <= TimeSpan.Zero))
        {
            throw E($"invalid cache_ttl \"{CacheTtl}\" (expected positive duration like 6h, 30m or 1h30m)");
        }

        if (Norm(Filters.MinSeverity) is { } ms && ms is not ("low" or "medium" or "moderate" or "high" or "critical"))
        {
            throw E($"invalid filters.min_severity \"{Filters.MinSeverity}\" (expected low, medium, high, or critical)");
        }

        if (Filters.MinEpss is < 0 or > 1)
        {
            throw E("filters.min_epss must be between 0.0 and 1.0");
        }

        if (Filters.FixableOnly == true && Filters.UnfixableOnly == true)
        {
            throw E("filters.fixable_only and filters.unfixable_only cannot both be true");
        }

        if (Norm(Filters.GroupBy) is { } gb && gb is not ("finding" or "package" or "project"))
        {
            throw E($"invalid filters.group_by \"{Filters.GroupBy}\" (expected finding, package, or project)");
        }

        if (Norm(Filters.Sort) is { } sr && sr is not ("cvss" or "severity" or "package" or "count" or "epss" or "reachability"))
        {
            throw E($"invalid filters.sort \"{Filters.Sort}\" (expected cvss, severity, package, count, epss, or reachability)");
        }

        if (Norm(Policy.FailOn) is { } fo && fo is not ("low" or "medium" or "high" or "critical" or "none"))
        {
            throw E($"invalid policy.fail_on \"{Policy.FailOn}\" (expected low, medium, high, critical, or none)");
        }

        if (Policy.FailOnEpss is < 0 or > 1)
        {
            throw E("policy.fail_on_epss must be between 0.0 and 1.0");
        }

        if (Policy.MinCoverage is < 0 or > 100)
        {
            throw E("policy.min_coverage must be between 0 and 100");
        }

        for (var i = 0; i < (Integrations.Trivy.Required?.Count ?? 0); i++)
        {
            var raw = Integrations.Trivy.Required![i].Trim().ToLowerInvariant();
            if (!Model.ManagedCategories.IsValid(raw))
            {
                throw E($"integrations.trivy.required[{i}] \"{Integrations.Trivy.Required[i]}\": expected secrets, iac, or containers");
            }
        }

        for (var i = 0; i < Integrations.Trivy.Suppressions.Count; i++)
        {
            var s = Integrations.Trivy.Suppressions[i];
            var cat = Norm(s.Category);
            if (cat is null || !Model.ManagedCategories.IsValid(cat))
            {
                throw E($"trivy.suppressions[{i}].category \"{s.Category}\": expected secrets, iac, or containers");
            }

            if (s.Rule.Trim().Length == 0)
            {
                throw E($"trivy.suppressions[{i}].rule is required");
            }

            if (s.Target.Trim().Length == 0)
            {
                throw E($"trivy.suppressions[{i}].target is required");
            }

            if (s.Reason.Trim().Length == 0)
            {
                throw E($"trivy.suppressions[{i}].reason is required");
            }

            if (s.Expires.Trim().Length == 0)
            {
                throw E($"trivy.suppressions[{i}].expires is required (YYYY-MM-DD)");
            }

            if (!IsDate(s.Expires.Trim()))
            {
                throw E($"trivy.suppressions[{i}].expires \"{s.Expires}\" must use YYYY-MM-DD format");
            }

            if (!string.IsNullOrWhiteSpace(s.Resource) && cat != Model.ManagedCategories.Iac)
            {
                throw E($"trivy.suppressions[{i}].resource is only valid when category is iac");
            }

            if (!string.IsNullOrWhiteSpace(s.Package) && cat != Model.ManagedCategories.Containers)
            {
                throw E($"trivy.suppressions[{i}].package is only valid when category is containers");
            }

            if (Norm(s.Kind) is { } mk && mk is not ("risk-accepted" or "mitigated" or "not-affected" or "false-positive"))
            {
                throw E($"invalid trivy.suppressions[{i}].kind \"{s.Kind}\" (expected risk-accepted, mitigated, not-affected, or false-positive)");
            }
        }

        for (var i = 0; i < Suppressions.Count; i++)
        {
            var s = Suppressions[i];
            if (s.Id.Trim().Length == 0)
            {
                throw E($"suppressions[{i}].id is required");
            }

            if (s.Reason.Trim().Length == 0)
            {
                throw E($"suppressions[{i}].reason is required");
            }

            if (s.Expires.Trim().Length == 0)
            {
                throw E($"suppressions[{i}].expires is required (YYYY-MM-DD)");
            }

            if (!IsDate(s.Expires.Trim()))
            {
                throw E($"suppressions[{i}].expires \"{s.Expires}\" must use YYYY-MM-DD format");
            }

            if (s.Package is { } pkg && pkg.Contains(':', StringComparison.Ordinal) && pkg.Split(':', 2)[0].Trim().ToLowerInvariant() is not ("nuget" or "npm"))
            {
                throw E($"suppressions[{i}].package \"{pkg}\": expected <name> or <nuget|npm>:<name>");
            }

            if (Norm(s.Kind) is { } sk && sk is not ("risk-accepted" or "mitigated" or "not-affected" or "false-positive"))
            {
                throw E($"invalid suppressions[{i}].kind \"{s.Kind}\" (expected risk-accepted, mitigated, not-affected, or false-positive)");
            }
        }

        for (var i = 0; i < (Licenses.FailOn?.Count ?? 0); i++)
        {
            foreach (var part in Licenses.FailOn![i].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (!LicenseTiers.Contains(part.ToLowerInvariant(), StringComparer.Ordinal))
                {
                    throw E($"licenses.fail_on[{i}] \"{Licenses.FailOn[i]}\": expected permissive, weak-copyleft, strong-copyleft, proprietary, or unknown");
                }
            }
        }

        for (var i = 0; i < (Licenses.Allow?.Count ?? 0); i++)
        {
            if (Licenses.Allow![i].Package.Trim().Length == 0)
            {
                throw E($"licenses.allow[{i}].package is required");
            }

            if (Licenses.Allow[i].Package.IndexOfAny(['*', '?']) >= 0)
                throw E($"licenses.allow[{i}].package must be exact. Use licenses.overrides for metadata patterns.");

            if (Licenses.Allow[i].Expires is { } exp && !IsDate(exp.Trim()))
            {
                throw E($"licenses.allow[{i}].expires \"{exp}\" must use YYYY-MM-DD format");
            }
        }

        var denied = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (list, key) in new[] { (Licenses.DenyLicenses, "deny_licenses"), (Licenses.AllowLicenses, "allow_licenses") })
        {
            for (var i = 0; i < (list?.Count ?? 0); i++)
            {
                if (Engine.LicensePolicy.ValidateId(list![i]) is { } err)
                {
                    throw E($"licenses.{key}[{i}] \"{list[i]}\": {err}");
                }

                var canon = Engine.LicensePolicy.Canon(list[i]);
                if (key == "deny_licenses")
                {
                    denied[canon] = list[i];
                }
                else if (denied.ContainsKey(canon))
                {
                    throw E($"licenses.allow_licenses[{i}] \"{list[i]}\" is also listed in licenses.deny_licenses");
                }
            }
        }

        if (SuppressionsFile is { } rules) LicenseOverride.ValidatePath(rules);
        if (Licenses.OverridesFile is { } file) LicenseOverride.ValidatePath(file);
        for (var i = 0; i < Licenses.Overrides.Count; i++) Licenses.Overrides[i].Validate(i);
        var tierKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (id, tier) in Licenses.Tiers ?? [])
        {
            if (!tierKeys.Add(id.Trim())) throw E($"duplicate licenses.tiers entry for {id}");
            if (id.Trim().Length == 0)
            {
                throw E("licenses.tiers cannot contain an empty SPDX identifier");
            }

            if (!LicenseTiers.Contains(tier.Trim().ToLowerInvariant(), StringComparer.Ordinal))
            {
                throw E($"invalid licenses.tiers[\"{id}\"] = \"{tier}\" (expected permissive, weak-copyleft, strong-copyleft, proprietary, or unknown)");
            }
        }
    }

    public static bool IsDate(string s) =>
        s.Length == 10 && DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);

    /// <summary>Typed accessors over YAML nodes with path-qualified, line-numbered errors.</summary>
    private sealed class Reader
    {
        private static ConfigException At(YamlNode n, string message) => new($"line {n.Line + 1}: {message}");

        public ConfigException Unknown(YamlNode value, string parent, string key) =>
            At(value, $"unknown key \"{(parent.Length == 0 ? key : parent + "." + key)}\"");

        public IEnumerable<(string Key, YamlNode Value)> Map(YamlNode node, string path)
        {
            if (node is YamlScalar { Value: null })
            {
                return [];
            }

            if (node is not YamlMapping m)
            {
                throw At(node, $"{(path.Length == 0 ? "document" : path)} must be a mapping");
            }

            return m.Entries.Select(e => (e.Key.Value!, e.Value));
        }

        public List<YamlNode> Seq(YamlNode node, string path) => node switch
        {
            YamlScalar { Value: null } => [],
            YamlSequence s => s.Items,
            _ => throw At(node, $"{path} must be a list"),
        };

        public string? Str(YamlNode node, string path) => node switch
        {
            YamlScalar s => s.Value,
            _ => throw At(node, $"{path} must be a string"),
        };

        public List<string>? StrList(YamlNode node, string path)
        {
            if (node is YamlScalar { Value: null })
            {
                return null;
            }

            return Seq(node, path).Select((n, i) => n is YamlScalar { Value: { } v } ? v : throw At(n, $"{path}[{i}] must be a non-empty string")).ToList();
        }

        public bool? Bool(YamlNode node, string path) => node switch
        {
            YamlScalar { Value: null } => null,
            YamlScalar { Quoted: false, Value: "true" or "True" or "TRUE" } => true,
            YamlScalar { Quoted: false, Value: "false" or "False" or "FALSE" } => false,
            _ => throw At(node, $"{path} must be true or false"),
        };

        public int? Int(YamlNode node, string path) => node switch
        {
            YamlScalar { Value: null } => null,
            YamlScalar { Quoted: false, Value: { } v } when int.TryParse(v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) => n,
            _ => throw At(node, $"{path} must be an integer"),
        };

        public double? Double(YamlNode node, string path) => node switch
        {
            YamlScalar { Value: null } => null,
            YamlScalar { Quoted: false, Value: { } v } when double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d) => d,
            _ => throw At(node, $"{path} must be a number"),
        };
    }
}

/// <summary>Go-style durations ("6h", "30m", "1h30m", "90s", "1.5h") used by cache_ttl / --cache-ttl.</summary>
public static class GoDuration
{
    public static bool TryParse(string s, out TimeSpan value)
    {
        value = TimeSpan.Zero;
        if (s.Length == 0)
        {
            return false;
        }

        if (s == "0")
        {
            return true;
        }

        var i = 0;
        var total = 0.0;
        while (i < s.Length)
        {
            var start = i;
            while (i < s.Length && (char.IsAsciiDigit(s[i]) || s[i] == '.'))
            {
                i++;
            }

            if (i == start || !double.TryParse(s.AsSpan(start, i - start), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var n))
            {
                return false;
            }

            var u = i;
            while (i < s.Length && !char.IsAsciiDigit(s[i]) && s[i] != '.')
            {
                i++;
            }

            var unitMs = s[u..i] switch
            {
                "ns" => 1e-6,
                "us" or "µs" => 1e-3,
                "ms" => 1.0,
                "s" => 1000.0,
                "m" => 60_000.0,
                "h" => 3_600_000.0,
                _ => double.NaN,
            };
            if (double.IsNaN(unitMs))
            {
                return false;
            }

            total += n * unitMs;
        }

        if (total > TimeSpan.MaxValue.TotalMilliseconds)
        {
            return false;
        }

        value = TimeSpan.FromMilliseconds(total);
        return true;
    }

    /// <summary>Go <c>time.Duration.String()</c> form (6h0m0s, 30m0s, 1m30s, 1.5s), as Vigil reports cacheTtl.</summary>
    public static string FormatGo(TimeSpan t)
    {
        if (t <= TimeSpan.Zero)
        {
            return "0s";
        }

        var secs = (t - TimeSpan.FromMinutes(Math.Floor(t.TotalMinutes))).TotalSeconds;
        var s = secs.ToString("0.#########", CultureInfo.InvariantCulture) + "s";
        if (t.TotalMinutes < 1)
        {
            return s;
        }

        var m = ((long)t.TotalMinutes % 60).ToString(CultureInfo.InvariantCulture) + "m";
        return t.TotalHours < 1 ? m + s : ((long)t.TotalHours).ToString(CultureInfo.InvariantCulture) + "h" + m + s;
    }

    public static string Format(TimeSpan t)
    {
        if (t <= TimeSpan.Zero)
        {
            return "0s";
        }

        var parts = new List<string>();
        if ((int)t.TotalHours > 0) parts.Add(((long)t.TotalHours).ToString(CultureInfo.InvariantCulture) + "h");
        if (t.Minutes > 0) parts.Add(t.Minutes.ToString(CultureInfo.InvariantCulture) + "m");
        if (t.Seconds > 0 || parts.Count == 0) parts.Add(t.Seconds.ToString(CultureInfo.InvariantCulture) + "s");
        return string.Concat(parts);
    }
}
