using Tromba.Engine;
using Tromba.Scanning;

namespace Tromba.Config;

/// <summary>
/// Applies repository config to scan options. Explicit CLI flags always win; exclusion lists are combined (config first,
/// deduplicated). Relative <c>local:</c> sources and <c>baseline</c> paths in the config resolve against the config file's
/// directory, so a config discovered in an ancestor directory behaves the same from any working directory.
/// </summary>
public static class ConfigMerger
{
    /// <returns>Non-fatal warnings (settings accepted by the schema but not active in this build).</returns>
    public static List<string> Apply(ScanOptions o, RepoConfig cfg, string cfgPath)
    {
        var warnings = new List<string>();
        var baseDir = Path.GetDirectoryName(Path.GetFullPath(cfgPath)) ?? ".";
        bool Set(params string[] flags) => flags.Any(o.ExplicitFlags.Contains);
        static string Lower(string s) => s.Trim().ToLowerInvariant();
        string Rel(string p) => Path.IsPathRooted(p) ? p : Path.GetFullPath(Path.Combine(baseDir, p));

        o.ProjectAnchor = cfgPath;
        o.SuppressionsFile = cfg.SuppressionsFile;
        o.ConfigPath = cfg.HasConfigFile ? cfgPath : null;
        if (Set("--no-license-overrides")) cfg.Licenses.Overrides.Clear();
        if (!Set("--ecosystem") && !string.IsNullOrWhiteSpace(cfg.Ecosystem))
        {
            o.Ecosystem = Lower(cfg.Ecosystem);
        }

        if (!Set("--source") && cfg.Sources is { Count: > 0 })
        {
            var sources = new List<string>();
            foreach (var part in cfg.Sources.SelectMany(s => s.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)))
            {
                var lower = part.ToLowerInvariant();
                var src = lower is "osv" or "ghsa" ? lower : "local:" + Rel(part["local:".Length..].Trim());
                if (!sources.Contains(src, StringComparer.Ordinal))
                {
                    sources.Add(src);
                }
            }

            if (sources.Count > 0)
            {
                o.Sources = sources;
            }
        }

        if (!Set("--enrich") && cfg.Enrich is { Count: > 0 })
        {
            var list = new List<string>();
            foreach (var e in cfg.Enrich.SelectMany(s => s.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)).Select(Lower))
            {
                switch (e)
                {
                    case "none": list.Clear(); break;
                    case "all": AddUnique(list, "kev"); AddUnique(list, "epss"); break;
                    default: AddUnique(list, e); break;
                }
            }

            o.Enrichments = list;
            o.EnrichmentsConfigured = true;
        }

        o.ExcludePaths = Combine(cfg.ExcludePaths, o.ExcludePaths, StringComparer.Ordinal);
        o.ExcludeAdvisories = Combine(cfg.ExcludeAdvisories, o.ExcludeAdvisories, StringComparer.OrdinalIgnoreCase);
        if (cfg.ExcludePackages is { Count: > 0 })
        {
            var rules = cfg.ExcludePackages.Select(p => PackageExclusionRule.Parse(p)!).ToList();
            rules.AddRange(o.ExcludePackages);
            o.ExcludePackages = rules.GroupBy(r => r.Raw, StringComparer.Ordinal).Select(g => g.First()).ToList();
        }

        if (!Set("--timeout") && cfg.Timeout is { } t)
        {
            o.TimeoutSeconds = t;
        }

        if (!Set("--baseline", "--no-baseline") && o.Baseline is null && !string.IsNullOrWhiteSpace(cfg.Baseline))
        {
            o.Baseline = Rel(cfg.Baseline.Trim());
            o.AutomaticBaseline = cfg.AutomaticBaseline;
        }

        var reach = cfg.Reachability;
        if (!Set("--reachability") && reach.Enabled is { } reachOn) o.Reachability = reachOn;
        if (!Set("--reachability-symbols") && !string.IsNullOrWhiteSpace(reach.Symbols)) o.ReachabilitySymbols = Rel(reach.Symbols.Trim());
        if (!Set("--hide-unreachable") && reach.HideUnreachable is { } hide) o.HideUnreachable = hide;
        if (!Set("--ignore-unreachable-in-policy") && reach.IgnoreUnreachableInPolicy is { } ign) o.IgnoreUnreachableInPolicy = ign;

        if (!Set("--allow-restore") && cfg.AllowRestore is { } allowRestore)
        {
            o.AllowRestore = allowRestore;
        }

        // Cache precedence: --cache-dir/--no-cache > TROMBA_NO_CACHE/TROMBA_CACHE_DIR (applied before merging) > config.
        if (!Set("--cache-dir", "--no-cache") && !o.NoCache && o.CacheDir is null && !string.IsNullOrWhiteSpace(cfg.CacheDir))
        {
            o.CacheDir = Rel(cfg.CacheDir.Trim());
            o.CacheDirFromConfig = true;
        }

        if (!Set("--cache-ttl") && !string.IsNullOrWhiteSpace(cfg.CacheTtl))
        {
            if (!GoDuration.TryParse(cfg.CacheTtl.Trim(), out var ttl) || ttl <= TimeSpan.Zero)
            {
                throw new ConfigException($"config cache_ttl: invalid duration \"{cfg.CacheTtl}\"");
            }

            o.CacheTtl = ttl;
        }

        var f = cfg.Filters;
        if (!Set("--min-severity") && !string.IsNullOrWhiteSpace(f.MinSeverity))
        {
            var ms = Lower(f.MinSeverity);
            o.MinSeverity = ms == "moderate" ? "medium" : ms;
        }

        if (!Set("--prod-only") && f.ProdOnly is { } po) o.ProdOnly = po;
        if (!Set("--exclude-test-projects") && f.ExcludeTestProjects is { } etp) o.ExcludeTestProjects = etp;
        if (!Set("--quick-wins-only") && f.QuickWinsOnly is { } qw) o.QuickWinsOnly = qw;
        if (!Set("--direct-only") && f.DirectOnly is { } d) o.DirectOnly = d;
        if (!Set("--exclude-optional") && f.ExcludeOptional is { } eo) o.ExcludeOptional = eo;
        if (!Set("--fixable-only") && f.FixableOnly is { } fx) o.FixableOnly = fx;
        if (!Set("--unfixable-only") && f.UnfixableOnly is { } ufx) o.UnfixableOnly = ufx;
        if (!Set("--kev-only") && f.KevOnly is { } ko) o.KevOnly = ko;
        if (!Set("--min-epss") && f.MinEpss is { } me) o.MinEpss = me;
        if (!Set("--group-by") && !string.IsNullOrWhiteSpace(f.GroupBy)) o.GroupBy = Lower(f.GroupBy);
        if (!Set("--sort") && !string.IsNullOrWhiteSpace(f.Sort)) o.Sort = Lower(f.Sort);

        var p = cfg.Policy;
        if (!Set("--fail-on") && !string.IsNullOrWhiteSpace(p.FailOn)) o.FailOn = Lower(p.FailOn);
        if (!Set("--fail-on-unknown") && p.FailOnUnknown is { } fu) o.FailOnUnknown = fu;
        if (!Set("--fail-on-fixable-only") && p.FailOnFixableOnly is { } ffo) o.FailOnFixableOnly = ffo;
        if (!Set("--fail-on-kev") && p.FailOnKev is { } fk) o.FailOnKev = fk;
        if (!Set("--fail-on-epss") && p.FailOnEpss is { } fe) o.FailOnEpss = fe;
        if (!Set("--ignore-dev-in-policy") && p.IgnoreDevInPolicy is { } idp) o.IgnoreDevInPolicy = idp;
        if (!Set("--fail-on-unassessed") && p.FailOnUnassessed is { } fua) o.FailOnUnassessed = fua;
        if (!Set("--min-coverage") && p.MinCoverage is { } mc) o.MinCoverage = mc;
        if (!Set("--filter-affects-policy") && p.FilterAffectsPolicy is { } fap) o.FilterAffectsPolicy = fap;
        if (!Set("--fail-on-new-only") && p.FailOnNewOnly is { } fno) o.FailOnNewOnly = fno;

        if (o.FixableOnly && o.UnfixableOnly)
        {
            throw new ConfigException("fixable-only and unfixable-only cannot both be enabled (check config filters and CLI flags)");
        }

        o.Suppressions = cfg.Suppressions;
        o.LicenseConfig = cfg.Licenses;
        var lic = cfg.Licenses;
        if (lic is not null)
        {
            if (!Set("--licenses") && lic.Enabled is { } en) o.Licenses = en;
            if (lic.Enabled is null && lic.Overrides.Count > 0) o.Licenses = true;
            if (!Set("--fail-on-license") && lic.FailOn is { Count: > 0 })
            {
                var tiers = new List<string>();
                foreach (var raw in lic.FailOn)
                {
                    foreach (var tier in Engine.LicenseTiers.ParseList(raw, "licenses.fail_on", m => new ConfigException("config " + m)))
                    {
                        if (!tiers.Contains(tier, StringComparer.Ordinal)) tiers.Add(tier);
                    }
                }

                o.FailOnLicense = tiers;
                // fail_on auto-enables the inventory unless licenses.enabled is explicitly false.
                if (lic.Enabled is null or true) o.Licenses = true;
            }

            if (!Set("--deny-license") && lic.DenyLicenses is { Count: > 0 })
            {
                o.DenyLicenses = lic.DenyLicenses.Select(d => d.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                // A deny list is a gate, so it enables the inventory like fail_on does.
                if (lic.Enabled is null or true) o.Licenses = true;
            }

            if (!Set("--allow-license") && lic.AllowLicenses is { Count: > 0 })
            {
                o.AllowLicenses = lic.AllowLicenses.Select(d => d.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            }
        }
        if (cfg.Health is { } h)
        {
            if (!Set("--health") && h.Checks is { Count: > 0 }) o.Health = global::Tromba.Health.PackageHealth.ParseKinds(string.Join(',', h.Checks), "health.checks").Kinds ?? [];
            if (!Set("--abandoned-after") && h.AbandonedAfterDays is { } days) o.AbandonedAfterDays = days;
            if (!Set("--fail-on-health") && h.FailOn is { Count: > 0 })
            {
                o.FailOnHealth = global::Tromba.Health.PackageHealth.ParseKinds(string.Join(',', h.FailOn), "health.fail_on").Kinds ?? [];
                // A gate needs its check: fail_on enables the named checks unless checks were given explicitly.
                foreach (var k in o.FailOnHealth.Where(k => !o.Health.Contains(k, StringComparer.Ordinal)).ToList()) o.Health.Add(k);
            }
        }

        if (cfg.Integrations.Trivy.Required is { Count: > 0 } reqTrivy)
        {
            o.RequiredTrivy = reqTrivy
                .Select(c => c.Trim().ToLowerInvariant())
                .Where(c => c.Length > 0)
                .Distinct(StringComparer.Ordinal)
                .ToList();
        }

        o.ManagedSuppressions = cfg.Integrations.Trivy.Suppressions;

        ApplyDerivedDefaults(o);
        return warnings;
    }

    /// <summary>Re-derive implicit settings after merging (KEV/EPSS filters, sort and gates need their enrichment).</summary>
    public static void ApplyDerivedDefaults(ScanOptions o)
    {
        if (o.Sources.Count == 0)
        {
            o.Sources.Add("osv");
        }

        if (o.NeedsKev)
        {
            AddUnique(o.Enrichments, "kev");
        }

        if (o.MinEpss > 0 || o.FailOnEpss > 0 || o.Sort == "epss")
        {
            AddUnique(o.Enrichments, "epss");
        }

        if (o.ReachabilitySymbols is not null || o.HideUnreachable || o.IgnoreUnreachableInPolicy || o.Sort == "reachability")
        {
            o.Reachability = true;
        }

        // Runs last so repository settings cannot re-enable network or analysis steps.
        if (o.LicensesOnly)
        {
            o.Licenses = true;
            o.Enrichments.Clear();
            o.Health.Clear();
            o.FailOnHealth.Clear();
            o.Reachability = false;
            o.Trivy.Clear();
            o.RequiredTrivy.Clear();
            o.CheckFeeds = false;
        }
    }

    private static void AddUnique(List<string> list, string v)
    {
        if (!list.Contains(v, StringComparer.Ordinal))
        {
            list.Add(v);
        }
    }

    private static List<string> Combine(List<string>? first, List<string> second, StringComparer cmp)
    {
        var outList = new List<string>();
        foreach (var v in (first ?? []).Concat(second))
        {
            if (!outList.Contains(v, cmp))
            {
                outList.Add(v);
            }
        }

        return outList;
    }
}
