using Tromba.Engine;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Health;

public sealed class HealthOptions
{
    /// <summary>Checks to run (subset of <see cref="HealthKinds.All"/>).</summary>
    public required IReadOnlyCollection<string> Checks { get; init; }
    public int AbandonedAfterDays { get; init; } = PackageHealth.DefaultAbandonedAfterDays;
    /// <summary>Kinds that fail the policy (<c>--fail-on-health</c>).</summary>
    public IReadOnlyCollection<string> FailOn { get; init; } = [];
    /// <summary>Dev-only packages never violate the health policy (<c>--ignore-dev-in-policy</c>).</summary>
    public bool IgnoreDevInPolicy { get; init; }

    internal static HealthOptions From(EffectiveOptions opts) => new()
    {
        Checks = opts.Health ?? [],
        AbandonedAfterDays = opts.AbandonedAfterDays,
        FailOn = opts.FailOnHealth ?? [],
        IgnoreDevInPolicy = opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly),
    };
}

/// <summary>
/// Supply-chain signals that advisories miss: OSV malicious-package advisories (from the scan's own findings), registry
/// deprecation, unlisted (NuGet) / unpublished (npm) versions, abandonment (no release for N days) and an offline typosquat
/// heuristic. One signal per (kind, package version), with the projects that use it.
/// </summary>
public static class PackageHealth
{
    public const int DefaultAbandonedAfterDays = 730;

    public static async Task<(HealthSummary Summary, List<OperationalError> Errors)> RunAsync(
        IReadOnlyList<PackageOccurrence> occurrences, IReadOnlyList<Finding> findings, HealthOptions opts, IRegistryMetadataSource? registry, DateTimeOffset now, CancellationToken ct)
    {
        var checks = HealthKinds.All.Where(opts.Checks.Contains).ToList();
        var errors = new List<OperationalError>();
        var signals = new List<HealthSignal>();

        // Group occurrences per package version: projects + dev-only.
        var groups = occurrences
            .GroupBy(o => (o.Ecosystem, Name: o.Ecosystem == Ecosystems.NuGet ? o.Name.ToLowerInvariant() : o.Name, o.ResolvedVersion))
            .Select(g => (g.Key.Ecosystem, Name: g.First().Name, Version: g.Key.ResolvedVersion,
                Projects: g.Select(o => o.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
                DevOnly: g.All(o => o.IsDev == true),
                Direct: g.Any(o => o.DependencyContext == DependencyRelationships.Direct)))
            .OrderBy(g => g.Ecosystem, StringComparer.Ordinal).ThenBy(g => g.Name, StringComparer.Ordinal).ThenBy(g => g.Version, StringComparer.Ordinal)
            .ToList();

        if (checks.Contains(HealthKinds.Typosquat))
        {
            foreach (var g in groups.DistinctBy(g => (g.Ecosystem, g.Name)))
            {
                if (Typosquat.Match(g.Ecosystem, g.Name) is { } similar)
                {
                    var all = groups.Where(x => x.Ecosystem == g.Ecosystem && x.Name == g.Name).ToList();
                    signals.Add(new HealthSignal
                    {
                        Kind = HealthKinds.Typosquat, Ecosystem = g.Ecosystem, Package = g.Name, ResolvedVersion = g.Version, Severity = Severities.High,
                        SimilarTo = similar, Source = "offline name heuristic",
                        Message = $"name is one edit away from the popular package \"{similar}\"; confirm this is the intended dependency",
                        Projects = all.SelectMany(x => x.Projects).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(), DevOnly = all.All(x => x.DevOnly),
                    });
                }
            }
        }

        if (registry is not null && checks.Any(HealthKinds.NeedsRegistry))
        {
            var (meta, errs) = await registry.FetchAsync(groups.Select(g => (g.Ecosystem, g.Name)).ToList(), ct).ConfigureAwait(false);
            errors.AddRange(errs);
            foreach (var g in groups)
            {
                if (!meta.TryGetValue(RegistryMetadataClient.Key(g.Ecosystem, g.Name), out var m) || !m.Found)
                {
                    continue;
                }

                var vkey = g.Ecosystem == Ecosystems.NuGet ? NuGetVersion.Normalize(g.Version).ToLowerInvariant() : g.Version;
                m.Versions.TryGetValue(vkey, out var vm);
                HealthSignal Signal(string kind, string severity, string message, string? alt = null, string? last = null) => new()
                {
                    Kind = kind, Ecosystem = g.Ecosystem, Package = g.Name, ResolvedVersion = g.Version, Severity = severity, Message = message,
                    Alternative = alt, LastRelease = last, Source = g.Ecosystem == Ecosystems.NuGet ? "nuget.org" : "registry.npmjs.org",
                    Projects = g.Projects, DevOnly = g.DevOnly,
                };

                if (checks.Contains(HealthKinds.Deprecated) && vm?.Deprecated is { } dep)
                {
                    var critical = vm.DeprecationReasons?.Contains("CriticalBugs", StringComparer.OrdinalIgnoreCase) == true;
                    signals.Add(Signal(HealthKinds.Deprecated, critical ? Severities.High : Severities.Medium,
                        $"deprecated by the publisher: {dep}" + (vm.Alternative is { } a ? $" (alternative: {a})" : ""), vm.Alternative));
                }

                if (checks.Contains(HealthKinds.Unlisted))
                {
                    if (vm is { Listed: false })
                    {
                        signals.Add(Signal(HealthKinds.Unlisted, Severities.Medium, "version is unlisted on nuget.org (pulled by the publisher; often a broken or compromised release)"));
                    }
                    else if (vm is null && g.Ecosystem == Ecosystems.Npm && m.HasUnpublished)
                    {
                        signals.Add(Signal(HealthKinds.Unlisted, Severities.Medium, "version was unpublished from the npm registry; installs depend on caches or mirrors"));
                    }
                }

                // Abandonment only for direct dependencies: finished leaf packages deep in the graph rarely release and are not
                // actionable from this repository; a direct dependency is a choice the team can revisit.
                if (checks.Contains(HealthKinds.Abandoned) && g.Direct && m.LatestPublished is { } lp && RegistryMetadataClient.ParseTime(lp) is { } latest
                    && (now - latest).TotalDays > opts.AbandonedAfterDays)
                {
                    var day = latest.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                    signals.Add(Signal(HealthKinds.Abandoned, Severities.Low,
                        $"no release since {day} (latest {m.LatestVersion ?? "?"}), over {opts.AbandonedAfterDays} days: fixes for future advisories are unlikely", last: day));
                }
            }
        }

        return (Summarize(checks, opts, signals, findings), errors);
    }

    // Only malicious signals depend on active findings. Retain the inventory and registry evidence from the scan.
    internal static HealthSummary Refresh(HealthSummary prior, HealthOptions opts, IReadOnlyList<Finding> findings) =>
        Summarize(prior.Checks, opts, prior.Signals.Where(s => s.Kind != HealthKinds.Malicious).ToList(), findings);

    private static HealthSummary Summarize(List<string> checks, HealthOptions opts, List<HealthSignal> signals, IReadOnlyList<Finding> findings)
    {
        if (checks.Contains(HealthKinds.Malicious))
        {
            foreach (var f in findings)
            {
                var ids = new[] { f.Advisory.Id }.Concat(f.Advisory.Aliases).Where(SeverityNormalizer.IsMalicious).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
                if (ids.Count == 0)
                {
                    continue;
                }

                var projects = f.Locations.Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
                signals.Add(new HealthSignal
                {
                    Kind = HealthKinds.Malicious, Ecosystem = f.Package.Ecosystem, Package = f.Package.Name, ResolvedVersion = f.Package.ResolvedVersion,
                    Severity = Severities.Critical, Source = string.Join(", ", ids),
                    Message = $"known malicious package ({string.Join(", ", ids)}): remove it, rotate any credentials reachable from machines that installed it",
                    Projects = projects, DevOnly = f.Locations.All(l => l.IsDev == true),
                });
            }
        }

        var summary = new HealthSummary { Checks = checks, AbandonedAfterDays = checks.Contains(HealthKinds.Abandoned) ? opts.AbandonedAfterDays : 0 };
        summary.Signals = signals
            .OrderBy(s => -Severities.Rank(s.Severity)).ThenBy(s => HealthKinds.All.ToList().IndexOf(s.Kind))
            .ThenBy(s => s.Ecosystem, StringComparer.Ordinal).ThenBy(s => s.Package, StringComparer.Ordinal).ThenBy(s => s.ResolvedVersion, StringComparer.Ordinal)
            .ToList();
        foreach (var s in summary.Signals)
        {
            switch (s.Kind)
            {
                case HealthKinds.Malicious: summary.Counts.Malicious++; break;
                case HealthKinds.Deprecated: summary.Counts.Deprecated++; break;
                case HealthKinds.Unlisted: summary.Counts.Unlisted++; break;
                case HealthKinds.Abandoned: summary.Counts.Abandoned++; break;
                case HealthKinds.Typosquat: summary.Counts.Typosquat++; break;
            }
        }

        var violations = summary.Signals.Where(s => opts.FailOn.Contains(s.Kind) && !(opts.IgnoreDevInPolicy && s.DevOnly)).ToList();
        summary.PolicyViolations = violations.Count > 0 ? violations : null;
        return summary;
    }

    /// <summary>Parses "all", "none" or a comma list of kinds; unknown kinds produce an error message.</summary>
    public static (List<string>? Kinds, string? Error) ParseKinds(string value, string flag)
    {
        var parts = value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(p => p.ToLowerInvariant()).ToList();
        if (parts.Count == 0)
        {
            return (null, $"{flag} requires a value (all, none, or {string.Join(", ", HealthKinds.All)})");
        }

        if (parts is ["none"])
        {
            return ([], null);
        }

        if (parts is ["all"])
        {
            return ([.. HealthKinds.All], null);
        }

        var bad = parts.FirstOrDefault(p => !HealthKinds.All.Contains(p));
        return bad is not null
            ? (null, $"{flag}: unknown check \"{bad}\" (expected all, none, or {string.Join(", ", HealthKinds.All)})")
            : (HealthKinds.All.Where(parts.Contains).ToList(), null);
    }
}
