using Tromba.Advisory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Render;

/// <summary>All findings for one (ecosystem, package, resolvedVersion).</summary>
public sealed class PackageGroup
{
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public required string ResolvedVersion { get; init; }
    public string? LocalAlias { get; set; }
    public string? License { get; set; }
    public string? LicenseTier { get; set; }
    public string Relationship { get; set; } = DependencyRelationships.Transitive;
    public bool? IsDev { get; set; }
    public bool? IsOptional { get; set; }
    public string MaxSeverity { get; set; } = Severities.Unknown;
    public double? MaxRawScore { get; set; }
    public SeverityCounts Counts { get; } = new();
    public int AdvisoryCount { get; set; }
    public int FixableCount { get; set; }
    public bool HasKev { get; set; }
    public bool BelowSeverityFilter => Findings.Any(f => f.BelowSeverityFilter);
    public double? MaxEpss { get; set; }
    /// <summary>Highest-ranked reachability status across the group's findings (null without --reachability).</summary>
    public string? Reachability { get; set; }
    /// <summary>Lowest single version satisfying every advisory in the group without re-entering any affected range, or null if none exists.</summary>
    public string? TargetFix { get; set; }
    /// <summary>Advisory-derived fix, kept even when a private feed blocks it.</summary>
    public string? PublishedFix { get; set; }
    /// <summary>The private feed lacks the published fix and has no approved alternative.</summary>
    public bool NeedsFeedApproval => TargetFix is null && PublishedFix is not null && Findings.Count > 0 && Findings[0].FeedFix is not null;
    /// <summary>Fix to show: the actionable target, else the published fix awaiting feed approval.</summary>
    public string? DisplayFix => TargetFix ?? (NeedsFeedApproval ? PublishedFix : null);
    public List<string>? DependencyPath { get; set; }
    public string? BaselineStatus { get; set; }
    public List<string> AdvisoryIds { get; } = [];
    public List<string> Projects { get; set; } = [];
    public List<Finding> Findings { get; } = [];
}

public sealed class ProjectGroup
{
    public required string ProjectPath { get; init; }
    public SeverityCounts Counts { get; } = new();
    public int FindingCount { get; set; }
    public int PackageCount { get; set; }
    public string MaxSeverity { get; set; } = Severities.Unknown;
    public double? MaxRawScore { get; set; }
    public List<Finding> Findings { get; } = [];
}

public static class Grouping
{
    public static List<PackageGroup> ByPackage(IEnumerable<Finding> findings, string sortMode)
    {
        var groups = new Dictionary<(string, string, string), PackageGroup>();
        var order = new List<PackageGroup>();
        foreach (var f in findings)
        {
            var key = (f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion);
            if (!groups.TryGetValue(key, out var g))
            {
                groups[key] = g = new PackageGroup
                {
                    Ecosystem = f.Package.Ecosystem,
                    Name = f.Package.Name,
                    ResolvedVersion = f.Package.ResolvedVersion,
                    Relationship = f.DependencyContext.Relationship,
                    IsDev = f.DependencyContext.IsDev,
                    IsOptional = f.DependencyContext.IsOptional,
                    MaxSeverity = f.Severity.Normalized,
                    MaxRawScore = f.Severity.RawScore,
                };
                order.Add(g);
            }

            g.Findings.Add(f);
            g.AdvisoryCount++;
            g.AdvisoryIds.Add(f.Advisory.Id);
            g.LocalAlias ??= f.Package.LocalAlias;
            if (g.License is null && f.Package.License is not null)
            {
                g.License = f.Package.License;
                g.LicenseTier = f.Package.LicenseTier;
            }

            if (f.DependencyContext.Relationship == DependencyRelationships.Direct) g.Relationship = DependencyRelationships.Direct;
            if (f.DependencyContext.IsDev == false) g.IsDev = false;
            if (f.DependencyContext.IsOptional == false) g.IsOptional = false;
            Accumulate(f, g.Counts, () => g.MaxSeverity, v => g.MaxSeverity = v, () => g.MaxRawScore, v => g.MaxRawScore = v);

            if (f.IsFixable)
            {
                g.FixableCount++;
            }

            if (f.Reachability is { } ra && ReachabilityStatuses.Rank(ra.Status) > ReachabilityStatuses.Rank(g.Reachability))
            {
                g.Reachability = ra.Status;
            }

            if (f.ThreatIntel is { } ti)
            {
                g.HasKev |= ti.KnownExploited;
                if (ti.EpssScore is { } e && (g.MaxEpss is null || e > g.MaxEpss)) g.MaxEpss = e;
            }

            g.Projects.AddRange(f.Locations.Select(l => l.ProjectPath));
            if (f.DependencyPath is { Count: > 0 } dp && (g.DependencyPath is null || dp.Count < g.DependencyPath.Count))
            {
                g.DependencyPath = [.. dp];
            }

            g.BaselineStatus = f.BaselineStatus == "new" ? "new" : g.BaselineStatus ?? f.BaselineStatus;
        }

        foreach (var g in order)
        {
            g.AdvisoryIds.Sort(StringComparer.Ordinal);
            g.Projects = g.Projects.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            g.PublishedFix = ChooseGroupTargetFix(g);
            g.TargetFix = g.Findings[0].FeedFix is { } fix ? fix.Target : g.PublishedFix;
        }

        var mode = sortMode.Trim().ToLowerInvariant();
        return order.Order(Comparer<PackageGroup>.Create((a, b) =>
        {
            int c;
            switch (mode)
            {
                case "epss":
                    if ((c = b.HasKev.CompareTo(a.HasKev)) != 0) return c;
                    if ((c = (b.MaxEpss ?? -1).CompareTo(a.MaxEpss ?? -1)) != 0) return c;
                    break;
                case "count":
                    if ((c = b.AdvisoryCount.CompareTo(a.AdvisoryCount)) != 0) return c;
                    break;
                case "package":
                    if ((c = string.CompareOrdinal(a.Ecosystem, b.Ecosystem)) != 0) return c;
                    if ((c = string.CompareOrdinal(a.Name, b.Name)) != 0) return c;
                    return SemVer.Compare(a.ResolvedVersion, b.ResolvedVersion);
            }

            if ((c = Severities.Rank(b.MaxSeverity).CompareTo(Severities.Rank(a.MaxSeverity))) != 0) return c;
            if ((c = (b.MaxRawScore ?? -1).CompareTo(a.MaxRawScore ?? -1)) != 0) return c;
            if ((c = b.AdvisoryCount.CompareTo(a.AdvisoryCount)) != 0) return c;
            if ((c = string.CompareOrdinal(a.Ecosystem, b.Ecosystem)) != 0) return c;
            if ((c = string.CompareOrdinal(a.Name, b.Name)) != 0) return c;
            return SemVer.Compare(a.ResolvedVersion, b.ResolvedVersion);
        })).ToList();
    }

    public static List<ProjectGroup> ByProject(IEnumerable<Finding> findings, string sortMode)
    {
        var groups = new Dictionary<string, ProjectGroup>(StringComparer.Ordinal);
        var pkgs = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var f in findings)
        {
            foreach (var proj in f.Locations.Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal))
            {
                if (!groups.TryGetValue(proj, out var g))
                {
                    groups[proj] = g = new ProjectGroup { ProjectPath = proj, MaxSeverity = f.Severity.Normalized, MaxRawScore = f.Severity.RawScore };
                    pkgs[proj] = new HashSet<string>(StringComparer.Ordinal);
                }

                g.Findings.Add(f);
                g.FindingCount++;
                pkgs[proj].Add($"{f.Package.Ecosystem}:{f.Package.Name}@{f.Package.ResolvedVersion}");
                Accumulate(f, g.Counts, () => g.MaxSeverity, v => g.MaxSeverity = v, () => g.MaxRawScore, v => g.MaxRawScore = v);
            }
        }

        foreach (var (p, g) in groups)
        {
            g.PackageCount = pkgs[p].Count;
        }

        var countMode = sortMode.Trim().Equals("count", StringComparison.OrdinalIgnoreCase);
        return groups.Values.Order(Comparer<ProjectGroup>.Create((a, b) =>
        {
            int c;
            if (countMode && (c = b.FindingCount.CompareTo(a.FindingCount)) != 0) return c;
            if ((c = Severities.Rank(b.MaxSeverity).CompareTo(Severities.Rank(a.MaxSeverity))) != 0) return c;
            if ((c = (b.MaxRawScore ?? -1).CompareTo(a.MaxRawScore ?? -1)) != 0) return c;
            if ((c = b.FindingCount.CompareTo(a.FindingCount)) != 0) return c;
            return string.CompareOrdinal(a.ProjectPath, b.ProjectPath);
        })).ToList();
    }

    private static void Accumulate(Finding f, SeverityCounts counts, Func<string> getMax, Action<string> setMax, Func<double?> getRaw, Action<double?> setRaw)
    {
        var rank = Severities.Rank(f.Severity.Normalized);
        if (rank > Severities.Rank(getMax()))
        {
            setMax(f.Severity.Normalized);
            setRaw(f.Severity.RawScore);
        }
        else if (rank == Severities.Rank(getMax()) && f.Severity.RawScore is { } s && (getRaw() is null || s > getRaw()))
        {
            setRaw(s);
        }

        switch (f.Severity.Normalized)
        {
            case Severities.Critical: counts.Critical++; break;
            case Severities.High: counts.High++; break;
            case Severities.Medium: counts.Medium++; break;
            case Severities.Low: counts.Low++; break;
            default: counts.Unknown++; break;
        }
    }

    private static string? ChooseGroupTargetFix(PackageGroup g)
    {
        if (g.FixableCount == 0)
        {
            return null;
        }

        var installed = SemVer.Parse(g.ResolvedVersion);
        var candidateSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in g.Findings)
        {
            if (f.IsFixable && !string.IsNullOrWhiteSpace(f.RecommendedFix))
            {
                candidateSet.Add(f.RecommendedFix.Trim());
            }

            foreach (var r in f.Remediation)
            {
                if (string.Equals(r.Type, "fixed", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(r.Version))
                {
                    candidateSet.Add(r.Version.Trim());
                }
            }
        }

        var candidates = candidateSet
            .Where(v => !(installed.Valid && SemVer.Parse(v) is { Valid: true } pv && SemVer.Compare(pv, installed) <= 0))
            .Order(Comparer<string>.Create(SemVer.Compare))
            .ToList();

        var safe = candidates.Where(c => IsSafeForGroup(g.Findings, c)).ToList();
        return SemVer.ChooseRecommendedFix(g.ResolvedVersion, safe);
    }

    internal static bool IsSafeForGroup(List<Finding> findings, string candidate)
    {
        foreach (var f in findings)
        {
            if (f.Affected is { Count: > 0 } affected && OsvRanges.HasAffectedPredicate(affected))
            {
                if (OsvRanges.IsAffected(affected, candidate))
                {
                    return false;
                }
            }
            else if (f.IsFixable && f.RecommendedFix is { } rf)
            {
                if (SemVer.Compare(candidate, rf) < 0)
                {
                    return false;
                }
            }
            else
            {
                // Unfixable advisory without range/version evidence: cannot prove candidate is unaffected.
                return false;
            }
        }

        return true;
    }

    /// <summary>"2C 1H 0M ..." style chips, omitting zero tiers.</summary>
    public static string Chips(SeverityCounts c)
    {
        var parts = new List<string>();
        if (c.Critical > 0) parts.Add($"{c.Critical}C");
        if (c.High > 0) parts.Add($"{c.High}H");
        if (c.Medium > 0) parts.Add($"{c.Medium}M");
        if (c.Low > 0) parts.Add($"{c.Low}L");
        if (c.Unknown > 0) parts.Add($"{c.Unknown}U");
        return parts.Count == 0 ? "-" : string.Join(' ', parts);
    }
}
