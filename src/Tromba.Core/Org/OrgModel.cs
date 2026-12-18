using Tromba.Model;
using Tromba.Render;

namespace Tromba.Org;

/// <summary>One repository to scan: display name, unique file-system slug, absolute checkout path.</summary>
public sealed record OrgRepo(string Name, string Slug, string Path);

/// <summary>A repository's outcome in one org run.</summary>
public sealed class OrgRepoResult
{
    public required OrgRepo Repo { get; init; }
    /// <summary>Null when the scan could not run (fatal config/target error).</summary>
    public AssessmentReport? Report { get; init; }
    public string? FatalError { get; init; }
    public int ExitCode { get; init; }
    public double DurationSeconds { get; init; }
    public int Critical => Report?.Metrics.BySeverity.Critical ?? 0;
    public int High => Report?.Metrics.BySeverity.High ?? 0;
    public int Medium => Report?.Metrics.BySeverity.Medium ?? 0;
    public int Low => Report?.Metrics.BySeverity.Low ?? 0;
    public int Unknown => Report?.Metrics.BySeverity.Unknown ?? 0;
    public int Findings => Report?.Findings.Count ?? 0;
    public int Kev => Report?.Metrics.KnownExploitedFindings ?? 0;
    public int Fixable => Report?.Metrics.FixableFindings ?? 0;
    public int QuickWinPackages { get; init; }
    public int AffectedPackages { get; init; }
    public double Coverage => Report?.Coverage.CoveragePercent ?? 0;
    public int? New => Report?.BaselineSummary?.NewCount;
    public int? Resolved => Report?.BaselineSummary?.ResolvedCount;
    public int ManagedFindings => Report?.Managed?.Findings.Count ?? 0;
    public bool ManagedFailed => Report?.Managed?.Runs.Any(x => x.Status == ManagedRunStatuses.Failed) == true;
    public bool Empty => Report is { Coverage.Discovered: 0 }
        && (Report.Managed is null || Report.Managed.Runs.All(x => x.Status == ManagedRunStatuses.Inapplicable));
    public string Status => FatalError is not null ? "error" : Empty ? "empty" : Report!.AssessmentStatus != AssessmentStatuses.Complete ? Report.AssessmentStatus : Report.PolicyStatus;
}

/// <summary>A vulnerable package version shared by several repositories.</summary>
public sealed record SharedPackage(string Ecosystem, string Name, string Version, string MaxSeverity, bool Kev, string? TargetFix, IReadOnlyList<string> Repos, int Advisories);

/// <summary>Per-run totals kept in history.json for trend lines.</summary>
public sealed record OrgCounts(int Critical, int High, int Medium, int Low, int Unknown, int Kev, int Fixable, int Findings)
{
    public static OrgCounts Of(OrgRepoResult r) => new(r.Critical, r.High, r.Medium, r.Low, r.Unknown, r.Kev, r.Fixable, r.Findings);

    public static OrgCounts Sum(IEnumerable<OrgCounts> all) => all.Aggregate(new OrgCounts(0, 0, 0, 0, 0, 0, 0, 0), (a, b) =>
        new OrgCounts(a.Critical + b.Critical, a.High + b.High, a.Medium + b.Medium, a.Low + b.Low, a.Unknown + b.Unknown, a.Kev + b.Kev, a.Fixable + b.Fixable, a.Findings + b.Findings));
}

public sealed record OrgRun(string Timestamp, OrgCounts Totals, IReadOnlyDictionary<string, OrgCounts> Repos);

public sealed class OrgSummary
{
    public required string GeneratedAt { get; init; }
    public required string Source { get; init; }
    public required IReadOnlyList<OrgRepoResult> Repos { get; init; }
    public required OrgCounts Totals { get; init; }
    public required IReadOnlyList<SharedPackage> Shared { get; init; }
    /// <summary>Oldest first, including this run as the last entry.</summary>
    public required IReadOnlyList<OrgRun> History { get; init; }
    public int ExitCode { get; init; }

    /// <summary>Repositories ordered by risk: errors and policy failures first, then KEV, critical, high, findings, name.</summary>
    public IEnumerable<OrgRepoResult> ByRisk => Repos
        .OrderByDescending(r => r.FatalError is not null)
        .ThenByDescending(r => r.ManagedFailed)
        .ThenByDescending(r => r.Report?.PolicyStatus == PolicyStatuses.Fail)
        .ThenByDescending(r => r.Kev)
        .ThenByDescending(r => r.Critical)
        .ThenByDescending(r => r.High)
        .ThenByDescending(r => r.Findings + r.ManagedFindings)
        .ThenBy(r => r.Empty)
        .ThenBy(r => r.Repo.Name, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<SharedPackage> SharedPackages(IReadOnlyList<OrgRepoResult> repos)
    {
        var map = new Dictionary<(string, string, string), (PackageGroup G, SortedSet<string> Repos, HashSet<string> Adv)>();
        foreach (var r in repos.Where(r => r.Report is not null))
        {
            foreach (var g in Grouping.ByPackage(r.Report!.Findings, "cvss"))
            {
                var key = (g.Ecosystem, g.Ecosystem == Ecosystems.NuGet ? g.Name.ToLowerInvariant() : g.Name, g.ResolvedVersion);
                if (!map.TryGetValue(key, out var e))
                {
                    map[key] = e = (g, new SortedSet<string>(StringComparer.OrdinalIgnoreCase), new HashSet<string>(StringComparer.Ordinal));
                }

                e.Repos.Add(r.Repo.Name);
                e.Adv.UnionWith(g.AdvisoryIds);
                if (Severities.Rank(g.MaxSeverity) > Severities.Rank(e.G.MaxSeverity) || (g.HasKev && !e.G.HasKev))
                {
                    map[key] = (g, e.Repos, e.Adv);
                }
            }
        }

        return map.Values
            .Select(e => new SharedPackage(e.G.Ecosystem, e.G.Name, e.G.ResolvedVersion, e.G.MaxSeverity, e.G.HasKev, e.G.TargetFix, e.Repos.ToList(), e.Adv.Count))
            .OrderByDescending(p => p.Repos.Count)
            .ThenByDescending(p => p.Kev)
            .ThenByDescending(p => Severities.Rank(p.MaxSeverity))
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Version, StringComparer.Ordinal)
            .ToList();
    }
}
