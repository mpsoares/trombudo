using NuGet.Versioning;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Pure progress rules for upgrade campaigns. NuGet and npm versions are compared with SemVer ordering,
/// where a prerelease is older than its release.
/// </summary>
public static class UpgradeCampaignProgress
{
    public const string Unassigned = "Unassigned";

    /// <summary>One version of the campaign package used by one project.</summary>
    public sealed record Usage(
        Guid ProjectId,
        string ProjectSlug,
        string? OwnerTeam,
        ProjectCriticalityTier Tier,
        string Version,
        bool IsTransitive);

    public static bool IsSupportedEcosystem(string? ecosystem) =>
        ecosystem is not null && (ecosystem.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
                                  ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase));

    public static NuGetVersion? ParseVersion(string? version) =>
        NuGetVersion.TryParse(version?.Trim(), out var parsed) ? parsed : null;

    /// <summary>A version that cannot be parsed never counts as meeting the target.</summary>
    public static bool MeetsTarget(string version, NuGetVersion target) =>
        ParseVersion(version) is { } parsed && VersionComparer.VersionRelease.Compare(parsed, target) >= 0;

    /// <summary>The newest stable version, or the newest prerelease when only prereleases exist.</summary>
    public static string? Latest(IEnumerable<string> versions)
    {
        var parsed = versions.Select(v => (Text: v, Version: ParseVersion(v))).Where(v => v.Version is not null).ToList();
        var pool = parsed.Any(v => !v.Version!.IsPrerelease) ? parsed.Where(v => !v.Version!.IsPrerelease).ToList() : parsed;
        return pool.OrderByDescending(v => v.Version!, VersionComparer.VersionRelease)
            .ThenBy(v => v.Text, StringComparer.Ordinal)
            .Select(v => v.Text).FirstOrDefault();
    }

    /// <summary>Newest first. Versions that cannot be parsed come last in ordinal order.</summary>
    public static IReadOnlyList<string> SortNewestFirst(IEnumerable<string> versions) =>
        versions.Distinct(StringComparer.Ordinal)
            .Select(v => (Text: v, Version: ParseVersion(v)))
            .OrderBy(v => v.Version is null)
            .ThenByDescending(v => v.Version, Comparer<NuGetVersion?>.Create((a, b) =>
                a is null || b is null ? 0 : VersionComparer.VersionRelease.Compare(a, b)))
            .ThenBy(v => v.Text, StringComparer.Ordinal)
            .Select(v => v.Text).ToList();

    public static string TeamName(string? ownerTeam) => string.IsNullOrWhiteSpace(ownerTeam) ? Unassigned : ownerTeam.Trim();

    /// <summary>
    /// A project is done only when every version of the package it uses meets the target. A project behind
    /// the target is overdue once an active campaign passes its due date.
    /// </summary>
    public static (IReadOnlyList<CampaignProjectProgress> Projects, IReadOnlyList<CampaignTeamProgress> Teams) Evaluate(
        IEnumerable<Usage> usages, NuGetVersion target, DateOnly dueDate, DateOnly today, bool campaignActive)
    {
        var pastDue = campaignActive && dueDate < today;
        var projects = usages.GroupBy(u => u.ProjectId).Select(group =>
        {
            var first = group.First();
            var behind = group.Where(u => !MeetsTarget(u.Version, target)).ToList();
            var status = behind.Count == 0 ? CampaignProjectStatus.Done
                : pastDue ? CampaignProjectStatus.Overdue : CampaignProjectStatus.Behind;
            return new CampaignProjectProgress(first.ProjectId, first.ProjectSlug, first.OwnerTeam, first.Tier, status,
                SortNewestFirst(group.Select(u => u.Version)), SortNewestFirst(behind.Select(u => u.Version)),
                behind.Count(u => !u.IsTransitive), behind.Count(u => u.IsTransitive));
        })
        .OrderByDescending(p => p.Status).ThenBy(p => p.Tier)
        .ThenBy(p => p.OwnerTeam ?? "", StringComparer.OrdinalIgnoreCase)
        .ThenBy(p => p.ProjectSlug, StringComparer.Ordinal).ToList();

        var teams = projects.GroupBy(p => TeamName(p.OwnerTeam), StringComparer.OrdinalIgnoreCase)
            // Teams differing only by case are one team. Show the ordinally first spelling so it never depends on project order.
            .Select(g => new CampaignTeamProgress(g.Select(p => TeamName(p.OwnerTeam)).Min(StringComparer.Ordinal)!, g.Count(),
                g.Count(p => p.Status == CampaignProjectStatus.Done),
                Percent(g.Count(p => p.Status == CampaignProjectStatus.Done), g.Count())))
            .OrderBy(t => t.Team == Unassigned).ThenBy(t => t.Team, StringComparer.OrdinalIgnoreCase).ToList();
        return (projects, teams);
    }

    public static int Percent(int done, int total) => total == 0 ? 0 : (int)Math.Floor(done * 100.0 / total);
}
