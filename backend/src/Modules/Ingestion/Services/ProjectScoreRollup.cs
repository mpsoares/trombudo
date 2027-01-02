using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>The scores of a project's packages as one. Information only: it changes no grade, deadline or gate.</summary>
internal static class ProjectScoreRollup
{
    private const int WorstPackages = 5;

    public static async Task<ProjectScoreSummary> LoadAsync(TrombaDbContext db, Guid projectId, CancellationToken ct)
    {
        if (!await PackageScoreRules.IsEnabledAsync(db, ct)) return new(false, null, null, null, null, null, 0, 0, null, []);

        var packages = await db.ProjectDependencies.AsNoTracking().Where(d => d.ProjectId == projectId)
            .Select(d => new
            {
                d.PackageId, d.Package.Ecosystem, d.Package.Name, d.Package.Version, IsShippedDirectly = !d.IsTransitive && d.IsDev != true && d.IsTestProject != true && !d.IsExcluded,
                Score = d.Package.Score == null ? null : new { d.Package.Score.SecurityScore, d.Package.Score.ActivityScore, d.Package.Score.PopularityScore, d.Package.Score.QualityScore, d.Package.Score.OverallScore, d.Package.Score.CheckedAt }
            }).ToListAsync(ct);
        var scored = packages.Where(p => p.Score?.OverallScore is not null).ToList();
        if (scored.Count == 0) return new(true, null, null, null, null, null, 0, packages.Count, null, []);

        var open = await db.Findings.AsNoTracking()
            .Where(f => f.ProjectId == projectId && f.Status == FindingStatus.Open && (!f.IsNonProduction || f.Project.SlaIncludesNonProduction))
            .Select(f => new { f.Severity, f.IsKev, f.Type }).ToListAsync(ct);
        var posture = PostureCalculator.Summarize(open.Select(f => (f.Severity, f.IsKev, f.Type))).Score;

        static int? Average(IEnumerable<short?> scores) => scores.Average(s => (double?)s) is { } average ? (int)Math.Round(average, MidpointRounding.AwayFromZero) : null;
        // Many good packages must not hide one that is exploited.
        var security = Average(scored.Select(p => p.Score!.SecurityScore)) is { } average ? Math.Min(average, posture) : (int?)null;
        var activity = Average(scored.Select(p => p.Score!.ActivityScore));
        var popularity = Average(scored.Select(p => p.Score!.PopularityScore));
        var quality = Average(scored.Select(p => p.Score!.QualityScore));
        return new(true, PackageScoreCalculator.Overall(security, activity, popularity, quality), security, activity, popularity, quality,
            scored.Count, packages.Count, scored.Min(p => p.Score!.CheckedAt),
            [.. scored.Where(p => p.IsShippedDirectly).OrderBy(p => p.Score!.OverallScore).ThenBy(p => p.Name, StringComparer.Ordinal).Take(WorstPackages)
                .Select(p => new ScoredPackage(p.PackageId, p.Ecosystem, p.Name, p.Version, p.Score!.OverallScore!.Value))]);
    }
}
