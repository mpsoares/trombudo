using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Services;

public static class PostureCalculator
{
    public static double GetTierWeight(ProjectCriticalityTier tier) => tier switch
    {
        ProjectCriticalityTier.Tier1 => 3.0,
        ProjectCriticalityTier.Tier2 => 2.0,
        ProjectCriticalityTier.Tier3 => 1.0,
        ProjectCriticalityTier.Experimental => 0.5,
        _ => 1.0,
    };

    public static int ComputeProjectHealthScore(
        int openKev,
        int openNonKevCritical,
        int openNonKevHigh,
        int openMedium,
        int openLow,
        int openLicenseViolations)
    {
        var penalty = 0.0;
        penalty += Math.Min(60.0, openKev * 20.0);
        penalty += Math.Min(48.0, openNonKevCritical * 12.0);
        penalty += Math.Min(32.0, openNonKevHigh * 4.0);
        penalty += Math.Min(15.0, openMedium * 1.0);
        penalty += Math.Min(5.0, openLow * 0.25);
        penalty += Math.Min(24.0, openLicenseViolations * 6.0);

        return Math.Clamp((int)Math.Round(100.0 - penalty), 0, 100);
    }

    /// <summary>One project's open findings, with the same weighting as the dashboard's per-project grade.</summary>
    public sealed record ProjectHealthSnapshot(
        int Score, string Grade, int Critical, int High, int Medium, int Low, int Kev, int LicenseViolations);

    public static ProjectHealthSnapshot Summarize(IEnumerable<(FindingSeverity Severity, bool IsKev, FindingType Type)> openFindings)
    {
        var open = openFindings as IReadOnlyCollection<(FindingSeverity Severity, bool IsKev, FindingType Type)> ?? openFindings.ToList();
        int Count(FindingSeverity severity) => open.Count(f => f.Severity == severity);
        var kev = open.Count(f => f.IsKev);
        var license = open.Count(f => f.Type == FindingType.License);
        var score = ComputeProjectHealthScore(
            openKev: kev,
            openNonKevCritical: open.Count(f => !f.IsKev && f.Severity == FindingSeverity.Critical),
            openNonKevHigh: open.Count(f => !f.IsKev && f.Severity == FindingSeverity.High),
            openMedium: Count(FindingSeverity.Medium),
            openLow: Count(FindingSeverity.Low),
            openLicenseViolations: license);
        return new ProjectHealthSnapshot(score, ScoreToGrade(score), Count(FindingSeverity.Critical),
            Count(FindingSeverity.High), Count(FindingSeverity.Medium), Count(FindingSeverity.Low), kev, license);
    }

    /// <summary>
    /// The tier-weighted average, or null when there is nothing to average. Leave out projects without data (no package and no
    /// unresolved finding): nothing is known about them, so they must not count as healthy.
    /// </summary>
    public static int? ComputeWeightedScore(IEnumerable<(int Score, ProjectCriticalityTier Tier)> projects)
    {
        double weightedSum = 0;
        double totalWeight = 0;
        foreach (var (score, tier) in projects)
        {
            var weight = GetTierWeight(tier);
            weightedSum += score * weight;
            totalWeight += weight;
        }

        if (totalWeight <= 0)
        {
            return null;
        }

        return Math.Clamp((int)Math.Round(weightedSum / totalWeight), 0, 100);
    }

    public static string ScoreToGrade(int score) => score switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 55 => "D",
        _ => "F",
    };

    public static string? ScoreToGrade(int? score) => score is { } known ? ScoreToGrade(known) : null;

    public static string FormatHealth(string? grade, int? score) => score is { } known ? $"{grade} ({known}/100)" : "No data";

    public static int SeverityRank(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Critical => 5,
        FindingSeverity.High => 4,
        FindingSeverity.Medium => 3,
        FindingSeverity.Low => 2,
        _ => 1,
    };
}
