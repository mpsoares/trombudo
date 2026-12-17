using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class PostureCalculatorTests
{
    [Fact]
    public void ComputeProjectHealthScore_CleanProject_Returns100GradeA()
    {
        var score = PostureCalculator.ComputeProjectHealthScore(0, 0, 0, 0, 0, 0);
        Assert.Equal(100, score);
        Assert.Equal("A", PostureCalculator.ScoreToGrade(score));
    }

    [Fact]
    public void ComputeProjectHealthScore_KevAndCriticalFindings_AppliesWeightedCaps()
    {
        // 1 KEV (-20) + 1 Critical (-12) + 2 High (-8) + 1 License (-6) = 54 => Grade F
        var score = PostureCalculator.ComputeProjectHealthScore(
            openKev: 1,
            openNonKevCritical: 1,
            openNonKevHigh: 2,
            openMedium: 0,
            openLow: 0,
            openLicenseViolations: 1);

        Assert.Equal(54, score);
        Assert.Equal("F", PostureCalculator.ScoreToGrade(score));
    }

    [Fact]
    public void ComputeWeightedScore_WeightsTier1MoreHeavilyThanExperimental()
    {
        // Tier1 (weight 3) = 40, Experimental (weight 0.5) = 100 => (120 + 50) / 3.5 = 48.57 => 49
        var weighted = PostureCalculator.ComputeWeightedScore(
        [
            (40, ProjectCriticalityTier.Tier1),
            (100, ProjectCriticalityTier.Experimental),
        ]);

        Assert.Equal(49, weighted);
    }

    [Fact]
    public void IsOverdueSla_RespectsKevAndSeverityThresholds()
    {
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

        var policy = new SlaPolicy(SlaPolicy.InitialRules());
        bool Overdue(FindingStatus status, FindingSeverity severity, bool kev, DateTimeOffset first, DateTimeOffset at) =>
            policy.Evaluate(Guid.Empty, ProjectCriticalityTier.Tier1, severity, kev, null, status, first, at)
                ?.Status == SlaStatus.Breached;

        // KEV > 48h is overdue; 24h is not
        Assert.True(Overdue(FindingStatus.Open, FindingSeverity.High, true, now.AddHours(-49), now));
        Assert.False(Overdue(FindingStatus.Open, FindingSeverity.High, true, now.AddHours(-24), now));

        // Critical > 7d is overdue; 6d is not
        Assert.True(Overdue(FindingStatus.Open, FindingSeverity.Critical, false, now.AddDays(-8), now));
        Assert.False(Overdue(FindingStatus.Open, FindingSeverity.Critical, false, now.AddDays(-6), now));

        // Resolved findings are never overdue
        Assert.False(Overdue(FindingStatus.Resolved, FindingSeverity.Critical, true, now.AddDays(-30), now));

        // Low findings have no hard SLA
        Assert.False(Overdue(FindingStatus.Open, FindingSeverity.Low, false, now.AddDays(-200), now));
    }
}
