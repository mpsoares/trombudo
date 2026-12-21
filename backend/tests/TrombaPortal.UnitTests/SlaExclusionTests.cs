using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SlaExclusionTests
{
    [Fact]
    public void SlaMetrics_Calculate_SkipsExcludedIssuesFromAllCountersAndMttr()
    {
        var start = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var asOf = start.AddDays(10);
        var policy = new SlaPolicy(SlaPolicy.InitialRules());
        var kevRule = policy.Resolve(Guid.NewGuid(), ProjectCriticalityTier.Tier1, FindingSeverity.Critical, isKev: true, null);

        var countedClock = new SlaClock(start, kevRule); // breached after 48h
        var excludedOpenClock = new SlaClock(start, null);
        var excludedResolvedClock = new SlaClock(start, null).Resolve(start.AddHours(20));

        var snapshot = new[]
        {
            new SlaIssue(Guid.NewGuid(), Guid.NewGuid(), FindingSeverity.Critical, IsKev: true, countedClock, Excluded: false),
            new SlaIssue(Guid.NewGuid(), Guid.NewGuid(), FindingSeverity.Critical, IsKev: true, excludedOpenClock, Excluded: true),
            new SlaIssue(Guid.NewGuid(), Guid.NewGuid(), FindingSeverity.High, IsKev: false, excludedResolvedClock, Excluded: true)
        };

        var metrics = SlaMetrics.Calculate(snapshot, start, asOf);
        Assert.Equal(1, metrics.Breached);
        Assert.Equal(0, metrics.ResolvedCount);
        Assert.Null(metrics.MttrHours);
    }

    [Fact]
    public void FindingSla_FromExcludedCheckpoint_ReturnsExcludedStatus()
    {
        var now = DateTimeOffset.UtcNow;
        var cp = new SlaCheckpoint
        {
            FindingId = Guid.NewGuid(),
            At = now,
            Severity = FindingSeverity.Critical,
            IsKev = true,
            Excluded = "NonProduction",
            Clock = new SlaClock(now, null)
        };

        var sla = FindingSla.From(cp, now.AddDays(5));
        Assert.Equal(SlaStatus.Excluded, sla.Status);
        Assert.Null(sla.DueAt);
        Assert.Null(sla.Applied);
    }
}
