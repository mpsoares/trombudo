using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SlaClockTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid Project = Guid.NewGuid();
    private static readonly SlaPolicy Policy = new(SlaPolicy.InitialRules());
    private static readonly AppliedSla Kev = Rule(FindingSeverity.Medium, true);

    private static AppliedSla Rule(FindingSeverity severity, bool kev = false) =>
        Policy.Resolve(Project, ProjectCriticalityTier.Tier1, severity, kev)!;
    private static DateTimeOffset Hour(double hours) => Start.AddHours(hours);

    [Fact]
    public void PersistedClock_RetainsPauseTimeAndEscalationCapsOnPolicyRefresh()
    {
        static SlaClock Reload(SlaClock clock) => JsonSerializer.Deserialize<SlaClock>(JsonSerializer.Serialize(clock))!;
        var clock = new SlaClock(Start, Rule(FindingSeverity.Critical)).Pause(Hour(10)).Resume(Hour(15));
        var resumed = Reload(clock);
        Assert.Equal(clock, resumed);
        Assert.Equal(Hour(173), resumed.Recalculate(Hour(20), Rule(FindingSeverity.Critical)).DueAt);
        var escalated = Reload(resumed.Escalate(Hour(165), Kev));
        var changed = escalated.Recalculate(Hour(166), Kev);
        Assert.Equal(Hour(173), changed.DueAt);
        Assert.Equal(clock.WarningAt, changed.WarningAt);
        Assert.Throws<ArgumentOutOfRangeException>(() => escalated.Resolve(Hour(160)));
    }

    [Fact]
    public void WarningStartsAtThreshold_BreachOnlyAfterDeadline()
    {
        var clock = new SlaClock(Start.ToOffset(TimeSpan.FromHours(2)), Kev);
        Assert.Equal(TimeSpan.Zero, clock.StartedAt.Offset);
        var warning = Hour(38).AddMinutes(24);
        Assert.Equal(warning, clock.WarningAt);
        Assert.Equal(SlaStatus.OnTrack, clock.StatusAt(warning.AddTicks(-1)));
        Assert.Equal(SlaStatus.AtRisk, clock.StatusAt(warning));
        Assert.Equal(SlaStatus.AtRisk, clock.StatusAt(Hour(48)));
        Assert.Equal(SlaStatus.Breached, clock.StatusAt(Hour(49)));
        Assert.Equal(SlaStatus.FixedWithinSla, clock.Resolve(Hour(48)).StatusAt(Hour(80)));
        Assert.Equal(SlaStatus.FixedAfterSla, clock.Resolve(Hour(48).AddTicks(1)).StatusAt(Hour(80)));
    }

    [Fact]
    public void EscalationRunsFromEventAndNeverPushesOutAnEarlierDeadline()
    {
        var medium = new SlaClock(Start, Rule(FindingSeverity.Medium));
        var critical = medium.Escalate(Hour(20), Rule(FindingSeverity.Critical));
        Assert.Equal(Hour(20), critical.StartedAt);
        Assert.Equal(Hour(188), critical.DueAt);
        var early = critical.Escalate(Hour(30), Kev);
        Assert.Equal(Hour(78), early.DueAt);
        var late = critical.Escalate(Hour(185), Kev);
        Assert.Equal(Hour(188), late.DueAt);
        Assert.Equal(Hour(185), late.StartedAt);
        Assert.Equal(Hour(188), late.Recalculate(Hour(186), Kev).DueAt);
        Assert.Equal(late.WarningAt, late.Recalculate(Hour(186), Kev).WarningAt);
        Assert.Equal(SlaStatus.AtRisk, late.StatusAt(Hour(185)));
        Assert.Equal(SlaStatus.Breached, late.StatusAt(Hour(189)));
        Assert.Equal(SlaStatus.Breached, critical.Escalate(Hour(200), Kev).StatusAt(Hour(200)));
        Assert.Equal(Hour(188), late.Recalculate(Hour(186), Rule(FindingSeverity.High)).DueAt);
    }

    [Fact]
    public void RecalculationAfterLateEscalationDoesNotBackdateTheNewRule()
    {
        var clock = new SlaClock(Start, Rule(FindingSeverity.Critical))
            .Escalate(Hour(140), Kev).Pause(Hour(144)).Resume(Hour(160));
        var updated = clock.Recalculate(Hour(161), Kev);
        Assert.Equal(Hour(184), updated.DueAt);
        Assert.Equal(SlaStatus.AtRisk, updated.StatusAt(Hour(162)));
        Assert.Equal(SlaStatus.FixedWithinSla, updated.Resolve(Hour(170)).StatusAt(Hour(200)));
    }

    [Fact]
    public void KevStartsAClockEvenOnANonApplicableFinding()
    {
        var low = new SlaClock(Start, Rule(FindingSeverity.Low));
        Assert.Equal(SlaStatus.NotApplicable, low.StatusAt(Hour(12)));
        var escalated = low.Escalate(Hour(13), Kev);
        Assert.Equal(Hour(61), escalated.DueAt);
        Assert.Equal(Hour(13), escalated.StartedAt);
        Assert.Equal(Start, escalated.FirstSeenAt);
    }

    [Fact]
    public void PausesShiftWarningsAndDeadlinesOnlyOnce_AndPreserveTimeAlreadyOverdue()
    {
        var paused = new SlaClock(Start, Kev).Pause(Hour(20)).Pause(Hour(50));
        Assert.Equal(SlaStatus.Paused, paused.StatusAt(Hour(75)));
        var resumed = paused.Resume(Hour(80)).Resume(Hour(81));
        Assert.Equal(Hour(108), resumed.DueAt);
        Assert.Equal(Hour(98).AddMinutes(24), resumed.WarningAt);
        Assert.Equal(SlaStatus.Breached, resumed.StatusAt(Hour(109)));
        var again = resumed.Pause(Hour(110)).Resume(Hour(112));
        Assert.Equal(SlaStatus.Breached, again.StatusAt(Hour(112)));
        Assert.Equal(Hour(110), again.DueAt);
    }

    [Fact]
    public void EscalationDuringApprovalCountsOnlyRemainingPauseForNewClock()
    {
        var clock = new SlaClock(Start, Rule(FindingSeverity.High)).Pause(Hour(5))
            .Escalate(Hour(15), Kev).Resume(Hour(25));
        Assert.Equal(Hour(73), clock.DueAt);
        Assert.Equal(Hour(73), clock.Recalculate(Hour(27), Kev).DueAt);
        var changed = new SlaPolicy([new(SlaCondition.Kev, 24, WarningBeforePercent: 50)])
            .Resolve(Project, ProjectCriticalityTier.Tier1, FindingSeverity.High, true);
        var recalculated = clock.Recalculate(Hour(28), changed);
        Assert.Equal(Hour(49), recalculated.DueAt);
        Assert.Equal(Hour(37), recalculated.WarningAt);
    }

    [Fact]
    public void ResolutionDuringSuppressionFreezesTheActualElapsedTime()
    {
        var clock = new SlaClock(Start, Kev).Pause(Hour(4)).Resolve(Hour(72));
        Assert.Equal(Hour(72), clock.ResolvedAt);
        Assert.Equal(SlaStatus.FixedWithinSla, clock.StatusAt(Hour(240)));
        Assert.Throws<InvalidOperationException>(() => clock.Resume(Hour(241)));
        Assert.Throws<InvalidOperationException>(() => clock.Recalculate(Hour(241), null));
        Assert.Throws<ArgumentOutOfRangeException>(() => clock.StatusAt(Hour(71)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SlaClock(Start, Kev).Pause(Hour(3)).Resume(Hour(2)));
    }

    [Fact]
    public void MetricsUseWallTimeAndRealResolutionDates_WithNoDoubleCounting()
    {
        var other = Guid.NewGuid();
        SlaIssue Issue(SlaClock clock) => new(Guid.NewGuid(), Project, FindingSeverity.High, true, clock);
        var clock = new SlaClock(Start, Kev);
        SlaIssue[] issues =
        [
            Issue(clock), Issue(clock.Pause(Hour(8))), Issue(clock.Resolve(Hour(4))),
            Issue(clock.Pause(Hour(4)).Resolve(Hour(72))), Issue(clock.Resolve(Hour(60))),
            Issue(new SlaClock(Hour(62), Kev)),
            new(Guid.NewGuid(), other, FindingSeverity.Low, false, new SlaClock(Hour(20), null).Resolve(Hour(38)))
        ];
        var all = SlaMetrics.Calculate(issues, Hour(10), Hour(102));
        Assert.Equal((1, 1, 1, 1), (all.Breached, all.AtRisk, all.FixedWithinSla, all.FixedAfterSla));
        Assert.Equal(3, all.ResolvedCount);
        Assert.Equal(50d, all.MttrHours);
        Assert.Equal(66d, all.MttrHoursBySeverity[FindingSeverity.High]);
        Assert.Equal(18d, all.MttrHoursBySeverity[FindingSeverity.Low]);

        var recent = SlaMetrics.Calculate(issues, Hour(10), Hour(102), newOnly: true, projectId: Project);
        Assert.Equal(1, recent.AtRisk);
        Assert.Equal(0, recent.Breached);
        Assert.Null(recent.MttrHours);
        var filtered = SlaMetrics.Calculate(issues, Hour(10), Hour(102), conditions: [SlaCondition.Kev, SlaCondition.High]);
        Assert.Equal(2, filtered.ResolvedCount);
        Assert.Equal(66d, filtered.MttrHours);
        Assert.Throws<ArgumentOutOfRangeException>(() => SlaMetrics.Calculate(issues, Hour(2), Start));
    }
}
