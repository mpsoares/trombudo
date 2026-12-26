using System.Globalization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>Rules: <c>plan/specs/cra.md</c>, section 3.2.</summary>
public sealed class CraClockTests
{
    private static DateTimeOffset T(string text) => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture);

    private static CraCase Case(string? awareAt = "2026-12-01T10:00Z", string? measureAt = null, CraCaseKind kind = CraCaseKind.ExploitedVulnerability,
        CraDecision? decision = CraDecision.Reportable, params (CraStep Step, string? DoneAt)[] done) => new()
    {
        Kind = kind, Decision = decision, AwareAt = awareAt is null ? null : T(awareAt), MeasureAvailableAt = measureAt is null ? null : T(measureAt),
        Steps = [.. done.Select(d => new CraCaseStep { Step = d.Step, DoneAt = d.DoneAt is null ? null : T(d.DoneAt), NotDoneReason = d.DoneAt is null ? "reason" : null })]
    };

    private static CraStepStatus Step(CraCase item, CraStep step, string now = "2026-12-01T11:00Z") =>
        CraClock.Steps(item, T(now)).SingleOrDefault(s => s.Step == step) ?? throw new InvalidOperationException($"{step} is missing");

    [Theory]
    [InlineData("2026-12-01T10:00Z", "2026-12-02T10:00Z", "2026-12-04T10:00Z")]
    // Clocks change on 2027-03-28 at 01:00 UTC. 24 hours stay 24 hours, so local time moves by one.
    [InlineData("2027-03-27T12:00+01:00", "2027-03-28T13:00+02:00", "2027-03-30T13:00+02:00")]
    [InlineData("2028-02-28T23:30Z", "2028-02-29T23:30Z", "2028-03-02T23:30Z")]
    public void EarlyWarningAndNotification_CountHoursFromAwareness(string awareAt, string warning, string notification)
    {
        var item = Case(awareAt);
        Assert.Equal(T(warning), Step(item, CraStep.EarlyWarning, awareAt).Deadline);
        Assert.Equal(T(notification), Step(item, CraStep.Notification, awareAt).Deadline);
        Assert.Equal(CraStepState.Open, Step(item, CraStep.EarlyWarning, awareAt).State);
    }

    [Theory]
    [InlineData("2027-01-31T08:00Z", "2027-02-28T08:00Z")]
    [InlineData("2028-01-31T08:00Z", "2028-02-29T08:00Z")]
    [InlineData("2026-12-15T08:00Z", "2027-01-15T08:00Z")]
    [InlineData("2027-03-01T00:30+02:00", "2027-03-28T22:30Z")]
    public void TheFinalReportOfAnIncident_IsDueOneCalendarMonthAfterTheNotification(string notifiedAt, string deadline)
    {
        var item = Case("2026-12-01T10:00Z", kind: CraCaseKind.SevereIncident, done: (CraStep.Notification, notifiedAt));
        Assert.Equal(T(deadline), Step(item, CraStep.FinalReport).Deadline);
    }

    [Fact]
    public void TheFinalReportOfAnIncident_WaitsForTheNotification()
    {
        var step = Step(Case(kind: CraCaseKind.SevereIncident), CraStep.FinalReport);
        Assert.Equal((CraStepState.WaitingForNotification, null), (step.State, step.Deadline));
    }

    [Fact]
    public void TheFinalReportOfAVulnerability_IsDue14DaysAfterTheMeasure()
    {
        Assert.Equal(T("2026-12-19T12:00Z"), Step(Case(measureAt: "2026-12-05T12:00Z"), CraStep.FinalReport).Deadline);
        var waiting = Step(Case(), CraStep.FinalReport, "2027-12-01T00:00Z");
        Assert.Equal((CraStepState.WaitingForMeasure, null), (waiting.State, waiting.Deadline));
    }

    [Fact]
    public void AMeasureBeforeAwareness_GivesNoDeadline()
    {
        var step = Step(Case(measureAt: "2026-11-30T12:00Z"), CraStep.FinalReport, "2027-12-01T00:00Z");
        Assert.Equal((CraStepState.CheckMeasureTime, null), (step.State, step.Deadline));
        Assert.Equal(CraStepState.Open, Step(Case(measureAt: "2026-12-01T10:00Z"), CraStep.FinalReport).State);
    }

    [Fact]
    public void AStep_IsLateAfterItsDeadline_AndStaysLate()
    {
        Assert.Equal(CraStepState.Open, Step(Case(), CraStep.EarlyWarning, "2026-12-02T10:00Z").State);
        Assert.Equal(CraStepState.Overdue, Step(Case(), CraStep.EarlyWarning, "2026-12-02T10:00:01Z").State);
        Assert.Equal(CraStepState.Done, Step(Case(done: (CraStep.EarlyWarning, "2026-12-02T10:00Z")), CraStep.EarlyWarning, "2027-01-01T00:00Z").State);
        Assert.Equal(CraStepState.DoneLate, Step(Case(done: (CraStep.EarlyWarning, "2026-12-02T10:01Z")), CraStep.EarlyWarning).State);
        Assert.Equal(CraStepState.NotNeeded, Step(Case(done: (CraStep.FixShared, null)), CraStep.FixShared).State);
    }

    [Fact]
    public void TheDecision_SaysWhichStepsThereAre()
    {
        Assert.Empty(CraClock.Steps(Case(decision: null), T("2026-12-01T11:00Z")));
        Assert.Empty(CraClock.Steps(Case(decision: CraDecision.NotReportable), T("2026-12-01T11:00Z")));
        Assert.Equal(Enum.GetValues<CraStep>(), CraClock.Steps(Case(), T("2026-12-01T11:00Z")).Select(s => s.Step));
        Assert.Equal([CraStep.EarlyWarning, CraStep.Notification, CraStep.FinalReport, CraStep.UsersInformed],
            CraClock.Steps(Case(kind: CraCaseKind.SevereIncident), T("2026-12-01T11:00Z")).Select(s => s.Step));
        // The awareness of an earlier decision must not bring a deadline back.
        Assert.All(CraClock.Steps(Case(decision: CraDecision.Voluntary), T("2027-12-01T11:00Z")),
            s => Assert.Equal((CraStepState.Optional, null), (s.State, s.Deadline)));
    }

    [Fact]
    public void TheNextDeadline_IsTheEarliestThatIsNotFinished()
    {
        var item = Case(measureAt: "2026-12-01T12:00Z", done: (CraStep.EarlyWarning, "2026-12-01T11:00Z"));
        Assert.Equal(CraStep.Notification, CraClock.Next(CraClock.Steps(item, T("2026-12-01T12:00Z")))?.Step);
        Assert.Null(CraClock.Next(CraClock.Steps(Case(decision: CraDecision.Voluntary), T("2026-12-01T12:00Z"))));
    }

    [Theory]
    [InlineData(CraStep.EarlyWarning, "2026-12-01T21:59Z", null)]
    [InlineData(CraStep.EarlyWarning, "2026-12-01T22:00Z", CraMoment.HalfTime)]
    [InlineData(CraStep.EarlyWarning, "2026-12-02T06:00Z", CraMoment.FourHoursLeft)]
    [InlineData(CraStep.EarlyWarning, "2026-12-02T10:00Z", CraMoment.FourHoursLeft)]
    [InlineData(CraStep.EarlyWarning, "2026-12-02T10:01Z", CraMoment.Passed)]
    [InlineData(CraStep.Notification, "2026-12-02T22:00Z", CraMoment.HalfTime)]
    [InlineData(CraStep.Notification, "2026-12-04T09:00Z", CraMoment.HalfTime)]
    [InlineData(CraStep.Notification, "2026-12-09T09:00Z", CraMoment.Passed)]
    [InlineData(CraStep.FinalReport, "2026-12-08T10:00Z", CraMoment.HalfTime)]
    [InlineData(CraStep.UsersInformed, "2027-12-09T09:00Z", null)]
    public void OnlyTheLatestMoment_Counts(CraStep step, string now, CraMoment? expected) =>
        Assert.Equal(expected, CraClock.LatestMoment(Step(Case(measureAt: "2026-12-01T10:00Z"), step, now), T(now)));

    [Fact]
    public void AFinishedStep_HasNoMoment()
    {
        var item = Case(done: (CraStep.EarlyWarning, "2026-12-03T10:00Z"));
        Assert.Null(CraClock.LatestMoment(Step(item, CraStep.EarlyWarning, "2026-12-09T09:00Z"), T("2026-12-09T09:00Z")));
    }
}
