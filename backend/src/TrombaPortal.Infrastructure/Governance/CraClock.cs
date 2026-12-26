using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// <c>Optional</c>: the case is reported voluntarily. <c>CheckMeasureTime</c>: the fix was there before the company was aware, so it is
/// not clear from when the 14 days count.
/// </summary>
public enum CraStepState { Open, Overdue, Done, DoneLate, NotNeeded, Optional, WaitingForMeasure, WaitingForNotification, CheckMeasureTime }

/// <param name="Start">What the deadline counts from.</param>
public sealed record CraStepStatus(CraStep Step, CraStepState State, DateTimeOffset? Start, DateTimeOffset? Deadline)
{
    public bool IsFinished => State is CraStepState.Done or CraStepState.DoneLate or CraStepState.NotNeeded;
}

/// <summary>The times before and at a deadline when people are told.</summary>
public enum CraMoment { HalfTime, FourHoursLeft, Passed }

/// <summary>
/// The legal deadlines of a case. They are computed from its times and never stored, always in UTC, so a change to summer time does
/// not move them. Rules: <c>plan/specs/cra.md</c>, section 3.2.
/// </summary>
public static class CraClock
{
    public static string Label(CraStep step) => step switch
    {
        CraStep.EarlyWarning => "Early warning",
        CraStep.Notification => "72-hour notification",
        CraStep.FinalReport => "Final report",
        CraStep.UsersInformed => "Users informed",
        CraStep.MaintainerInformed => "Maintainer of the component informed",
        CraStep.FixShared => "Fix shared with the maintainer",
        CraStep.VulnerabilityPublished => "Fixed vulnerability published",
        _ => throw new ArgumentOutOfRangeException(nameof(step))
    };

    /// <summary>The steps that go to the authorities.</summary>
    public static bool IsReport(CraStep step) => step <= CraStep.FinalReport;

    /// <summary>The last three are about a vulnerability and its component, so an incident does not have them.</summary>
    public static bool Applies(CraStep step, CraCaseKind kind) => kind == CraCaseKind.ExploitedVulnerability || step <= CraStep.UsersInformed;

    /// <summary>Empty without a decision, or when there is nothing to report.</summary>
    public static IReadOnlyList<CraStepStatus> Steps(CraCase item, DateTimeOffset now) =>
        item.Decision is CraDecision.Reportable or CraDecision.Voluntary
            ? [.. Enum.GetValues<CraStep>().Where(s => Applies(s, item.Kind)).Select(s => Status(item, s, now))]
            : [];

    /// <summary>The step whose deadline comes first, or null.</summary>
    public static CraStepStatus? Next(IEnumerable<CraStepStatus> steps) => steps.Where(s => !s.IsFinished && s.Deadline is not null).MinBy(s => s.Deadline);

    /// <summary>The latest moment that is over. Earlier ones that nobody was told about no longer matter.</summary>
    public static CraMoment? LatestMoment(CraStepStatus step, DateTimeOffset now)
    {
        if (step.IsFinished || step is not { Start: { } start, Deadline: { } deadline }) return null;
        if (now > deadline) return CraMoment.Passed;
        if (step.Step == CraStep.EarlyWarning && now >= deadline.AddHours(-4)) return CraMoment.FourHoursLeft;
        return now >= start + (deadline - start) / 2 ? CraMoment.HalfTime : null;
    }

    private static CraStepStatus Status(CraCase item, CraStep step, DateTimeOffset now)
    {
        var recorded = item.Steps.FirstOrDefault(s => s.Step == step);
        var (start, deadline, open) = item.Decision == CraDecision.Reportable ? Due(item, step) : (null, null, CraStepState.Optional);
        var state = recorded switch
        {
            { DoneAt: { } done } => done > deadline ? CraStepState.DoneLate : CraStepState.Done,
            { NotDoneReason: not null } => CraStepState.NotNeeded,
            _ => now > deadline ? CraStepState.Overdue : open
        };
        return new(step, state, start, deadline);
    }

    private static (DateTimeOffset? Start, DateTimeOffset? Deadline, CraStepState Open) Due(CraCase item, CraStep step)
    {
        var aware = item.AwareAt?.ToUniversalTime();
        switch (step)
        {
            case CraStep.EarlyWarning:
                return (aware, aware?.AddHours(24), CraStepState.Open);
            case CraStep.Notification:
                return (aware, aware?.AddHours(72), CraStepState.Open);
            case CraStep.FinalReport when item.Kind == CraCaseKind.SevereIncident:
                var notified = item.Steps.FirstOrDefault(s => s.Step == CraStep.Notification)?.DoneAt?.ToUniversalTime();
                return (notified, notified?.AddMonths(1), notified is null ? CraStepState.WaitingForNotification : CraStepState.Open);
            case CraStep.FinalReport:
                var measure = item.MeasureAvailableAt?.ToUniversalTime();
                if (measure is null) return (null, null, CraStepState.WaitingForMeasure);
                return measure < aware ? (null, null, CraStepState.CheckMeasureTime) : (measure, measure.Value.AddDays(14), CraStepState.Open);
            default:
                return (null, null, CraStepState.Open);
        }
    }
}
