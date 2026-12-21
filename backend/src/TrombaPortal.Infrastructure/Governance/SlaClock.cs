using System.Text.Json.Serialization;

namespace TrombaPortal.Infrastructure.Governance;

public enum SlaStatus { OnTrack, AtRisk, Breached, Paused, NotApplicable, FixedWithinSla, FixedAfterSla, Excluded }

/// <summary>
/// Immutable lifecycle of a single finding episode. Supply transitions in timestamp order.
/// The suppression caller supplies the union of approved intervals, including early revocations.
/// </summary>
public sealed record SlaClock
{
    [JsonInclude]
    public DateTimeOffset FirstSeenAt { get; private init; }
    [JsonInclude]
    public DateTimeOffset StartedAt { get; private init; }
    [JsonInclude]
    public DateTimeOffset? DueAt { get; private init; }
    [JsonInclude]
    public DateTimeOffset? WarningAt { get; private init; }
    [JsonInclude]
    public DateTimeOffset? PausedAt { get; private init; }
    [JsonInclude]
    public DateTimeOffset? ResolvedAt { get; private init; }
    [JsonInclude]
    public AppliedSla? Applied { get; private init; }
    [JsonInclude]
    internal DateTimeOffset LastEventAt { get; init; }
    [JsonInclude]
    private TimeSpan PausedSinceStart { get; init; }
    [JsonInclude]
    private DateTimeOffset? EscalationCap { get; init; }
    [JsonInclude]
    private DateTimeOffset? WarningCap { get; init; }

    [JsonConstructor]
    private SlaClock() { }

    public SlaClock(DateTimeOffset firstSeenAt, AppliedSla? applied)
    {
        FirstSeenAt = StartedAt = LastEventAt = firstSeenAt.ToUniversalTime();
        Applied = applied;
        DueAt = Deadline(StartedAt, applied);
        WarningAt = Warning(StartedAt, applied);
    }

    /// <summary>Apply a policy edit to elapsed active time, without restarting an open clock.</summary>
    public SlaClock Recalculate(DateTimeOffset at, AppliedSla? applied)
    {
        CheckTransition(at);
        var origin = StartedAt + PausedSinceStart;
        return this with
        {
            Applied = applied, LastEventAt = at.ToUniversalTime(),
            DueAt = Earlier(Deadline(origin, applied), EscalationCap),
            WarningAt = Earlier(Warning(origin, applied), WarningCap)
        };
    }

    /// <summary>Use the earlier of the remaining obligation and a fresh window from escalation.</summary>
    public SlaClock Escalate(DateTimeOffset at, AppliedSla? applied)
    {
        CheckTransition(at);
        at = at.ToUniversalTime();
        var previous = PausedAt.HasValue ? Resume(at) : this;
        // A missing window cannot remove an outstanding obligation on escalation.
        if (applied?.Hours is null && previous.DueAt.HasValue)
            return this with { LastEventAt = at };

        // Keep the new clock origin even if the old deadline wins. Otherwise a later
        // policy refresh would backdate the escalated window to the initial scan.
        return previous with
        {
            Applied = applied, StartedAt = at, LastEventAt = at,
            EscalationCap = previous.DueAt, WarningCap = previous.WarningAt,
            DueAt = Earlier(Deadline(at, applied), previous.DueAt),
            WarningAt = Earlier(Warning(at, applied), previous.WarningAt),
            PausedSinceStart = TimeSpan.Zero, PausedAt = PausedAt.HasValue ? at : null
        };
    }

    public SlaClock Pause(DateTimeOffset at)
    {
        CheckTransition(at);
        at = at.ToUniversalTime();
        return this with { LastEventAt = at, PausedAt = PausedAt ?? at };
    }

    public SlaClock Resume(DateTimeOffset at)
    {
        CheckTransition(at);
        at = at.ToUniversalTime();
        var elapsed = at - (PausedAt ?? at);
        return this with
        {
            DueAt = DueAt + elapsed, WarningAt = WarningAt + elapsed,
            EscalationCap = EscalationCap + elapsed, WarningCap = WarningCap + elapsed,
            PausedSinceStart = PausedSinceStart + elapsed,
            PausedAt = null, LastEventAt = at
        };
    }

    public SlaClock Resolve(DateTimeOffset at)
    {
        CheckTransition(at);
        var active = PausedAt.HasValue ? Resume(at) : this;
        return active with { ResolvedAt = at.ToUniversalTime(), LastEventAt = at.ToUniversalTime() };
    }

    public SlaStatus StatusAt(DateTimeOffset at)
    {
        if (at < LastEventAt) throw new ArgumentOutOfRangeException(nameof(at), "Use the clock snapshot for this date.");
        if (DueAt is null) return SlaStatus.NotApplicable;
        if (ResolvedAt is { } resolved)
            return resolved <= DueAt ? SlaStatus.FixedWithinSla : SlaStatus.FixedAfterSla;
        if (PausedAt.HasValue) return SlaStatus.Paused;
        if (at > DueAt) return SlaStatus.Breached;
        return at >= WarningAt ? SlaStatus.AtRisk : SlaStatus.OnTrack;
    }

    private void CheckTransition(DateTimeOffset at)
    {
        if (ResolvedAt.HasValue) throw new InvalidOperationException("The SLA episode is already resolved.");
        if (at < LastEventAt) throw new ArgumentOutOfRangeException(nameof(at), "Events must be chronological.");
    }

    private static DateTimeOffset? Deadline(DateTimeOffset origin, AppliedSla? applied) =>
        applied?.Hours is { } hours ? origin.AddHours(hours) : null;

    private static DateTimeOffset? Warning(DateTimeOffset origin, AppliedSla? applied) =>
        applied?.Hours is { } hours
            ? origin.AddTicks((TimeSpan.TicksPerHour / 100) * hours * applied.Rule.WarningBeforePercent)
            : null;

    private static DateTimeOffset? Earlier(DateTimeOffset? first, DateTimeOffset? second) =>
        first > second ? second : first;
}
