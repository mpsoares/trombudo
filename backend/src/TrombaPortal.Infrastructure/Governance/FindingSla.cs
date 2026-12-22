using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>The applied rule and timestamps for one finding episode.</summary>
public sealed record FindingSla(DateTimeOffset? DueAt, DateTimeOffset? WarningAt, SlaStatus Status, AppliedSla? Applied,
    DateTimeOffset? StartedAt = null, DateTimeOffset? ResolvedAt = null, DateTimeOffset? EpisodeOpenedAt = null)
{
    public static FindingSla From(SlaClock clock, DateTimeOffset now) =>
        new(clock.DueAt, clock.WarningAt, clock.StatusAt(now < clock.LastEventAt ? clock.LastEventAt : now),
            clock.Applied, clock.StartedAt, clock.ResolvedAt, clock.FirstSeenAt);

    public static FindingSla From(SlaCheckpoint checkpoint, DateTimeOffset now) =>
        checkpoint.Excluded is not null
            ? new(null, null, SlaStatus.Excluded, null, null, checkpoint.ResolvedAt, checkpoint.Clock.FirstSeenAt)
            : From(checkpoint.AtTime(now), now);
}

public static class SlaProjection
{
    public static FindingSla? Evaluate(this SlaPolicy policy, Guid project, ProjectCriticalityTier tier,
        FindingSeverity severity, bool isKev, ReachabilityStatus? reachability, FindingStatus status,
        DateTimeOffset firstSeen, DateTimeOffset now)
    {
        if (status == FindingStatus.Resolved) return null;
        var applied = policy.Resolve(project, tier, severity, isKev, reachability);
        var clock = new SlaClock(firstSeen, applied);
        var at = now < firstSeen ? firstSeen : now;
        return new(clock.DueAt, clock.WarningAt, clock.StatusAt(at), applied);
    }
}
