using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Live projection only. Closed findings need their historical policy and resolution time.</summary>
public sealed record FindingSla(DateTimeOffset? DueAt, DateTimeOffset? WarningAt, SlaStatus Status, AppliedSla? Applied);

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
        if (status == FindingStatus.Suppressed) clock = clock.Pause(at);
        return new(clock.DueAt, clock.WarningAt, clock.StatusAt(at), applied);
    }
}
