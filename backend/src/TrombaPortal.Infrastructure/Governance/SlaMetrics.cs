using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>One episode per finding in the snapshot at the end of the reporting period.</summary>
public sealed record SlaIssue(Guid FindingId, Guid ProjectId, FindingSeverity Severity, bool IsKev, SlaClock Clock, bool Excluded = false);

public sealed record SlaMetrics(
    int Breached, int AtRisk, int FixedWithinSla, int FixedAfterSla,
    int ResolvedCount, double? MttrHours, IReadOnlyDictionary<FindingSeverity, double> MttrHoursBySeverity)
{
    /// <summary>
    /// Open counters are as of the snapshot. Fixes use actual resolution timestamps in [from, asOf].
    /// For daily points, supply the historical snapshot for each day, not today's state.
    /// </summary>
    public static SlaMetrics Calculate(IEnumerable<SlaIssue> snapshot, DateTimeOffset from, DateTimeOffset asOf,
        bool newOnly = false, Guid? projectId = null, IReadOnlyCollection<SlaCondition>? conditions = null)
    {
        if (from > asOf) throw new ArgumentOutOfRangeException(nameof(from));
        int breached = 0, atRisk = 0, within = 0, late = 0, resolved = 0;
        var total = 0d;
        var bySeverity = new Dictionary<FindingSeverity, (int Count, double Hours)>();
        foreach (var issue in snapshot)
        {
            if (issue.Excluded) continue;
            var clock = issue.Clock;
            if (clock.FirstSeenAt > asOf || (newOnly && clock.FirstSeenAt < from) ||
                (projectId.HasValue && issue.ProjectId != projectId) || clock.ResolvedAt < from) continue;
            if (conditions is { Count: > 0 } && !conditions.Any(c => Matches(issue, c))) continue;

            switch (clock.StatusAt(asOf))
            {
                case SlaStatus.Breached: breached++; break;
                case SlaStatus.AtRisk: atRisk++; break;
                case SlaStatus.FixedWithinSla: within++; break;
                case SlaStatus.FixedAfterSla: late++; break;
            }
            if (clock.ResolvedAt is not { } fixedAt) continue;

            // MTTR is elapsed wall time, even when the policy clock paused or no SLA was assigned.
            var hours = (fixedAt - clock.FirstSeenAt).TotalHours;
            resolved++;
            total += hours;
            var group = bySeverity.GetValueOrDefault(issue.Severity);
            bySeverity[issue.Severity] = (group.Count + 1, group.Hours + hours);
        }

        return new(breached, atRisk, within, late, resolved, resolved == 0 ? null : total / resolved,
            bySeverity.ToDictionary(x => x.Key, x => x.Value.Hours / x.Value.Count));
    }

    private static bool Matches(SlaIssue issue, SlaCondition condition) => condition switch
    {
        SlaCondition.Kev => issue.IsKev,
        SlaCondition.Critical => issue.Severity == FindingSeverity.Critical,
        SlaCondition.High => issue.Severity == FindingSeverity.High,
        SlaCondition.Medium => issue.Severity == FindingSeverity.Medium,
        SlaCondition.Low => issue.Severity == FindingSeverity.Low,
        _ => false
    };
}
