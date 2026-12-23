using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Services;

internal static class FindingOrder
{
    /// <summary>
    /// KEV, severity, EPSS, then age. Every finding list uses this order. One scan gives many findings the same age, so the
    /// id keeps pages from overlapping.
    /// </summary>
    public static IQueryable<Finding> InRiskOrder(this IQueryable<Finding> query) => query
        .OrderByDescending(f => f.IsKev)
        .ThenByDescending(f =>
            f.Severity == FindingSeverity.Critical ? 5 :
            f.Severity == FindingSeverity.High ? 4 :
            f.Severity == FindingSeverity.Medium ? 3 :
            f.Severity == FindingSeverity.Low ? 2 : 1)
        .ThenByDescending(f => f.EpssScore ?? -1m)
        .ThenBy(f => f.FirstSeenAt)
        .ThenBy(f => f.Id);
}
