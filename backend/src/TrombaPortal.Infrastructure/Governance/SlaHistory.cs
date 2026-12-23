using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Load the most recent decision once per finding, never one query per row.</summary>
public sealed class SlaHistory
{
    private readonly SlaPolicy defaults;
    private readonly Dictionary<Guid, SlaCheckpoint> latest;

    private SlaHistory(SlaPolicy defaults, Dictionary<Guid, SlaCheckpoint> latest) =>
        (this.defaults, this.latest) = (defaults, latest);

    public static IQueryable<SlaCheckpoint> Latest(IQueryable<SlaCheckpoint> query) =>
        query.GroupBy(c => c.FindingId).Select(g => g.OrderByDescending(c => c.At).ThenByDescending(c => c.Id).First());

    public static async Task<SlaHistory> LoadAsync(TrombaDbContext db, CancellationToken ct, Guid[]? findingIds = null)
    {
        var query = db.Set<SlaCheckpoint>().AsNoTracking();
        if (findingIds != null) query = query.Where(c => findingIds.Contains(c.FindingId));
        return new(await SlaPolicyEntry.LoadAsync(db, ct),
            await Latest(query).ToDictionaryAsync(c => c.FindingId, ct));
    }

    public FindingSla? Evaluate(Guid id, Guid project, ProjectCriticalityTier tier, FindingSeverity severity,
        bool isKev, ReachabilityStatus? reachability, FindingStatus status, DateTimeOffset firstSeen, DateTimeOffset now)
    {
        if (latest.TryGetValue(id, out var item))
            return FindingSla.From(item, now);
        // Existing closed rows have no defensible fix time. Never use LastSeenAt as a substitute.
        return defaults.Evaluate(project, tier, severity, isKev, reachability, status, firstSeen, now);
    }

    /// <summary>
    /// The latest fix of each finding that is still resolved. A finding that came back is not a fix, and one fixed twice is one.
    /// Test and development-only findings are left out unless their project counts them, as in the open counts.
    /// </summary>
    public static async Task<List<SlaIssue>> ResolutionsAsync(TrombaDbContext db, Guid[] projects,
        DateTimeOffset from, DateTimeOffset until, CancellationToken ct)
    {
        var fixes = await db.Set<SlaCheckpoint>().AsNoTracking()
            .Where(c => projects.Contains(c.Finding.ProjectId) && c.Excluded == null && c.ResolvedAt >= from && c.ResolvedAt <= until
                && c.Finding.Status == FindingStatus.Resolved
                && (!c.Finding.IsNonProduction || c.Finding.Project.SlaIncludesNonProduction))
            .Select(c => new SlaIssue(c.FindingId, c.Finding.ProjectId, c.Severity, c.IsKev, c.Clock, false))
            .ToListAsync(ct);
        return fixes.GroupBy(f => f.FindingId).Select(g => g.MaxBy(f => f.Clock.ResolvedAt)!).ToList();
    }
}
