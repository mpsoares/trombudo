using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record ReviewUsageDay(DateOnly Date, long Tokens);
public sealed record ReviewProjectUsage(Guid? ProjectId, string? Name, long Tokens, long? MonthlyTokenLimit,
    int Reviews, int CacheHits, decimal? EstimatedCostUsd);

public sealed record ReviewUsage(long Tokens, long MonthlyTokenLimit, double? CacheHitRate, decimal? EstimatedCostUsd,
    ReviewProjectUsage[] Projects, ReviewUsageDay[] Days)
{
    internal static async Task<ReviewUsage> GetAsync(int? days, TrombaDbContext db, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var month = today.AddDays(1 - today.Day);
        var count = Math.Clamp(days ?? 30, 1, 90);
        var first = today.AddDays(1 - count);
        DateTimeOffset since = (first < month ? first : month).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);
        var settings = await db.Set<AiReviewSettings>().FindAsync([1], ct) ?? new();

        // One ledger snapshot for both windows. Keep probes and deleted projects in the global totals.
        var rows = await db.Set<AiUsageLog>()
            .Where(x => x.OccurredAt >= since && x.OccurredAt <= now)
            .GroupBy(x => new { x.ProjectId, Date = DateOnly.FromDateTime(x.OccurredAt.UtcDateTime) })
            .Select(g => new
            {
                g.Key.ProjectId, g.Key.Date,
                Tokens = g.Sum(x => (long)x.InputTokens + x.OutputTokens),
                Reviews = g.Count(x => x.ReviewId != null && x.Outcome != "QuotaExceeded"),
                Hits = g.Count(x => x.WasCacheHit),
                Cost = g.Sum(x => x.EstimatedCostUsd),
                Priced = g.Count(x => x.EstimatedCostUsd != null)
            }).ToListAsync(ct);

        var current = rows.Where(x => x.Date >= month).ToArray();
        var ids = current.Where(x => x.ProjectId.HasValue).Select(x => x.ProjectId!.Value).Distinct().ToArray();
        var projects = await db.Projects.Where(p => ids.Contains(p.Id))
            .Select(p => new
            {
                p.Id, p.Name,
                Limit = db.Set<ProjectAiReviewSettings>().Where(s => s.ProjectId == p.Id).Select(s => s.MonthlyTokenLimit).FirstOrDefault()
            }).ToDictionaryAsync(p => p.Id, ct);
        var breakdown = current.GroupBy(x => x.ProjectId).Select(g =>
        {
            var project = g.Key is Guid id ? projects.GetValueOrDefault(id) : null;
            return new ReviewProjectUsage(g.Key, project?.Name, g.Sum(x => x.Tokens), project?.Limit,
                g.Sum(x => x.Reviews), g.Sum(x => x.Hits), g.Any(x => x.Priced > 0) ? g.Sum(x => x.Cost) : null);
        }).OrderByDescending(p => p.Tokens).ThenBy(p => p.Name).ToArray();

        var daily = rows.GroupBy(x => x.Date).ToDictionary(g => g.Key, g => g.Sum(x => x.Tokens));
        var trend = Enumerable.Range(0, count).Select(i => first.AddDays(i))
            .Select(date => new ReviewUsageDay(date, daily.GetValueOrDefault(date))).ToArray();
        var reviews = breakdown.Sum(p => p.Reviews);
        return new ReviewUsage(breakdown.Sum(p => p.Tokens), settings.MonthlyTokenLimit,
            reviews == 0 ? null : (double)breakdown.Sum(p => p.CacheHits) / reviews,
            breakdown.Any(p => p.EstimatedCostUsd.HasValue) ? breakdown.Sum(p => p.EstimatedCostUsd) : null,
            breakdown, trend);
    }
}
