using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Save the business change and its SLA decisions in the same transaction.</summary>
public static class SlaRecorder
{
    public static async Task SaveAsync(TrombaDbContext db, DateTimeOffset at, CancellationToken ct,
        bool refresh = false, Guid? projectId = null, bool initialize = false)
    {
        var changed = db.ChangeTracker.Entries<Finding>()
            .Where(e => e.State is EntityState.Added or EntityState.Modified)
            // Reachability can be updated after closure. Only a transition into Resolved
            // supplies a fix timestamp, including when a legacy row has no checkpoints.
            .Where(e => e.Entity.Status != FindingStatus.Resolved ||
                (e.State == EntityState.Modified && e.Property(f => f.Status).OriginalValue != FindingStatus.Resolved))
            .Select(e => e.Entity.Id).ToArray();
        if (!refresh && !initialize && changed.Length == 0)
        {
            await db.SaveChangesAsync(ct);
            return;
        }

        // Keep serialized instants at PostgreSQL timestamp precision.
        at = new DateTimeOffset(at.UtcTicks - at.UtcTicks % 10, TimeSpan.Zero);
        await using var tx = db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync(ct) : null;
        await db.SaveChangesAsync(ct);
        // Writers read the previous decision only after any concurrent writer has committed.
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(76190, 3)", ct);
        var source = db.Findings.AsNoTracking();
        if (projectId != null) source = source.Where(f => f.ProjectId == projectId);
        if (initialize)
            source = source.Where(f => f.Status != FindingStatus.Resolved &&
                !db.Set<SlaCheckpoint>().Any(c => c.FindingId == f.Id));
        else if (refresh) source = source.Where(f => f.Status != FindingStatus.Resolved);
        else source = source.Where(f => changed.Contains(f.Id));

        var rows = await source.Select(f => new
        {
            f.Id, f.ProjectId, f.Project.CriticalityTier, f.Project.SlaIncludesNonProduction,
            f.Type, f.ExternalId, f.Package.Ecosystem, f.Package.Name, f.Package.Version, f.Package.License,
            f.Severity, f.IsKev, f.Reachability, f.Status, f.FirstSeenAt,
            f.IsNonProduction, f.SlaCountedSince
        }).ToListAsync(ct);
        if (rows.Count > 0)
        {
            var ids = rows.Select(f => f.Id).ToArray();
            var latest = await SlaHistory.Latest(db.Set<SlaCheckpoint>().AsNoTracking()
                .Where(c => ids.Contains(c.FindingId))).ToDictionaryAsync(c => c.FindingId, ct);
            var policies = await SlaPolicyEntry.LoadAsync(db, ct);
            var approvals = (await db.Suppressions.AsNoTracking()
                .Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > at)
                .Select(s => new { s.ProjectId, s.TargetType, s.TargetValue, s.ReviewedAt, s.ExpiresAt })
                .ToListAsync(ct))
                .Select(s => new { s.ProjectId, s.TargetType, Value = s.TargetValue.Trim(), s.ReviewedAt, s.ExpiresAt,
                    Package = SuppressionRuleEvaluator.ParsePackageTarget(s.TargetValue) })
                .ToList();

            foreach (var f in rows)
            {
                var old = latest.GetValueOrDefault(f.Id);
                var closed = f.Status == FindingStatus.Resolved;
                if (closed && old?.ResolvedAt != null) continue;
                var when = at < f.FirstSeenAt ? f.FirstSeenAt : at.ToUniversalTime();
                if (old != null && when < old.At) when = old.At;

                var isExcluded = f.IsNonProduction && !f.SlaIncludesNonProduction;
                if (isExcluded)
                {
                    if (!closed && old is { Excluded: "NonProduction", ResolvedAt: null }
                        && old.IsKev == f.IsKev && old.Severity == f.Severity)
                    {
                        continue;
                    }

                    var excludedClock = new SlaClock(when, null);
                    if (closed) excludedClock = excludedClock.Resolve(when);
                    db.Add(new SlaCheckpoint
                    {
                        FindingId = f.Id,
                        At = when,
                        Severity = f.Severity,
                        IsKev = f.IsKev,
                        Excluded = "NonProduction",
                        Clock = excludedClock,
                        ResolvedAt = excludedClock.ResolvedAt,
                        PauseUntil = null
                    });
                    continue;
                }

                var applied = policies.Resolve(f.ProjectId, f.CriticalityTier, f.Severity, f.IsKev, f.Reachability);
                var fresh = old == null || old.ResolvedAt.HasValue || old.Excluded != null;
                var origin = old?.Excluded != null
                    ? (f.SlaCountedSince ?? when)
                    : (old == null ? (f.SlaCountedSince ?? f.FirstSeenAt) : when);
                if (origin > when) when = origin;
                var clock = fresh ? new SlaClock(origin, applied) : old!.AtTime(when);
                var matching = approvals.Where(s => (s.ProjectId == null || s.ProjectId == f.ProjectId) &&
                    s.ExpiresAt > when && (s.ReviewedAt == null || s.ReviewedAt <= when) &&
                    (s.TargetType == SuppressionTargetType.Package
                        ? SuppressionRuleEvaluator.MatchesPackage(s.Package, f.Ecosystem, f.Name, f.Version)
                        : MatchesId(s.TargetType, s.Value, f.Type, f.ExternalId, f.License))).ToList();
                var until = matching.Max(s => (DateTimeOffset?)s.ExpiresAt);
                if (clock.PausedAt != null && until == null) clock = clock.Resume(when);
                if (!fresh && ((f.IsKev && !old!.IsKev) || (!f.IsKev && !old!.IsKev && f.Severity > old.Severity)))
                    clock = clock.Escalate(when, applied);
                else if (clock.Applied != applied && !closed) clock = clock.Recalculate(when, applied);

                if (until.HasValue && !clock.PausedAt.HasValue)
                {
                    var start = fresh ? matching.Min(s => s.ReviewedAt) ?? when : when;
                    clock = clock.Pause(start < clock.FirstSeenAt ? clock.FirstSeenAt : start);
                }
                if (closed)
                {
                    clock = clock.Resolve(when);
                    until = null;
                }
                if (old != null && old.Excluded == null && old.Clock == clock && old.PauseUntil == until &&
                    old.IsKev == f.IsKev && old.Severity == f.Severity) continue;

                db.Add(new SlaCheckpoint
                {
                    FindingId = f.Id, At = when, Severity = f.Severity, IsKev = f.IsKev,
                    Excluded = null, Clock = clock, ResolvedAt = clock.ResolvedAt, PauseUntil = until
                });
            }
            await db.SaveChangesAsync(ct);
        }
        if (tx != null) await tx.CommitAsync(ct);
    }

    private static bool MatchesId(SuppressionTargetType target, string value, FindingType type,
        string externalId, string? license)
    {
        bool Same(string? item) => value.Equals(item, StringComparison.OrdinalIgnoreCase);
        return target switch
        {
            SuppressionTargetType.Cve => type == FindingType.Vulnerability && Same(externalId),
            SuppressionTargetType.License => type == FindingType.License && (Same(externalId) || Same(license)),
            _ => false
        };
    }
}
