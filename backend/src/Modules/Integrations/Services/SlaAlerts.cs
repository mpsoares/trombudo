using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>Portal-only events. Each active state can occur once per finding per UTC day.</summary>
public static class SlaAlerts
{
    public static async Task<int> EnqueueAsync(TrombaDbContext db, DateTimeOffset now, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(76190, 4)", ct);
        var prefix = $"sla:{now.UtcDateTime:yyyyMMdd}:";
        var existing = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.DeduplicationKey != null && m.DeduplicationKey.StartsWith(prefix))
            .Select(m => m.DeduplicationKey).ToHashSetAsync(ct);
        var projects = await db.Findings.Where(f => !f.Project.IsArchived && f.Status != FindingStatus.Resolved)
            .Select(f => new { f.Id, f.ProjectId }).ToDictionaryAsync(f => f.Id, f => f.ProjectId, ct);
        var query = db.Set<SlaCheckpoint>().AsNoTracking()
            .Where(c => !c.Finding.Project.IsArchived && c.Finding.Status != FindingStatus.Resolved && c.At <= now);
        var rows = await SlaHistory.Latest(query).ToListAsync(ct);
        var count = 0;
        foreach (var row in rows)
        {
            if (!projects.TryGetValue(row.FindingId, out var project)) continue;
            var clock = row.AtTime(now);
            var kind = clock.StatusAt(now) switch
            {
                SlaStatus.AtRisk => DomainEventTypes.SlaAtRisk,
                SlaStatus.Breached => DomainEventTypes.SlaBreached,
                _ => null
            };
            var key = $"{prefix}{row.FindingId:N}:{kind}";
            if (kind == null || !existing.Add(key)) continue;
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(), ProjectId = project, CreatedAt = now, NextAttemptAt = now,
                EventType = kind, DeduplicationKey = key,
                PayloadJson = JsonSerializer.Serialize(new { findingId = row.FindingId, dueAt = clock.DueAt })
            });
            count++;
        }
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return count;
    }
}
