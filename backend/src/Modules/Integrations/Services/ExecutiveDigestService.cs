using TrombaPortal.Infrastructure.Governance;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using NuGet.Versioning;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class ExecutiveDigestService(TrombaDbContext db)
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<ExecutiveDigestSettingsResponse> GetSettingsAsync(CancellationToken ct)
    {
        var row = await db.ExecutiveDigestSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        if (row is null)
        {
            return new ExecutiveDigestSettingsResponse(
                Enabled: false,
                DayOfWeek: DayOfWeek.Monday,
                HourUtc: 8,
                StaleDaysThreshold: 14,
                LastSentAt: null,
                UpdatedBy: null,
                UpdatedAt: null);
        }

        return new ExecutiveDigestSettingsResponse(
            row.Enabled,
            row.DayOfWeek,
            row.HourUtc,
            row.StaleDaysThreshold,
            row.LastSentAt,
            row.UpdatedBy,
            row.UpdatedAt);
    }

    public async Task<ExecutiveDigestSettingsResponse> UpdateSettingsAsync(
        UpdateExecutiveDigestSettingsRequest request,
        string actor,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var row = await db.ExecutiveDigestSettings.FirstOrDefaultAsync(ct);
        if (row is null)
        {
            row = new ExecutiveDigestSettings
            {
                Id = Guid.NewGuid(),
            };
            db.ExecutiveDigestSettings.Add(row);
        }

        row.Enabled = request.Enabled;
        row.DayOfWeek = request.DayOfWeek;
        row.HourUtc = Math.Clamp(request.HourUtc, 0, 23);
        row.StaleDaysThreshold = Math.Clamp(request.StaleDaysThreshold, 1, 365);
        row.UpdatedBy = actor;
        row.UpdatedAt = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "ExecutiveDigest.Updated",
            EntityType = nameof(ExecutiveDigestSettings),
            EntityId = row.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                row.Enabled,
                dayOfWeek = row.DayOfWeek.ToString(),
                row.HourUtc,
                row.StaleDaysThreshold
            }, JsonOptions),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return new ExecutiveDigestSettingsResponse(
            row.Enabled,
            row.DayOfWeek,
            row.HourUtc,
            row.StaleDaysThreshold,
            row.LastSentAt,
            row.UpdatedBy,
            row.UpdatedAt);
    }

    public async Task<ExecutiveDigestSnapshot> BuildSnapshotAsync(int staleDaysThreshold, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var projects = await db.Projects
            .AsNoTracking()
            .Where(p => !p.IsArchived)
            .Select(p => new
            {
                p.Id, p.CriticalityTier, p.LastScanAt,
                // Same rule as the dashboard: a project with no package and no unresolved finding has no score.
                HasData = db.ProjectDependencies.Any(d => d.ProjectId == p.Id)
                    || db.Findings.Any(f => f.ProjectId == p.Id && f.Status != FindingStatus.Resolved)
            })
            .ToListAsync(ct);

        var projectIds = projects.Select(p => p.Id).ToList();
        var findings = projectIds.Count == 0
            ? []
            : await db.Findings
                .AsNoTracking()
                .Where(f => projectIds.Contains(f.ProjectId))
                .Select(f => new
                {
                    f.Id,
                    f.ProjectId,
                    f.Type,
                    f.Severity,
                    f.Status,
                    f.IsKev,
                    f.FixedVersion,
                    f.Reachability,
                    f.Project.CriticalityTier,
                    Counted = !f.IsNonProduction || f.Project.SlaIncludesNonProduction,
                    f.FirstSeenAt,
                    f.LastSeenAt,
                    f.Package.Ecosystem,
                    PackageName = f.Package.Name
                })
                .ToListAsync(ct);

        // Same scope as the dashboard: test and development-only findings count only where the project says so.
        var openFindings = findings.Where(f => f.Status == FindingStatus.Open && f.Counted).ToList();
        var openByProject = openFindings.GroupBy(f => f.ProjectId).ToDictionary(g => g.Key, g => g.ToList());

        double weightedSum = 0;
        double totalWeight = 0;
        foreach (var p in projects.Where(p => p.HasData))
        {
            var projOpen = openByProject.TryGetValue(p.Id, out var list) ? list : [];
            var kev = projOpen.Count(f => f.IsKev);
            var crit = projOpen.Count(f => !f.IsKev && f.Severity == FindingSeverity.Critical);
            var high = projOpen.Count(f => !f.IsKev && f.Severity == FindingSeverity.High);
            var med = projOpen.Count(f => f.Severity == FindingSeverity.Medium);
            var low = projOpen.Count(f => f.Severity == FindingSeverity.Low);
            var lic = projOpen.Count(f => f.Type == FindingType.License);

            var penalty = Math.Min(60.0, kev * 20.0)
                        + Math.Min(48.0, crit * 12.0)
                        + Math.Min(32.0, high * 4.0)
                        + Math.Min(15.0, med * 1.0)
                        + Math.Min(5.0, low * 0.25)
                        + Math.Min(24.0, lic * 6.0);
            var score = Math.Clamp((int)Math.Round(100.0 - penalty), 0, 100);
            var weight = p.CriticalityTier switch
            {
                ProjectCriticalityTier.Tier1 => 3.0,
                ProjectCriticalityTier.Tier2 => 2.0,
                ProjectCriticalityTier.Tier3 => 1.0,
                _ => 0.5
            };
            weightedSum += score * weight;
            totalWeight += weight;
        }

        int? orgScore = totalWeight > 0 ? Math.Clamp((int)Math.Round(weightedSum / totalWeight), 0, 100) : null;
        var orgGrade = orgScore switch
        {
            null => null,
            >= 90 => "A",
            >= 80 => "B",
            >= 70 => "C",
            >= 55 => "D",
            _ => "F"
        };

        var policies = await SlaHistory.LoadAsync(db, ct, findings.Select(f => f.Id).ToArray());
        var overdueSla = findings.Count(f => f.Status != FindingStatus.Resolved && policies.Evaluate(f.Id, f.ProjectId, f.CriticalityTier,
            f.Severity, f.IsKev, f.Reachability, f.Status, f.FirstSeenAt, now)?.Status == SlaStatus.Breached);

        var last7Days = now.AddDays(-7);
        var resolvedLast7 = (await SlaHistory.ResolutionsAsync(db, projectIds.ToArray(), last7Days, now, ct)).Count;

        var staleCutoff = now.AddDays(-Math.Clamp(staleDaysThreshold, 1, 365));
        var staleCount = projects.Count(p => p.LastScanAt == null || p.LastScanAt.Value < staleCutoff);

        var expiringCutoff = now.AddDays(14);
        var suppressions = await db.Suppressions
            .AsNoTracking()
            .Select(s => new { s.Status, s.ExpiresAt })
            .ToListAsync(ct);

        var pendingSup = suppressions.Count(s => s.Status == SuppressionStatus.Pending);
        var expiringSup = suppressions.Count(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now && s.ExpiresAt <= expiringCutoff);

        var topWin = openFindings
            .Where(f => f.Type == FindingType.Vulnerability && !string.IsNullOrWhiteSpace(f.FixedVersion))
            .GroupBy(f => $"{f.Ecosystem}:{f.PackageName}", StringComparer.OrdinalIgnoreCase)
            .Select(g => new
            {
                Key = g.Key,
                // Same order as the dashboard's quick wins: newest first, versions that cannot be parsed last.
                Target = g.Select(x => x.FixedVersion!)
                    .OrderByDescending(v => NuGetVersion.TryParse(v.Trim(), out var parsed) ? parsed : null!, VersionComparer.VersionRelease)
                    .ThenBy(v => v, StringComparer.Ordinal)
                    .First(),
                Count = g.Count(),
                Score = g.Count(x => x.IsKev) * 100 + g.Count(x => x.Severity == FindingSeverity.Critical) * 10 + g.Count(x => x.Severity == FindingSeverity.High) * 3 + g.Count()
            })
            .OrderByDescending(x => x.Score)
            .FirstOrDefault();

        var topQuickWin = topWin is null
            ? null
            : $"{topWin.Key} -> {topWin.Target} (-{topWin.Count} findings)";

        return new ExecutiveDigestSnapshot(
            GeneratedAt: now,
            HealthScore: orgScore,
            HealthGrade: orgGrade,
            ActiveProjectsCount: projects.Count,
            OpenTotal: openFindings.Count,
            OpenCritical: openFindings.Count(f => f.Severity == FindingSeverity.Critical),
            OpenHigh: openFindings.Count(f => f.Severity == FindingSeverity.High),
            KevOpenCount: openFindings.Count(f => f.IsKev),
            OverdueSlaCount: overdueSla,
            ResolvedLast7Days: resolvedLast7,
            PendingSuppressionsCount: pendingSup,
            ExpiringSuppressionsCount: expiringSup,
            StaleProjectsCount: staleCount,
            TopQuickWin: topQuickWin);
    }

    public async Task<bool> EnqueueDigestIfDueAsync(CancellationToken ct)
    {
        var settings = await db.ExecutiveDigestSettings.FirstOrDefaultAsync(ct);
        if (settings is null || !settings.Enabled)
        {
            return false;
        }

        var now = DateTimeOffset.UtcNow;
        if (now.DayOfWeek != settings.DayOfWeek || now.Hour < settings.HourUtc)
        {
            return false;
        }

        var isoWeek = ISOWeek.GetWeekOfYear(now.UtcDateTime);
        var isoYear = ISOWeek.GetYear(now.UtcDateTime);
        var dedupKey = $"weekly-digest:{isoYear}-W{isoWeek:D2}";

        var alreadyQueued = await db.OutboxMessages
            .AsNoTracking()
            .AnyAsync(m => m.DeduplicationKey == dedupKey, ct);
        if (alreadyQueued)
        {
            return false;
        }

        var snapshot = await BuildSnapshotAsync(settings.StaleDaysThreshold, ct);
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = Guid.NewGuid(),
            EventType = DomainEventTypes.WeeklyExecutiveDigest,
            ProjectId = null,
            DeduplicationKey = dedupKey,
            PayloadJson = JsonSerializer.Serialize(snapshot, JsonOptions),
            CreatedAt = now,
            NextAttemptAt = now
        });

        settings.LastSentAt = now;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<SendExecutiveDigestResponse> SendNowAsync(
        string actor,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var settings = await db.ExecutiveDigestSettings.FirstOrDefaultAsync(ct);
        var staleThreshold = settings?.StaleDaysThreshold ?? 14;
        var snapshot = await BuildSnapshotAsync(staleThreshold, ct);

        var outboxId = Guid.NewGuid();
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = outboxId,
            EventType = DomainEventTypes.WeeklyExecutiveDigest,
            ProjectId = null,
            DeduplicationKey = $"weekly-digest:manual:{outboxId:N}",
            PayloadJson = JsonSerializer.Serialize(snapshot, JsonOptions),
            CreatedAt = now,
            NextAttemptAt = now
        });

        if (settings is not null)
        {
            settings.LastSentAt = now;
        }

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "ExecutiveDigest.Triggered",
            EntityType = nameof(ExecutiveDigestSettings),
            EntityId = outboxId.ToString(),
            DetailsJson = JsonSerializer.Serialize(snapshot, JsonOptions),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return new SendExecutiveDigestResponse(
            OutboxMessageId: outboxId,
            Dispatched: false,
            Message: "Executive digest snapshot recorded in the portal.",
            Snapshot: snapshot);
    }
}
