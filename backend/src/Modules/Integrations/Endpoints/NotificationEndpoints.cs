using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

/// <summary>The events in the outbox, as people read them. Rules: <c>plan/specs/notifications.md</c>.</summary>
internal static class NotificationEndpoints
{
    private const int Days = 30;
    private const int Limit = 100;

    internal static void MapNotifications(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet("/api/v1/notifications", GetAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetNotifications").WithTags("Notifications")
            .WithSummary("Recent alerts, suppression reviews and digests, newest first.")
            .Produces<NotificationItem[]>();

    private sealed record Entry(string EventType, Guid? ProjectId, string? ProjectName, DateTime Day,
        DateTimeOffset OccurredAt, int Count, Guid? FindingId, string? Subject, string? Origin, string? VendorName);

    private sealed record WatchlistEntry(string RuleKey, string Keyword, DateTime Day, DateTimeOffset OccurredAt, int Count);

    private static async Task<IResult> GetAsync(ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var since = now.AddDays(-Days);
        var appSec = user.CanDecideAppSec();
        var decidable = Enum.GetValues<SuppressionTargetType>().Where(user.CanDecide).Select(t => t.ToString()).ToArray();

        // A signal without a finding is about releases, which only those who review can open. They stay relevant after archiving.
        // SlaAlerts and the expiry check repeat an event every day, with the day in its key. An event whose key also
        // exists for the day before is such a repeat.
        var entries = await db.Database.SqlQuery<Entry>($"""
            SELECT e."EventType", e."ProjectId", p."Name" AS "ProjectName", e."Day",
                   max(e."CreatedAt") AS "OccurredAt",
                   count(DISTINCT coalesce(f."Id", s."Id", x."Id"))::int AS "Count",
                   min(f."Id"::text)::uuid AS "FindingId",
                   min(coalesce(f."ExternalId", s."TargetValue", x."AdvisoryId")) AS "Subject",
                   p."Origin", p."VendorName"
            FROM (
                SELECT o.*, date_trunc('day', o."CreatedAt" AT TIME ZONE 'UTC') AS "Day"
                FROM outbox_messages o WHERE o."CreatedAt" >= {since}
            ) e
            LEFT JOIN projects p ON p."Id" = e."ProjectId"
            LEFT JOIN findings f ON f."Id" = (e."PayloadJson"->>'findingId')::uuid
                AND e."EventType" IN ('SlaAtRisk', 'SlaBreached', 'NewCriticalFinding', 'EpssSpike', 'KnownExploited', 'NewAdvisoryAlert')
            LEFT JOIN suppressions s ON s."Id" = (e."PayloadJson"->>'suppressionId')::uuid AND s."ExpiresAt" > {now}
                AND (e."EventType" = 'SuppressionRequested' AND s."Status" = 'Pending' AND s."TargetType" = ANY({decidable})
                     OR e."EventType" = 'SuppressionExpiringSoon' AND s."Status" = 'Approved'
                        AND s."ExpiresAt" <= (e."PayloadJson"->>'expiresAt')::timestamptz)
            LEFT JOIN exploitation_signals x ON x."Id" = (e."PayloadJson"->>'signalId')::uuid
                AND e."EventType" = 'KnownExploited' AND e."PayloadJson"->>'findingId' IS NULL AND {appSec}
            WHERE (p."IsArchived" IS NOT TRUE OR x."Id" IS NOT NULL) AND coalesce(f."Id", s."Id", x."Id") IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1 FROM outbox_messages y WHERE y."DeduplicationKey" = CASE
                        WHEN e."EventType" IN ('SlaAtRisk', 'SlaBreached')
                            THEN 'sla:' || to_char(e."Day" - interval '1 day', 'YYYYMMDD') || substr(e."DeduplicationKey", 13)
                        WHEN e."EventType" = 'SuppressionExpiringSoon'
                            THEN left(e."DeduplicationKey", -10) || to_char(e."Day" - interval '1 day', 'YYYY-MM-DD')
                        END)
                -- The same check already told about this finding, as critical or exploited.
                AND NOT (e."EventType" = 'NewAdvisoryAlert' AND EXISTS (
                    SELECT 1 FROM outbox_messages y WHERE y."CreatedAt" = e."CreatedAt"
                        AND y."DeduplicationKey" = 'NewCriticalFinding:' || replace(e."PayloadJson"->>'findingId', '-', '')))
            GROUP BY e."EventType", e."ProjectId", p."Name", p."Origin", p."VendorName", e."Day"
            ORDER BY "OccurredAt" DESC LIMIT {Limit}
            """).ToListAsync(ct);

        var digests = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.EventType == DomainEventTypes.WeeklyExecutiveDigest && m.CreatedAt >= since)
            .OrderByDescending(m => m.CreatedAt).Take(Limit)
            .Select(m => new { m.Id, m.CreatedAt, m.PayloadJson }).ToListAsync(ct);

        // The first check for exploited vulnerabilities sums up all projects, so it belongs to no finding.
        var firstRun = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.DeduplicationKey == ExploitationSignal.FirstRunKey && m.CreatedAt >= since)
            .Select(m => new { m.Id, m.CreatedAt, m.PayloadJson }).ToListAsync(ct);

        // Only those who may open a case hear about it, and the entry does not say what it is about.
        var deadlines = appSec ? await CraDeadlineAlerts.CurrentAsync(db, since, ct) : [];

        // Watchlist matches (for every role): one entry per rule and UTC day, counting matched advisories (§8).
        var watchlistEntries = await db.Database.SqlQuery<WatchlistEntry>($"""
            SELECT COALESCE(o."PayloadJson"->>'ruleId', o."PayloadJson"->>'keyword', 'watchlist') AS "RuleKey",
                   COALESCE(o."PayloadJson"->>'keyword', 'watchlist') AS "Keyword",
                   date_trunc('day', o."CreatedAt" AT TIME ZONE 'UTC') AS "Day",
                   max(o."CreatedAt") AS "OccurredAt",
                   sum(CASE WHEN o."PayloadJson"->>'kind' = 'firstRun'
                            THEN COALESCE((o."PayloadJson"->>'count')::int, 0)
                            ELSE 1 END)::int AS "Count"
            FROM outbox_messages o
            WHERE o."EventType" = 'SystemAdvisoryMatched'
              AND o."CreatedAt" >= {since}
              AND COALESCE(o."PayloadJson"->>'destination', 'Portal') = 'Portal'
            GROUP BY COALESCE(o."PayloadJson"->>'ruleId', o."PayloadJson"->>'keyword', 'watchlist'),
                     COALESCE(o."PayloadJson"->>'keyword', 'watchlist'),
                     date_trunc('day', o."CreatedAt" AT TIME ZONE 'UTC')
            HAVING sum(CASE WHEN o."PayloadJson"->>'kind' = 'firstRun'
                            THEN COALESCE((o."PayloadJson"->>'count')::int, 0)
                            ELSE 1 END) > 0
            ORDER BY "OccurredAt" DESC LIMIT {Limit}
            """).ToListAsync(ct);

        var items = entries
            .Select(e => new NotificationItem(
                $"{e.EventType}:{e.ProjectId?.ToString() ?? "global"}:{e.Day:yyyyMMdd}", Enum.Parse<NotificationKind>(e.EventType),
                e.OccurredAt, e.ProjectId, e.ProjectName, e.Count,
                e.Count == 1 ? e.FindingId : null, e.Count == 1 ? e.Subject : null, Digest: null,
                ProjectOrigin: e.Origin is null ? null : Enum.Parse<ProjectOrigin>(e.Origin), VendorName: e.VendorName))
            .Concat(digests.Select(d => new NotificationItem(
                d.Id.ToString(), NotificationKind.WeeklyExecutiveDigest, d.CreatedAt, null, null, 1, null, null,
                JsonSerializer.Deserialize<ExecutiveDigestSnapshot>(d.PayloadJson, JsonSerializerOptions.Web))))
            .Concat(firstRun
                .Select(f => new NotificationItem(f.Id.ToString(), NotificationKind.KnownExploited, f.CreatedAt, null, null,
                    JsonSerializer.Deserialize<JsonElement>(f.PayloadJson).GetProperty("count").GetInt32(), null, null, null))
                .Where(i => i.Count > 0))
            .Concat(deadlines.Select(d => new NotificationItem(
                d.Message.Id.ToString(), d.Event.Moment == CraMoment.Passed ? NotificationKind.CraDeadlinePassed : NotificationKind.CraDeadlineNear,
                d.Message.CreatedAt, null, null, 1, null, $"case {d.Number}, {CraClock.Label(d.Event.Step).ToLowerInvariant()}", null, d.Event.CaseId)))
            .Concat(watchlistEntries.Select(w => new NotificationItem(
                $"SystemAdvisoryMatched:{w.RuleKey}:{w.Day:yyyyMMdd}", NotificationKind.SystemAdvisoryMatched,
                w.OccurredAt, null, null, w.Count, null, w.Keyword, Digest: null)))
            .OrderByDescending(i => i.OccurredAt).Take(Limit).ToArray();
        return Results.Ok(items);
    }
}
