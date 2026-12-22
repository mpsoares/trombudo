using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Governance.Endpoints;

public sealed record SlaDay(DateOnly Day, int Breached, int AtRisk, int FixedWithinSla, int FixedAfterSla);
public sealed record SlaDetail(Guid FindingId, Guid ProjectId, string Project, string Advisory,
    string Package, FindingSeverity Severity, bool IsKev, FindingSla Sla);
public sealed record SlaReport(DateTimeOffset From, DateTimeOffset Until, DateTimeOffset? HistoryFrom,
    SlaMetrics Summary, int OnTrack, int Paused, int NoSla, List<SlaDay> Days, List<SlaDetail> Items, int TotalCount,
    int ExcludedNonProduction = 0);

internal static class SlaMetricsEndpoint
{
    internal static void MapSlaMetrics(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet("/api/v1/sla/metrics", GetAsync).WithTags("Governance")
            .RequireAuthorization(AuthPolicies.RequireDev).WithName("GetSlaMetrics")
            .Produces<SlaReport>().ProducesProblem(400);

    private static async Task<IResult> GetAsync(TrombaDbContext db, CancellationToken ct,
        string range = "30d", DateOnly? from = null, DateOnly? to = null, string issueScope = "all",
        string? severity = null, Guid? projectId = null, SlaStatus? status = null, DateOnly? day = null, int page = 1)
    {
        var now = DateTimeOffset.UtcNow;
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var length = range switch { "30d" => 30, "90d" => 90, "180d" => 180, "365d" => 365, "custom" => 0, _ => -1 };
        if (length < 0 || (length == 0 && (from == null || to == null || from > to || to > today)) ||
            issueScope is not ("all" or "new") || page < 1 || page > int.MaxValue / 50 ||
            (status != null && !Enum.IsDefined(status.Value)))
            return Invalid("Select a valid UTC range, scope, status and page.");
        var start = length == 0 ? from!.Value : today.AddDays(1 - length);
        var end = length == 0 ? to!.Value : today;
        if (day < start || day > end) return Invalid("Select a day inside the report.");
        var filters = new HashSet<SlaCondition>();
        foreach (var value in severity?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries) ?? [])
        {
            if (!Enum.TryParse<SlaCondition>(value, true, out var filter) || !Enum.IsDefined(filter))
                return Invalid("Select KEV, Critical, High, Medium or Low.");
            filters.Add(filter);
        }
        var since = Midnight(start);
        var until = end == today ? now : Midnight(end.AddDays(1)).AddTicks(-1);
        var query = db.Set<SlaCheckpoint>().AsNoTracking().Where(c => !c.Finding.Project.IsArchived);
        if (projectId != null) query = query.Where(c => c.Finding.ProjectId == projectId);
        var historyFrom = await query.MinAsync(c => (DateTimeOffset?)c.At, ct);
        // Retain the last decision before the range and each subsequent transition.
        var prior = await SlaHistory.Latest(query.Where(c => c.At < since)).ToListAsync(ct);
        var changes = await query.Where(c => c.At >= since && c.At <= until)
            .OrderBy(c => c.At).ThenBy(c => c.Id).ToListAsync(ct);
        var active = prior.Where(c => c.ResolvedAt == null).ToDictionary(c => c.FindingId);
        var closed = new List<SlaCheckpoint>();
        var points = new List<SlaDay>();
        var details = new List<(Guid Id, SlaCheckpoint Entry, FindingSla Sla)>();
        var index = 0;
        var newOnly = issueScope == "new";
        var severities = filters.Where(c => c != SlaCondition.Kev)
            .Select(c => Enum.Parse<FindingSeverity>(c.ToString())).ToHashSet();
        bool Include(SlaCheckpoint c) =>
            (!newOnly || c.Clock.FirstSeenAt >= since) &&
            (filters.Count == 0 || (c.IsKev && filters.Contains(SlaCondition.Kev)) || severities.Contains(c.Severity));
        SlaIssue Issue(SlaCheckpoint c, DateTimeOffset at) =>
            new(c.FindingId, projectId ?? Guid.Empty, c.Severity, c.IsKev, c.AtTime(at), c.Excluded != null);

        // Days before tracking started are unknown, not zero. Daily fixes are flows, open counts are snapshots.
        var firstDay = historyFrom.HasValue ? DateOnly.FromDateTime(historyFrom.Value.UtcDateTime) : end.AddDays(1);
        for (var date = start > firstDay ? start : firstDay; date <= end; date = date.AddDays(1))
        {
            ct.ThrowIfCancellationRequested();
            var at = date == end ? until : Midnight(date.AddDays(1)).AddTicks(-1);
            var fixedToday = new List<SlaCheckpoint>();
            while (index < changes.Count && changes[index].At <= at)
            {
                var item = changes[index++];
                if (item.ResolvedAt != null)
                {
                    active.Remove(item.FindingId);
                    if (Include(item)) fixedToday.Add(item);
                }
                else active[item.FindingId] = item;
            }
            closed.AddRange(fixedToday);
            var snapshot = active.Values.Where(Include).Concat(fixedToday);
            var totals = SlaMetrics.Calculate(snapshot.Select(c => Issue(c, at)), Midnight(date), at);
            points.Add(new(date, totals.Breached, totals.AtRisk, totals.FixedWithinSla, totals.FixedAfterSla));
            if (date != day && (day.HasValue || date != end)) continue;
            foreach (var item in active.Values.Where(Include).Concat(day.HasValue ? fixedToday : closed))
            {
                var sla = FindingSla.From(item, at);
                if (status.HasValue ? sla.Status != status :
                    sla.Status is not (SlaStatus.Breached or SlaStatus.AtRisk or SlaStatus.FixedWithinSla or SlaStatus.FixedAfterSla))
                    continue;
                if (sla.Status == SlaStatus.NotApplicable && sla.ResolvedAt != null) continue;
                details.Add((item.FindingId, item, sla));
            }
        }

        var summary = SlaMetrics.Calculate(active.Values.Where(Include).Concat(closed).Select(c => Issue(c, until)), since, until);
        var slice = details.OrderBy(x => x.Sla.DueAt).ThenBy(x => x.Id).Skip((page - 1) * 50).Take(50).ToList();
        var ids = slice.Select(x => x.Id).ToArray();
        var labels = await db.Findings.Where(f => ids.Contains(f.Id))
            .Select(f => new { f.Id, f.ProjectId, f.Project.Slug, f.ExternalId, f.Package.Name, f.Package.Version })
            .ToDictionaryAsync(f => f.Id, ct);
        var rows = slice.Select(x =>
        {
            var f = labels[x.Id];
            return new SlaDetail(x.Id, f.ProjectId, f.Slug, f.ExternalId, $"{f.Name}@{f.Version}",
                x.Entry.Severity, x.Entry.IsKev, x.Sla);
        }).ToList();
        var includedOpen = active.Values.Where(Include).ToList();
        var excludedNonProduction = includedOpen.Count(c => c.Excluded != null);
        var open = includedOpen.Where(c => c.Excluded == null).CountBy(c => c.AtTime(until).StatusAt(until)).ToDictionary();
        return Results.Ok(new SlaReport(since, until, historyFrom, summary,
            open.GetValueOrDefault(SlaStatus.OnTrack), open.GetValueOrDefault(SlaStatus.Paused),
            open.GetValueOrDefault(SlaStatus.NotApplicable), points, rows, details.Count, excludedNonProduction));
    }

    private static DateTimeOffset Midnight(DateOnly date) => new(date.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
    private static IResult Invalid(string message) => Results.Problem(statusCode: 400, title: message);
}
