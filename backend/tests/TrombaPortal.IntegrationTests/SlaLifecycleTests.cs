using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Endpoints;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// Share the isolated schema, scan upload and triage fixtures.
public sealed partial class FindingReachabilityTests
{
    private const string MetricsUrl = "/api/v1/sla/metrics";

    [Fact]
    public async Task Episodes_PreserveEscalationCaps_ActualFixTime_AndHistoryAfterReopening()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var start = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddDays(-55);
        var high = Finding("CVE-1", FindingSeverity.High, null);
        var id = await UploadAsync(h, "cycles", "main", start, high);
        await UploadAsync(h, "cycles", "main", start.AddDays(44), high with { IsKev = true });
        var item = (await ProjectFindings(h, id)).Items.Single();
        Assert.Equal(start.AddDays(44), item.Sla!.StartedAt);
        Assert.Equal(start.AddDays(45), item.SlaDueAt);
        await UploadAsync(h, "cycles", "main", start.AddDays(46), Finding("CVE-B", FindingSeverity.Low, null));
        var fixedItem = (await GlobalFindings(h, extra: "&status=Resolved")).Items.Single();
        Assert.Equal(start.AddDays(46), fixedItem.Sla!.ResolvedAt);
        Assert.Equal(SlaStatus.FixedAfterSla, fixedItem.Sla.Status);
        await UploadAsync(h, "cycles", "main", start.AddDays(49), high, Finding("CVE-B", FindingSeverity.Low, null));
        var late = await UploadScanAsync(h, "cycles", "main", start.AddDays(47), Finding("CVE-B", FindingSeverity.Low, null));
        Assert.False(late.DefaultBranchUpdated);
        var reopened = (await ProjectFindings(h, id)).Items.Single(f => f.ExternalId == "CVE-1");
        Assert.Equal(start.AddDays(49), reopened.Sla!.EpisodeOpenedAt);
        Assert.Equal(start.AddDays(94), reopened.SlaDueAt);

        var report = (await client.GetFromJsonAsync<SlaReport>(MetricsUrl + "?status=FixedAfterSla", Json))!;
        Assert.Equal(1, report.Summary.FixedAfterSla);
        Assert.Equal(46 * 24, report.Summary.MttrHours);
        Assert.Equal(1, report.Days.Sum(d => d.FixedAfterSla));
        Assert.Single(report.Items);
        var historical = (await client.GetFromJsonAsync<SlaReport>(
            $"{MetricsUrl}?range=custom&from={start:yyyy-MM-dd}&to={start.AddDays(45):yyyy-MM-dd}&severity=Kev,Critical&projectId={id}", Json))!;
        Assert.Equal(1, historical.Summary.Breached);
        Assert.Equal(0, historical.Summary.ResolvedCount);
        var newOnly = (await client.GetFromJsonAsync<SlaReport>(MetricsUrl + "?issueScope=new", Json))!;
        Assert.Equal(0, newOnly.Summary.ResolvedCount);
        Assert.Equal(1, newOnly.OnTrack);
        Assert.Equal(1, newOnly.NoSla);
        var onTrack = (await client.GetFromJsonAsync<SlaReport>(MetricsUrl + "?status=OnTrack", Json))!;
        Assert.Equal("CVE-1", Assert.Single(onTrack.Items).Advisory);
        var dashboard = (await client.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview?days=90", Json))!;
        Assert.Equal(46 * 24, dashboard.SlaMetrics.OverallMttrHours);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(MetricsUrl + "?range=custom")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(MetricsUrl + "?severity=invalid")).StatusCode);
    }

    [Fact]
    public async Task CliSuppression_DoesNotPause_OverlappingPortalApprovalsPauseUntilLastRevocation()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var id = await UploadAsync(h, "pauses", "main", DateTimeOffset.UtcNow.AddDays(-5),
            Finding("CVE-2026-1234", FindingSeverity.High, null, kev: true) with { IsSuppressed = true });
        async Task<FindingSla> Read() => (await GlobalFindings(h)).Items.Single().Sla!;
        var initial = await Read();
        Assert.Equal(SlaStatus.Breached, initial.Status);
        Assert.Equal(FindingStatus.Suppressed, (await GlobalFindings(h)).Items.Single().Status);
        Assert.Single((await GlobalFindings(h, extra: "&overdueSlaOnly=true")).Items);
        client.DefaultRequestHeaders.Remove(AuthHeaders.DevRole);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        async Task<Guid> Approve(Guid? project, int days)
        {
            var response = await client.PostAsJsonAsync("/api/v1/suppressions", new CreateSuppressionRequest(
                project, SuppressionTargetType.Cve, "CVE-2026-1234", SuppressionReasonType.FalsePositive,
                "Confirmed by code inspection", DateTimeOffset.UtcNow.AddDays(days)), Json);
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<SuppressionResponse>(Json))!.Id;
        }
        var first = await Approve(id, 1);
        var second = await Approve(null, 2);
        Assert.Equal(SlaStatus.Paused, (await Read()).Status);
        Assert.Empty((await GlobalFindings(h, extra: "&overdueSlaOnly=true")).Items);
        (await client.DeleteAsync($"/api/v1/suppressions/{second}")).EnsureSuccessStatusCode();
        Assert.Equal(SlaStatus.Paused, (await Read()).Status);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var paused = await db.Set<SlaCheckpoint>().OrderByDescending(c => c.Id).FirstAsync();
        var expired = paused.AtTime(paused.PauseUntil!.Value);
        Assert.Null(expired.PausedAt);
        Assert.InRange((expired.DueAt!.Value - initial.DueAt!.Value).TotalHours, 23.99, 24.01);
        (await client.DeleteAsync($"/api/v1/suppressions/{first}")).EnsureSuccessStatusCode();
        var resumed = await Read();
        Assert.Equal(SlaStatus.Breached, resumed.Status);
        Assert.True(resumed.DueAt > initial.DueAt);
    }

    [Fact]
    public async Task DailyAlerts_DeduplicateByUtcDayAndState_AndNeverCallExternalConnectors()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var start = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddDays(-8).AddHours(13);
        var project = await UploadAsync(h, "alerts", "main", start,
            Finding("CVE-A", FindingSeverity.High, null, kev: true));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var entity = await db.Projects.SingleAsync(p => p.Id == project);
        entity.CriticalityTier = ProjectCriticalityTier.Tier1;
        await SlaRecorder.SaveAsync(db, start.AddHours(1), default, refresh: true, projectId: project);
        Assert.Equal(1, await SlaAlerts.EnqueueAsync(db, start.AddHours(40), default));
        Assert.Equal(0, await SlaAlerts.EnqueueAsync(db, start.AddHours(41), default));
        Assert.Equal(1, await SlaAlerts.EnqueueAsync(db, start.AddHours(49), default));
        Assert.Equal(0, await SlaAlerts.EnqueueAsync(db, start.AddHours(50), default));
        Assert.Single(await db.OutboxMessages.Where(m => m.EventType == DomainEventTypes.SlaBreached).ToListAsync());
        Assert.Equal(1, await SlaAlerts.EnqueueAsync(db, start.AddHours(73), default));
        var dispatcher = new OutboxDispatcherService(db, [new NoExternalDelivery()],
            Microsoft.Extensions.Options.Options.Create(new TrombaPortal.Modules.Integrations.IntegrationsOptions()),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OutboxDispatcherService>.Instance);
        await dispatcher.DispatchBatchAsync(default);
        Assert.Equal(3, await db.OutboxMessages.CountAsync(m => m.ProcessedAt != null && m.DeduplicationKey!.StartsWith("sla:")));
    }

    private sealed class NoExternalDelivery : IIntegrationEventHandler
    {
        public Task HandleAsync(OutboxMessage message, CancellationToken ct) =>
            throw new InvalidOperationException("Portal-only event escaped");
    }
}
