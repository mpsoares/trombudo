using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Api.Observability;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ObservabilityIntegrationTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "obs_" + Guid.NewGuid().ToString("N");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
        {
            SearchPath = schema,
            Pooling = false
        }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start() =>
        root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("Observability:OtlpEndpoint", "");
            builder.UseSetting("Observability:Links:LogsUrl", "https://logs.example.test/explore");
            builder.UseSetting("Observability:Links:TracesUrl", "javascript:alert(1)");
            builder.UseSetting("Observability:Links:DashboardsUrl", "https://dashboards.example.test");
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
        });

    private static HttpClient Client(WebApplicationFactory<Program> app, string role)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "obs@test.example");
        return client;
    }

    [Fact]
    public async Task Healthz_Readyz_Health_AndAdminDiagnostics_WorkWithRoleGuards()
    {
        await using var app = Start();
        using var anon = app.CreateClient();
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var admin = Client(app, AuthRoles.Admin);

        var healthz = await anon.GetAsync("/healthz");
        Assert.Equal(HttpStatusCode.OK, healthz.StatusCode);
        var liveness = await healthz.Content.ReadFromJsonAsync<LivenessResponse>();
        Assert.Equal("Alive", liveness!.Status);

        var readyz = await anon.GetAsync("/readyz");
        Assert.Equal(HttpStatusCode.OK, readyz.StatusCode);
        var readiness = await readyz.Content.ReadFromJsonAsync<ReadinessResponse>();
        Assert.Equal("Ready", readiness!.Status);
        Assert.Equal("Connected", readiness.Database);

        // Legacy /health stays working for compose healthchecks.
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync("/health")).StatusCode);

        // Admin diagnostics is strictly Admin-only.
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync("/api/v1/admin/diagnostics")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/v1/admin/diagnostics")).StatusCode);

        var diagResp = await admin.GetAsync("/api/v1/admin/diagnostics");
        Assert.Equal(HttpStatusCode.OK, diagResp.StatusCode);
        var diag = await diagResp.Content.ReadFromJsonAsync<AdminDiagnosticsResponse>();
        Assert.NotNull(diag);
        Assert.Equal("Alive", diag!.LivenessStatus);
        Assert.Equal("Ready", diag.ReadinessStatus);
        Assert.Equal("Connected", diag.DatabaseStatus);
        Assert.False(diag.OtlpEnabled);
        Assert.Null(diag.OtlpEndpointHost);
        Assert.Equal("https://logs.example.test/explore", diag.Links.LogsUrl);
        Assert.Null(diag.Links.TracesUrl); // javascript: stripped
        Assert.Equal("https://dashboards.example.test/", diag.Links.DashboardsUrl);
    }

    [Fact]
    public async Task TraceParent_PropagatesFromHttpRequestToOutboxAndLinksAsyncDispatchSpan()
    {
        await using var app = Start();
        using var admin = Client(app, AuthRoles.Admin);

        const string originTraceId = "4bf92f3577b34da6a3ce929d0e0e4736";
        const string originSpanId = "00f067aa0ba902b7";
        var incomingTraceParent = $"00-{originTraceId}-{originSpanId}-01";

        using var sendReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/integrations/executive-digest/send-now");
        sendReq.Headers.Add("traceparent", incomingTraceParent);
        var sendResp = await admin.SendAsync(sendReq);
        Assert.Equal(HttpStatusCode.OK, sendResp.StatusCode);

        // Response echoes W3C traceparent preserving the originating traceId.
        Assert.True(sendResp.Headers.TryGetValues("traceparent", out var respTraceParents));
        var echoed = Assert.Single(respTraceParents);
        Assert.StartsWith($"00-{originTraceId}-", echoed);

        // OutboxMessage persisted the originating TraceParent.
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var outboxRow = await db.OutboxMessages.AsNoTracking().SingleAsync();
        Assert.NotNull(outboxRow.TraceParent);
        Assert.StartsWith($"00-{originTraceId}-", outboxRow.TraceParent);

        // Dispatch outbox under an ActivityListener and assert outbox.dispatch links back to originTraceId.
        var capturedSpans = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == TrombaTelemetry.ActivitySourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = capturedSpans.Add
        };
        ActivitySource.AddActivityListener(listener);

        var dispatchResp = await admin.PostAsync("/api/v1/integrations/outbox/dispatch", null);
        Assert.Equal(HttpStatusCode.OK, dispatchResp.StatusCode);

        var dispatchSpan = Assert.Single(capturedSpans, s => s.OperationName == "outbox.dispatch");
        var link = Assert.Single(dispatchSpan.Links);
        Assert.Equal(originTraceId, link.Context.TraceId.ToString());

        // JobRunner also persisted TraceParent on job_runs.
        var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
        var run = await runner.JobRuns.SingleAsync(r => r.JobName == "OutboxDispatcher");
        Assert.NotNull(run.TraceParent);
        Assert.StartsWith("00-", run.TraceParent);
    }
}
