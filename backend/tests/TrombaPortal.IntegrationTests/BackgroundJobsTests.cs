using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// Reuse the isolated Postgres schema and synthetic HTTP providers.
public sealed partial class AdvisoryFeedsTests
{
    private const string Jobs = "/api/v1/admin/jobs";
    private const string Outbox = "/api/v1/admin/outbox";
    private const string Azure = "/api/v1/integrations/azure-devops";

    [Fact]
    public async Task VulnerabilityDataStatus_TellsEveryUserWhenFindingsWereLastCheckedAgainstTheFeeds()
    {
        await using var app = Start(_ => throw new InvalidOperationException("The status must not call the feeds."));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        using var dev = Client(app, AuthRoles.Dev);
        const string url = "/api/v1/scanning/data-status";
        var now = DateTimeOffset.UtcNow;

        async Task Run(string job, double hoursAgo, string status, string? error = null)
        {
            var at = now.AddHours(-hoursAgo);
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO job_runs ("Id","JobName","Trigger","StartedAt","FinishedAt","DurationMs","Status","ErrorMessage")
                VALUES ({Guid.NewGuid()},{job},'Scheduled',{at},{at},0,{status},{error})
                """);
        }
        async Task<JsonElement> Status() => await dev.GetFromJsonAsync<JsonElement>(url);
        async Task Expect(string status) => Assert.Equal(status, (await Status()).GetProperty("status").GetString());
        async Task Reset() => await db.Database.ExecuteSqlRawAsync("DELETE FROM job_runs");

        await Expect("NeverChecked");
        Assert.Equal(JsonValueKind.Null, (await Status()).GetProperty("lastCheckedAt").ValueKind);

        // Downloading feeds does not touch findings; only an active scan applies them.
        await Run("FeedSync", 1, "Succeeded");
        await Expect("NeverChecked");

        // Two missed six-hour intervals make the data stale, even when later runs only failed or were skipped.
        await Run("ActiveScan", 13, "Succeeded");
        await Run("ActiveScan", 2, "Skipped");
        await Expect("Stale");
        var stale = await Status();
        Assert.Equal(12, stale.GetProperty("staleAfterHours").GetDouble());
        Assert.InRange((now.AddHours(-13) - stale.GetProperty("lastCheckedAt").GetDateTimeOffset()).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(1));

        // The case that used to look healthy: recent data, but the latest refresh failed.
        await Reset();
        await Run("ActiveScan", 9, "Succeeded");
        await Expect("Current");
        await Run("FeedSync", 1, "Failed", "HttpRequestException");
        await Expect("UpdateFailed");
        Assert.DoesNotContain("HttpRequestException", (await Status()).GetRawText());
        await Run("ActiveScan", 0.5, "Succeeded");
        await Expect("Current");

        // A scan failure counts until a scan succeeds, whatever the feed download does.
        await Run("ActiveScan", 0.4, "Failed", "HTTP 503");
        await Run("FeedSync", 0.3, "Succeeded");
        await Expect("UpdateFailed");

        // A portal restart is not a feed failure.
        await Reset();
        await Run("ActiveScan", 3, "Succeeded");
        await Run("ActiveScan", 2, "Failed", "Interrupted");
        await Run("FeedSync", 1, "Failed", "Cancelled");
        await Expect("Current");

        await using var frequent = Start(_ => throw new InvalidOperationException(), configure: b => b.UseSetting("BackgroundJobs:ActiveScan:IntervalHours", "1"));
        using var hourly = Client(frequent, AuthRoles.Dev);
        Assert.Equal("Stale", (await hourly.GetFromJsonAsync<JsonElement>(url)).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Jobs_SayWhichOfThemAcceptAManualRun()
    {
        await using var app = Start(_ => Json(new { }));
        using var admin = Client(app, AuthRoles.Admin);
        var jobs = (await admin.GetFromJsonAsync<JsonElement>(Jobs)).GetProperty("jobs").EnumerateArray().ToList();
        Assert.Equal(["OutboxDispatcher", "SlaAlerts"],
            jobs.Where(j => !j.GetProperty("canRunManually").GetBoolean()).Select(j => j.GetProperty("jobName").GetString()));
        foreach (var job in new[] { "OutboxDispatcher", "SlaAlerts" })
            Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"{Jobs}/{job}/run", null)).StatusCode);
    }

    [Fact]
    public async Task JobRuns_CanLeaveOutRunsThatHadNothingToDo()
    {
        await using var app = Start(_ => Json(new { }));
        using var admin = Client(app, AuthRoles.Admin);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        foreach (var (status, items) in new[] { ("Succeeded", 0), ("Succeeded", 3), ("Failed", 0), ("Skipped", 0) })
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO job_runs ("Id","JobName","Trigger","StartedAt","FinishedAt","DurationMs","Status","ItemsProcessed")
                VALUES ({Guid.NewGuid()},'ReportGenerator','Scheduled',now(),now(),0,{status},{items})
                """);

        async Task<string[]> Runs(string query) => (await admin.GetFromJsonAsync<JsonElement>(Jobs + "/runs" + query)).EnumerateArray()
            .Select(r => $"{r.GetProperty("status").GetString()} {r.GetProperty("itemsProcessed").GetInt32()}").Order().ToArray();
        Assert.Equal(4, (await Runs("")).Length);
        Assert.Equal(["Failed 0", "Skipped 0", "Succeeded 3"], await Runs("?hideEmpty=true"));
    }

    [Fact]
    public async Task Jobs_ProtectedAsyncTrigger_WithReplicaGuardAndHistory()
    {
        var requests = 0;
        HttpResponseMessage Feed(HttpRequestMessage req)
        {
            Interlocked.Increment(ref requests);
            if (req.RequestUri!.Host == "www.cisa.gov") return Json(new { vulnerabilities = Array.Empty<int>() });
            return Json(new { results = new[] { new { }, new { } } });
        }
        await using var app = Start(Feed, configure: b => b.UseSetting("BackgroundJobs:ActiveScan:ProjectBatchSize", "1"));
        using var dev = Client(app, AuthRoles.Dev);
        using var admin = Client(app, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync(Jobs)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsync(Jobs + "/ActiveScan/run", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync(Jobs + "/other/run", null)).StatusCode);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await SeedIncidentAsync(db);
        var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
        var status = await admin.GetFromJsonAsync<JsonElement>(Jobs);
        Assert.All(status.GetProperty("jobs").EnumerateArray(), j => Assert.False(j.GetProperty("enabled").GetBoolean()));
        Assert.Equal(0, requests);

        foreach (var job in new[] { "FeedSync", "ActiveScan", "ReportsDigest" })
        {
            Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync($"{Jobs}/{job}/run", null)).StatusCode);
            await WaitForJob(runner, job);
            var run = await runner.JobRuns.SingleAsync(r => r.JobName == job);
            Assert.True(run.Status == "Succeeded", $"{job} failed with {run.ErrorMessage}");
            Assert.NotNull(run.DurationMs);
            Assert.Equal("Manual", run.Trigger);
            Assert.Equal(job == "ActiveScan" ? 4 : job == "FeedSync" ? 2 : 1, run.ItemsProcessed);
        }
        Assert.Equal(2, requests);
        Assert.Equal(4, await db.Scans.CountAsync(s => s.Source == ScanSource.ActiveScan));
        Assert.Single(await db.OutboxMessages.Where(m => m.EventType == DomainEventTypes.WeeklyExecutiveDigest).ToListAsync());
        var after = await admin.GetFromJsonAsync<JsonElement>(Jobs);
        // The digest and the first check for exploited vulnerabilities.
        Assert.Equal(2, after.GetProperty("outbox").GetProperty("pending").GetInt32());

        void Enable(IWebHostBuilder b) => b.UseSetting("BackgroundJobs:FeedSync:Enabled", "true")
            .UseSetting("BackgroundJobs:ActiveScan:Enabled", "true");
        await using var first = Start(Feed, configure: Enable);
        await WaitForJob(runner, "ActiveScan", "PostFeedSync");
        await using var second = Start(Feed, configure: Enable);
        Assert.Single(await runner.JobRuns.Where(r => r.JobName == "FeedSync" && r.Trigger == "Scheduled"
            && r.Status == "Succeeded").ToListAsync());
        Assert.Single(await runner.JobRuns.Where(r => r.Trigger == "PostFeedSync" && r.Status == "Succeeded").ToListAsync());
        Assert.Equal(4, requests);
    }

    private static async Task WaitForJob(JobRunner runner, string name, string trigger = "Manual")
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        while (!await runner.JobRuns.AnyAsync(r => r.JobName == name && r.Trigger == trigger
            && r.FinishedAt != null, timeout.Token))
            await Task.Delay(50, timeout.Token);
    }

    [Fact]
    public async Task Jobs_CommittedClaim_DeadLetter_RetryReconcilesLostResponse_AndPatNeverLeaks()
    {
        var posts = 0;
        var checks = 0;
        var id = Guid.NewGuid();
        var findingId = Guid.Empty;
        var auth = new List<string?>();
        var statuses = new List<string?>();
        var observedBodies = new List<string>();
        const string pat = "synthetic-pat";
        await using var app = Start(req =>
        {
            auth.Add(req.Headers.Authorization?.ToString());
            using var conn = new NpgsqlConnection(connection);
            conn.Open();
            using var cmd = new NpgsqlCommand("""
                SELECT "Status" FROM outbox_messages WHERE "Id" = @id FOR UPDATE NOWAIT
                """, conn);
            cmd.Parameters.AddWithValue("id", id);
            statuses.Add((string?)cmd.ExecuteScalar());
            observedBodies.Add(req.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            if (req.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal))
            {
                checks++;
                return Json(new { workItems = posts > 0 ? new[] { new { id = 742 } } : [] });
            }
            posts++;
            throw new HttpRequestException("Simulated lost reply with " + pat);
        }, configure: b => b.UseSetting("BackgroundJobs:OutboxDispatcher:MaxAttempts", "1"));
        using var admin = Client(app, AuthRoles.Admin);
        using var dev = Client(app, AuthRoles.Dev);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await SeedIncidentAsync(db);
        await db.SelectAzureDevOpsAsync();
        var request = new UpsertAzureDevOpsIntegrationRequest(null, true, "https://azure.test", "example",
            PersonalAccessToken: pat, AutoCreateEnabled: true, AutoCreateMinSeverity: FindingSeverity.Unknown);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync(Azure,
            request with { OrganizationUrl = "http://azure.test" })).StatusCode);
        (await admin.PutAsJsonAsync(Azure, request)).EnsureSuccessStatusCode();
        var saved = (await db.ProjectAzureDevOpsIntegrations.AsNoTracking().SingleAsync()).PersonalAccessToken;
        Assert.NotNull(saved);
        Assert.StartsWith("dp:v1:", saved);
        Assert.DoesNotContain(pat, saved);
        Assert.DoesNotContain(pat, await admin.GetStringAsync(Azure));
        Assert.DoesNotContain(saved, await admin.GetStringAsync(Azure));
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync(Azure,
            request with { OrganizationUrl = "https://other.test", PersonalAccessToken = null })).StatusCode);
        var finding = await db.Findings.SingleAsync(f => f.Project.Slug == "direct");
        findingId = finding.Id;
        db.OutboxMessages.Add(new OutboxMessage { Id = id, EventType = DomainEventTypes.NewCriticalFinding,
            ProjectId = finding.ProjectId, PayloadJson = JsonSerializer.Serialize(new { findingId }),
            CreatedAt = DateTimeOffset.UtcNow, NextAttemptAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();

        (await admin.PostAsync(DispatchPath, null)).EnsureSuccessStatusCode();
        var retry = $"{Outbox}/{id}/retry";
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync(Outbox + "/dead-letter")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsync(retry, null)).StatusCode);
        var page = await admin.GetFromJsonAsync<DeadLetterPage>(Outbox + "/dead-letter?page=1&pageSize=1");
        var dead = Assert.Single(page!.Items);
        Assert.Equal("AzureDevOps", dead.Destination);
        Assert.Equal(id, dead.Id);
        Assert.Equal("DeadLetter", dead.Status);
        Assert.Equal(1, dead.AttemptCount);
        Assert.DoesNotContain(pat, dead.LastError!);
        Assert.Equal(1, posts);
        (await admin.PostAsync(DispatchPath, null)).EnsureSuccessStatusCode();
        Assert.Equal(1, checks);
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync(retry, null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync(retry, null)).StatusCode);
        var retryAudit = await db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == "Admin.OutboxRetried" && a.EntityId == id.ToString());
        Assert.Equal("OutboxMessage", retryAudit.EntityType);
        Assert.DoesNotContain(pat, retryAudit.DetailsJson);
        Assert.Equal(0, (await db.OutboxMessages.AsNoTracking().SingleAsync()).AttemptCount);
        (await admin.PostAsync(DispatchPath, null)).EnsureSuccessStatusCode();
        Assert.Equal(2, checks);
        Assert.Equal(1, posts);
        Assert.All(statuses, s => Assert.Equal("Processing", s));
        Assert.All(auth, a => Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + pat)), a));
        Assert.All(observedBodies, body => Assert.Contains($"tromba-finding-{findingId:N}", body));
        Assert.Equal("742", (await db.Findings.AsNoTracking().SingleAsync(f => f.Id == findingId)).WorkItemId);
        Assert.NotNull((await db.OutboxMessages.AsNoTracking().SingleAsync()).ProcessedAt);
    }

    [Fact]
    public async Task Jobs_UpgradeLegacyCredentialsAndRecoverInterruptedClaims_WithScanningDisabled()
    {
        const string token = "legacy-synthetic-pat";
        await using (var seed = Start(_ => throw new InvalidOperationException()))
        {
            using var seedScope = seed.Services.CreateScope();
            var seedDb = seedScope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await SeedIncidentAsync(seedDb);
            await seedDb.ProjectAzureDevOpsIntegrations.ExecuteUpdateAsync(b => b.SetProperty(c => c.PersonalAccessToken, token));
            seedDb.OutboxMessages.Add(new OutboxMessage { Id = Guid.NewGuid(), EventType = DomainEventTypes.SlaAtRisk,
                CreatedAt = DateTimeOffset.UtcNow, NextAttemptAt = DateTimeOffset.UtcNow });
            await seedDb.SaveChangesAsync();
            await seedDb.Database.ExecuteSqlRawAsync("""UPDATE outbox_messages SET "Status" = 'Processing' """);
        }

        await using var app = Start(_ => throw new HttpRequestException(token), configure: b =>
            b.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "true")
             .UseSetting("BackgroundJobs:ActiveScan:Enabled", "false"));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
        await WaitForJob(runner, "OutboxDispatcher", "Scheduled");
        Assert.NotNull((await db.OutboxMessages.SingleAsync()).ProcessedAt);
        var config = await db.ProjectAzureDevOpsIntegrations.SingleAsync();
        Assert.DoesNotContain(token, config.PersonalAccessToken!);
        var credentials = scope.ServiceProvider.GetRequiredService<AzureDevOpsCredentials>();
        Assert.Equal(token, credentials.Read(config));
        config.OrganizationUrl = "http://azure.test";
        Assert.Throws<InvalidOperationException>(() => credentials.Read(config));

        using var admin = Client(app, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync(Jobs + "/FeedSync/run", null)).StatusCode);
        await WaitForJob(runner, "FeedSync");
        var history = await admin.GetStringAsync(Jobs + "/runs?name=FeedSync");
        Assert.DoesNotContain(token, history);
        var failed = Assert.Single(JsonSerializer.Deserialize<JobRun[]>(history, JsonSerializerOptions.Web)!);
        Assert.Equal("Failed", failed.Status);
        Assert.Equal("HttpRequestException", failed.ErrorMessage);
        Assert.False(await runner.JobRuns.AnyAsync(r => r.JobName == "ActiveScan"));
    }

    [Fact]
    public async Task AdminEndpoints_ForbidDevAndAuditor_AndAuditManualJobRunAndOutboxRetry()
    {
        const string pat = "synthetic-secret-pat-value";
        await using var app = Start(req =>
        {
            if (req.RequestUri!.Host == "www.cisa.gov") return Json(new { vulnerabilities = Array.Empty<int>() });
            return Json(new { results = Array.Empty<object>() });
        });

        var fakeId = Guid.NewGuid();
        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.Auditor })
        {
            using var client = Client(app, role);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Jobs)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Jobs + "/runs")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(Jobs + "/ActiveScan/run", null)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Outbox + "/dead-letter")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync($"{Outbox}/{fakeId}/retry", null)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/admin/users")).StatusCode);
        }

        using var admin = Client(app, AuthRoles.Admin);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();

        // Non-manual jobs return 404 and do not write an audit entry.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync(Jobs + "/OutboxDispatcher/run", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync(Jobs + "/SlaAlerts/run", null)).StatusCode);
        Assert.False(await db.AuditLogs.AsNoTracking().AnyAsync(a => a.Action == "Admin.JobRunRequested"));

        // Manual job run succeeds and writes an Admin.JobRunRequested audit entry.
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync(Jobs + "/FeedSync/run", null)).StatusCode);
        await WaitForJob(runner, "FeedSync");
        var jobAudit = await db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == "Admin.JobRunRequested" && a.EntityId == "FeedSync");
        Assert.Equal("BackgroundJob", jobAudit.EntityType);
        using (var details = JsonDocument.Parse(jobAudit.DetailsJson))
        {
            Assert.Equal("FeedSync", details.RootElement.GetProperty("jobName").GetString());
            Assert.Equal("Manual", details.RootElement.GetProperty("trigger").GetString());
        }

        // Dead-letter retry writes an Admin.OutboxRetried audit entry with no secret payload.
        var deadId = Guid.NewGuid();
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = deadId,
            EventType = DomainEventTypes.NewCriticalFinding,
            PayloadJson = JsonSerializer.Serialize(new { note = pat }),
            CreatedAt = DateTimeOffset.UtcNow,
            NextAttemptAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
        await db.Database.ExecuteSqlAsync(
            $"""UPDATE outbox_messages SET "Status" = 'DeadLetter', "LastError" = 'HTTP 502' WHERE "Id" = {deadId}""");

        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"{Outbox}/{fakeId}/retry", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync($"{Outbox}/{deadId}/retry", null)).StatusCode);

        var outboxAudit = await db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == "Admin.OutboxRetried" && a.EntityId == deadId.ToString());
        Assert.Equal("OutboxMessage", outboxAudit.EntityType);
        Assert.DoesNotContain(pat, outboxAudit.DetailsJson);
    }

    [Fact]
    public async Task ReportGenerator_And_AzureDevOpsConnector_DoNotShareAdvisoryLockKey()
    {
        await using var app = Start(_ => Json(new { results = Array.Empty<object>() }));

        await using var reportConn = new NpgsqlConnection(connection);
        await reportConn.OpenAsync();
        await using var azdoConn = new NpgsqlConnection(connection);
        await azdoConn.OpenAsync();

        try
        {
            await using (var lockReport = new NpgsqlCommand(
                $"SELECT pg_try_advisory_lock({AdvisoryLockKeys.ReportGenerator})", reportConn))
            {
                Assert.Equal(true, await lockReport.ExecuteScalarAsync());
            }

            // Confirm ReportGenerator's key is actually contested on another session.
            await using (var retryReport = new NpgsqlCommand(
                $"SELECT pg_try_advisory_lock({AdvisoryLockKeys.ReportGenerator})", azdoConn))
            {
                Assert.Equal(false, await retryReport.ExecuteScalarAsync());
            }

            // AzureDevOpsConnector uses its own key and is not blocked while ReportGenerator holds its lock.
            await using (var lockAzdo = new NpgsqlCommand(
                $"SELECT pg_try_advisory_lock({AzureDevOpsConnector.AdvisoryLockKey})", azdoConn))
            {
                Assert.Equal(true, await lockAzdo.ExecuteScalarAsync());
            }
        }
        finally
        {
            await using var unlockAll1 = new NpgsqlCommand("SELECT pg_advisory_unlock_all()", reportConn);
            await unlockAll1.ExecuteNonQueryAsync();
            await using var unlockAll2 = new NpgsqlCommand("SELECT pg_advisory_unlock_all()", azdoConn);
            await unlockAll2.ExecuteNonQueryAsync();
        }
    }
}
