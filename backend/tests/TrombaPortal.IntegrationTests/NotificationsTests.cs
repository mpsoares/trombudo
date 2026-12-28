using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class NotificationsTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    // Midday yesterday, so that no test crosses a UTC day.
    private static readonly DateTimeOffset Day = new(DateTime.UtcNow.Date.AddDays(-1).AddHours(12), TimeSpan.Zero);

    private readonly string _schema = "ntf_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-ntf-");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
        });
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    private async Task ExecuteAsync(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(text, sql).ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task OverdueFindingsOfAProject_AreOneEntry_OnTheirFirstDayOnly()
    {
        var project = NewProject("demo");
        var (first, second) = (NewFinding(project, "CVE-1"), NewFinding(project, "CVE-2"));
        await SeedAsync(
            project, first, second,
            Sla(first, Day.AddDays(-1)), Sla(first, Day), Sla(second, Day.AddDays(-1)), Sla(second, Day));

        var entry = Assert.Single(await GetAsync(AuthRoles.Dev));
        Assert.Equal("SlaBreached", entry.GetProperty("kind").GetString());
        Assert.Equal(2, entry.GetProperty("count").GetInt32());
        Assert.Equal("demo", entry.GetProperty("projectName").GetString());
        Assert.Equal(Day.AddDays(-1), entry.GetProperty("occurredAt").GetDateTimeOffset());
        Assert.Equal(JsonValueKind.Null, entry.GetProperty("subject").ValueKind);
    }

    [Fact]
    public async Task ACriticalFindingRoutedToAzureDevOps_IsListed_WithoutItsPayload()
    {
        var project = NewProject("demo");
        var finding = NewFinding(project, "CVE-1");
        await SeedAsync(project, finding, Event(DomainEventTypes.NewCriticalFinding, project.Id, Day,
            new { destination = "AzureDevOps", azureRoute = "secret-route", findingId = finding.Id }));

        var entry = Assert.Single(await GetAsync(AuthRoles.Dev));
        Assert.Equal(finding.Id, entry.GetProperty("findingId").GetGuid());
        Assert.Equal("CVE-1", entry.GetProperty("subject").GetString());
        Assert.DoesNotContain("secret-route", entry.GetRawText());
    }

    [Fact]
    public async Task ASuppressionRequest_IsListedForReviewers_UntilItIsDecided()
    {
        var suppression = new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-1", Justification = "private reason",
            Status = SuppressionStatus.Pending, ExpiresAt = DateTimeOffset.UtcNow.AddDays(30), RequestedBy = "dev@test.example"
        };
        await SeedAsync(suppression, Event(DomainEventTypes.SuppressionRequested, null, Day,
            new { suppressionId = suppression.Id, justification = suppression.Justification }));

        Assert.Empty(await GetAsync(AuthRoles.Dev));
        var entry = Assert.Single(await GetAsync(AuthRoles.Auditor));
        Assert.Equal("CVE-1", entry.GetProperty("subject").GetString());
        Assert.Equal(JsonValueKind.Null, entry.GetProperty("findingId").ValueKind);
        Assert.DoesNotContain("private reason", entry.GetRawText());

        await ExecuteAsync("""UPDATE suppressions SET "Status" = 'Approved'""");
        Assert.Empty(await GetAsync(AuthRoles.Auditor));
    }

    [Fact]
    public async Task ASuppressionRequest_IsListedForThoseWhoCanDecide()
    {
        var project = NewProject("areas");
        var requests = Enum.GetValues<SuppressionTargetType>().Select(type => new Suppression
        {
            Id = Guid.NewGuid(), Project = project, TargetType = type, TargetValue = $"target-{type}", Justification = "test",
            Status = SuppressionStatus.Pending, ExpiresAt = DateTimeOffset.UtcNow.AddDays(30), RequestedBy = "dev@test.example"
        }).ToArray();
        await SeedAsync([project, .. requests, .. requests.Select(r => Event(DomainEventTypes.SuppressionRequested, project.Id, Day, new { suppressionId = r.Id }))]);

        Assert.Empty(await GetAsync(AuthRoles.Dev));
        foreach (var (role, target) in new[] { (AuthRoles.LicenseAuditor, "target-License"), (AuthRoles.AppSecAuditor, "target-Cve") })
        {
            var entry = Assert.Single(await GetAsync(role));
            Assert.Equal((1, target), (entry.GetProperty("count").GetInt32(), entry.GetProperty("subject").GetString()));
        }
        foreach (var role in new[] { AuthRoles.Auditor, AuthRoles.Admin })
            Assert.Equal(3, Assert.Single(await GetAsync(role)).GetProperty("count").GetInt32());
    }

    [Theory]
    [InlineData("""UPDATE suppressions SET "ExpiresAt" = "ExpiresAt" + interval '60 days'""")]
    [InlineData("""UPDATE suppressions SET "Status" = 'Rejected'""")]
    public async Task AnExpiringSuppression_IsOneEntry_UntilItIsExtendedOrWithdrawn(string decision)
    {
        var suppression = new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-1", Justification = "test",
            Status = SuppressionStatus.Approved, ExpiresAt = Day.AddDays(5), RequestedBy = "dev@test.example"
        };
        // The key and the payload are the ones ActiveScanCoordinator writes.
        OutboxMessage Expiring(DateTimeOffset at) => Event(DomainEventTypes.SuppressionExpiringSoon, null, at,
            new { suppressionId = suppression.Id, expiresAt = suppression.ExpiresAt },
            $"SuppressionExpiringSoon:{suppression.Id}:{at.UtcDateTime:yyyy-MM-dd}");
        await SeedAsync(suppression, Expiring(Day.AddDays(-1)), Expiring(Day));

        var entry = Assert.Single(await GetAsync(AuthRoles.Dev));
        Assert.Equal("CVE-1", entry.GetProperty("subject").GetString());
        Assert.Equal(Day.AddDays(-1), entry.GetProperty("occurredAt").GetDateTimeOffset());

        await ExecuteAsync(decision);
        Assert.Empty(await GetAsync(AuthRoles.Dev));
    }

    [Fact]
    public async Task ArchivedProjects_Tickets_OldEvents_AndEmptyPayloads_AreLeftOut()
    {
        var (active, archived) = (NewProject("active"), NewProject("archived"));
        archived.IsArchived = true;
        var (current, hidden) = (NewFinding(active, "CVE-1"), NewFinding(archived, "CVE-2"));
        await SeedAsync(
            active, archived, current, hidden,
            Sla(hidden, Day),
            Sla(current, Day.AddDays(-40)),
            Event(DomainEventTypes.IncidentTicket, active.Id, Day, new { findingId = current.Id }),
            Event(DomainEventTypes.SlaAtRisk, active.Id, Day, new { }));

        Assert.Empty(await GetAsync(AuthRoles.Admin));
    }

    [Fact]
    public async Task ARecordedDigest_IsListedWithItsFigures()
    {
        using var admin = Client(AuthRoles.Admin);
        var sent = await admin.PostAsync("/api/v1/integrations/executive-digest/send-now", null);
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        var snapshot = (await sent.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("snapshot");

        var entry = Assert.Single(await GetAsync(AuthRoles.Dev));
        Assert.Equal("WeeklyExecutiveDigest", entry.GetProperty("kind").GetString());
        Assert.Equal(snapshot.GetRawText(), entry.GetProperty("digest").GetRawText());
    }

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"ntf-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private async Task<JsonElement[]> GetAsync(string role)
    {
        using var client = Client(role);
        return (await client.GetFromJsonAsync<JsonElement[]>("/api/v1/notifications"))!;
    }

    private async Task SeedAsync(params object[] entities)
    {
        using var scope = _app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.AddRange(entities);
        await db.SaveChangesAsync();
    }

    private static Project NewProject(string name) =>
        new() { Id = Guid.NewGuid(), Slug = name, Name = name, CreatedAt = Day };

    private static Finding NewFinding(Project project, string externalId) => new()
    {
        Id = Guid.NewGuid(), Project = project, Type = FindingType.Vulnerability, ExternalId = externalId,
        Package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "lib-" + externalId, Version = "1.0.0" },
        Severity = FindingSeverity.Critical, Status = FindingStatus.Open, FirstSeenAt = Day, LastSeenAt = Day
    };

    // The key and the payload are the ones SlaAlerts writes.
    private static OutboxMessage Sla(Finding finding, DateTimeOffset at) =>
        Event(DomainEventTypes.SlaBreached, finding.Project.Id, at, new { findingId = finding.Id, dueAt = at },
            $"sla:{at.UtcDateTime:yyyyMMdd}:{finding.Id:N}:{DomainEventTypes.SlaBreached}");

    private static OutboxMessage Event(string type, Guid? projectId, DateTimeOffset at, object payload, string? key = null) => new()
    {
        Id = Guid.NewGuid(), EventType = type, ProjectId = projectId, DeduplicationKey = key,
        PayloadJson = JsonSerializer.Serialize(payload), CreatedAt = at, NextAttemptAt = at
    };
}
