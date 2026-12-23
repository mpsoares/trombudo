using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// The digest covers the whole organization, so this test runs in its own schema.
public sealed class ResolvedFiguresTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "resolved_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {schema}");
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA {schema} CASCADE");
    }

    private async Task ExecuteAsync(string text)
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(text, sql).ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task CardTrendAndDigest_CountFindingsThatAreStillResolved_Once()
    {
        await using var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var now = DateTimeOffset.UtcNow;
        var project = new Project { Id = Guid.NewGuid(), Slug = "app", Name = "app", CreatedAt = now, LastScanAt = now };
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Lib", Version = "1.0.0" };

        Finding Add(string id, int daysAgo, bool nonProduction = false)
        {
            var finding = new Finding
            {
                Id = Guid.NewGuid(), Project = project, Package = package, Type = FindingType.Vulnerability, ExternalId = id,
                Severity = FindingSeverity.High, Status = FindingStatus.Open, IsNonProduction = nonProduction,
                FirstSeenAt = now.AddDays(-daysAgo), LastSeenAt = now
            };
            db.Add(finding);
            return finding;
        }
        async Task Set(DateTimeOffset at, FindingStatus status, params Finding[] findings)
        {
            foreach (var finding in findings) finding.Status = status;
            await SlaRecorder.SaveAsync(db, at, CancellationToken.None);
        }

        // Fixed within the last 30 x 24 hours, but the day before the chart starts.
        var beforeTheChart = Add("CVE-EARLY", 40);
        await SlaRecorder.SaveAsync(db, now.AddDays(-40), CancellationToken.None);
        await Set(new DateTimeOffset(now.UtcDateTime.Date.AddDays(-29), TimeSpan.Zero).AddMinutes(-1), FindingStatus.Resolved, beforeTheChart);

        Add("CVE-OPEN", 10);
        Add("CVE-OPEN-TEST-ONLY", 10, nonProduction: true);
        var (once, twice, cameBack, nowTestOnly) = (Add("CVE-ONCE", 10), Add("CVE-TWICE", 10), Add("CVE-BACK", 10), Add("CVE-RECLASSIFIED", 10));
        await SlaRecorder.SaveAsync(db, now.AddDays(-10), CancellationToken.None);
        await Set(now.AddDays(-6), FindingStatus.Resolved, twice);
        await Set(now.AddDays(-5), FindingStatus.Open, twice);
        await Set(now.AddDays(-3), FindingStatus.Resolved, once, cameBack, nowTestOnly);
        await Set(now.AddDays(-2), FindingStatus.Open, cameBack);
        await Set(now.AddDays(-2), FindingStatus.Resolved, twice);
        nowTestOnly.IsNonProduction = true;
        await db.SaveChangesAsync();

        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Dev);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "dev@resolved.test");
        var overview = (await client.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview?days=30", Json))!;
        var digest = await scope.ServiceProvider.GetRequiredService<ExecutiveDigestService>().BuildSnapshotAsync(14, default);

        // The card, the chart and the digest.
        Assert.Equal(
            (2, 2, 2),
            (overview.SlaMetrics.ResolvedInWindowCount, overview.Trend.Sum(p => p.ResolvedFindings), digest.ResolvedLast7Days));
        // Seven days for the first, three days since it came back for the second.
        Assert.Equal(120, overview.SlaMetrics.OverallMttrHours);
        Assert.Equal((2, overview.HealthScore), (overview.OpenFindings.Total, digest.HealthScore));
        Assert.Equal(overview.OpenFindings.Total, digest.OpenTotal);
    }
}
