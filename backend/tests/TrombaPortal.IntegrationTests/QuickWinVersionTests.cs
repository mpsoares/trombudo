using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// The digest covers the whole organization, so these tests run in their own schema.
public sealed class QuickWinVersionTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "quickwin_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    [Theory]
    [InlineData("14.15.0", "14.9.0", "14.15.0", "14.10.3")]
    [InlineData("10.0.0", "9.0.17", "10.0.0")]
    // A finding fixed only in a prerelease needs that prerelease.
    [InlineData("2.0.0-rc.10", "1.9.0", "2.0.0-rc.9", "2.0.0-rc.10")]
    [InlineData("2.0.0", "2.0.0-rc.1", "2.0.0")]
    [InlineData("1.2.0", "unknown", "1.2.0")]
    public async Task DashboardAndDigest_RecommendTheVersionThatFixesEveryFinding(string expected, params string[] fixedVersions)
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
        Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);

        var now = DateTimeOffset.UtcNow;
        var project = new Project { Id = Guid.NewGuid(), Slug = "app", Name = "app", CreatedAt = now, LastScanAt = now };
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Lib", Version = "1.0.0" };
        db.AddRange(project, package);
        db.Findings.AddRange(fixedVersions.Select((version, i) => new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability,
            ExternalId = $"CVE-{i}", Severity = FindingSeverity.High, Status = FindingStatus.Open,
            FixedVersion = version, FirstSeenAt = now, LastSeenAt = now
        }));
        await db.SaveChangesAsync();

        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Dev);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "dev@quickwin.test");
        var overview = (await client.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", Json))!;
        var digest = await scope.ServiceProvider.GetRequiredService<ExecutiveDigestService>().BuildSnapshotAsync(14, default);

        Assert.Equal(
            (expected, $"nuget:Lib -> {expected} (-{fixedVersions.Length} findings)"),
            (Assert.Single(overview.QuickWins).RecommendedVersion, digest.TopQuickWin));
    }
}
