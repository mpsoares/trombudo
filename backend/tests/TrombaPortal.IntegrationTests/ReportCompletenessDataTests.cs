using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>REP-05: reports read every row that matches their filters; only the dashboard keeps short lists. Own schema.</summary>
public sealed class ReportCompletenessDataTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "repfull_" + Guid.NewGuid().ToString("N");
    private string connection = null!;
    private WebApplicationFactory<Program> app = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
                { SearchPath = schema, Pooling = false }.ConnectionString;
        }
        await ExecuteAsync($"CREATE SCHEMA {schema}");
        app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
    }

    public async Task DisposeAsync()
    {
        await app.DisposeAsync();
        await ExecuteAsync($"DROP SCHEMA {schema} CASCADE");
    }

    private async Task ExecuteAsync(string command)
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(command, sql).ExecuteNonQueryAsync();
    }

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static Project NewProject(string slug, DateTimeOffset? scanned) => new()
    {
        Id = Guid.NewGuid(), Slug = slug, Name = slug, DefaultBranch = "main", OwnerTeam = "Full",
        CriticalityTier = ProjectCriticalityTier.Tier2, LastScanAt = scanned, CreatedAt = Now
    };

    private static Finding NewFinding(Project project, Package package, string id, FindingSeverity severity) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = id,
        Severity = severity, FixedVersion = "2.0.0", Status = FindingStatus.Open, FirstSeenAt = Now.AddDays(-2), LastSeenAt = Now
    };

    private static Task<ReportModel> Build(TrombaDbContext db, string type, ReportScope scope) =>
        ReportModelBuilder.BuildAsync(type, scope, "tester", db, CancellationToken.None);

    private HttpClient Auditor()
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
        return client;
    }

    [Fact]
    public async Task MoreThanFiveThousandFindings_AreAllReported()
    {
        const int count = 5050;
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = NewProject("large", Now);
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "large-package", Version = "1.0.0" };
        var findings = Enumerable.Range(0, count).Select(i => NewFinding(project, package, $"CVE-LARGE-{i}", FindingSeverity.High)).ToList();
        findings[^1].Severity = FindingSeverity.Low;
        findings[^1].FirstSeenAt = Now;
        db.AddRange(project, package);
        db.AddRange(findings);
        await db.SaveChangesAsync();
        var last = findings[^1].ExternalId;

        var report = await Build(db, ReportTypes.Technical, new ReportScope(ProjectId: project.Id));
        Assert.Equal(count, report.TechnicalFindings.Count);
        Assert.Equal(count, report.Summary.OpenFindings);
        Assert.Equal(last, report.TechnicalFindings[^1].ExternalId);

        using var client = Auditor();
        var csv = await client.GetStringAsync($"/api/v1/reports/findings/export?projectId={project.Id}");
        Assert.Contains(last, csv);
    }

    [Fact]
    public async Task ExecutiveReports_ListEverything_WhileTheDashboardKeepsShortLists()
    {
        const int count = 17;
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        for (var i = 0; i < count; i++)
        {
            var project = NewProject($"stale-{i}", null);
            var scan = new Scan
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = $"c{i}", Source = ScanSource.CI, ScannedAt = Now
            };
            var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = $"exec-{i}", Version = "1.0.0", License = $"LicenseRef-{i}" };
            db.AddRange(project, scan, package,
                new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id },
                NewFinding(project, package, $"CVE-EXEC-{i}", FindingSeverity.High),
                NewFinding(project, package, "CVE-SHARED", FindingSeverity.High));
        }
        await db.SaveChangesAsync();

        var executive = (await Build(db, ReportTypes.Executive, new ReportScope(Team: "Full"))).Executive!;
        Assert.Equal((count + 1, count, count), (executive.TopRisks.Count, executive.QuickWins.Count, executive.StaleProjects.Count));
        Assert.Equal(count, executive.TopRisks.Single(r => r.ExternalId == "CVE-SHARED").PackageNames.Count);

        using var client = Auditor();
        static int[] Counts(JsonElement e) => new[] { "blastRadiusHotspots", "quickWins", "staleProjects", "atRiskProjects", "topLicenses" }
            .Select(n => e.GetProperty(n).GetArrayLength()).ToArray();
        var export = await client.GetFromJsonAsync<JsonElement>("/api/v1/reports/executive?team=Full&format=json");
        Assert.Equal([count + 1, count, count, count, count], Counts(export));
        var dashboard = await client.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview?team=Full");
        Assert.Equal([10, 10, 15, 10, 12], Counts(dashboard));
    }

    [Fact]
    public async Task AScopeWithoutProjects_DoesNotListOtherProjectsSuppressions()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = NewProject("other", Now);
        db.AddRange(project, new Suppression
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-OTHER",
            ReasonType = SuppressionReasonType.Temporary, Justification = "Accepted", Status = SuppressionStatus.Approved,
            RequestedBy = "dev", ExpiresAt = Now.AddDays(5)
        });
        await db.SaveChangesAsync();

        Assert.Empty((await Build(db, ReportTypes.LicenseCompliance, new ReportScope(Team: "nobody"))).Suppressions);
        Assert.Single((await Build(db, ReportTypes.LicenseCompliance, new ReportScope(Team: "Full"))).Suppressions);
    }
}
