using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>REP-02: a report grades the projects in its scope as the dashboard does, whatever findings it lists. Own schema.</summary>
public sealed class ReportGradeTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "repgrade_" + Guid.NewGuid().ToString("N");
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

    private static Project AddProject(TrombaDbContext db, string slug, ProjectCriticalityTier tier) =>
        db.Projects.Add(new Project
        {
            Id = Guid.NewGuid(), Slug = slug, Name = slug, DefaultBranch = "main", OwnerTeam = "Grade",
            CriticalityTier = tier, LastScanAt = Now, CreatedAt = Now
        }).Entity;

    private static void AddFinding(TrombaDbContext db, Project project, FindingSeverity severity, bool kev = false,
        FindingType type = FindingType.Vulnerability, bool test = false)
    {
        var name = "pkg-" + Guid.NewGuid().ToString("N");
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = "1.0.0", License = "MIT" };
        var scan = new Scan
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = name, Source = ScanSource.CI, ScannedAt = Now
        };
        db.AddRange(package, scan,
            new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id, IsTestProject = test },
            new Finding
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = type, ExternalId = "ID-" + name,
                Severity = severity, IsKev = kev, IsNonProduction = test, Status = FindingStatus.Open, FirstSeenAt = Now.AddDays(-1), LastSeenAt = Now
            });
    }

    // KEV -20, medium -1, license violation (high) -4 and -6, and -12 for the test-only critical when it counts.
    private static Project AddMixedProject(TrombaDbContext db)
    {
        var project = AddProject(db, "mixed", ProjectCriticalityTier.Tier1);
        AddFinding(db, project, FindingSeverity.Critical, kev: true);
        AddFinding(db, project, FindingSeverity.Medium);
        AddFinding(db, project, FindingSeverity.High, type: FindingType.License);
        AddFinding(db, project, FindingSeverity.Critical, test: true);
        return project;
    }

    private static Task<ReportModel> Build(TrombaDbContext db, string type, ReportScope scope) =>
        ReportModelBuilder.BuildAsync(type, scope, "tester", db, CancellationToken.None);

    [Fact]
    public async Task FindingFilters_ChangeWhatIsListed_NotTheGrade()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddMixedProject(db);
        await db.SaveChangesAsync();

        var all = new ReportScope(ProjectId: project.Id);
        ReportScope[] scopes =
        [
            all,
            all with { Status = FindingStatus.Resolved },
            all with { Severity = FindingSeverity.Low },
            all with { IsKev = true },
            all with { IsKev = false },
            all with { IncludeDev = false, IncludeTest = false }
        ];
        foreach (var scope in scopes)
        {
            var summary = (await Build(db, ReportTypes.Technical, scope)).Summary;
            Assert.Equal((69, "D"), (summary.HealthScore, summary.HealthGrade));
        }
        Assert.Equal(0, (await Build(db, ReportTypes.Technical, scopes[1])).Summary.OpenFindings);

        project.SlaIncludesNonProduction = true;
        await db.SaveChangesAsync();
        Assert.Equal(57, (await Build(db, ReportTypes.Technical, scopes[1])).Summary.HealthScore);
    }

    [Fact]
    public async Task SeveralProjects_AreWeightedByTier_LikeTheDashboard()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        AddMixedProject(db);
        AddFinding(db, AddProject(db, "small", ProjectCriticalityTier.Tier3), FindingSeverity.Medium);
        var empty = AddProject(db, "empty", ProjectCriticalityTier.Tier1);
        await db.SaveChangesAsync();

        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
        var dashboard = await client.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview?team=Grade");

        // (69 * 3 + 99 * 1) / 4 = 76.5, rounded to even. The project without data has no say.
        Assert.Equal(76, dashboard.GetProperty("healthScore").GetInt32());
        foreach (var type in ReportTypes.All)
            Assert.Equal(76, (await Build(db, type, new ReportScope(Team: "Grade", Status: FindingStatus.Resolved))).Summary.HealthScore);

        Assert.Null((await Build(db, ReportTypes.Technical, new ReportScope(ProjectId: empty.Id))).Summary.HealthScore);
    }

    [Fact]
    public async Task AnExecutiveReportForOneProject_ShowsThatProjectOnly()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        AddMixedProject(db);
        var small = AddProject(db, "small", ProjectCriticalityTier.Tier3);
        AddFinding(db, small, FindingSeverity.Medium);
        await db.SaveChangesAsync();

        var report = await Build(db, ReportTypes.Executive, new ReportScope(ProjectId: small.Id));
        Assert.Equal(99, report.Summary.HealthScore);
        Assert.Equal(1, report.Executive!.Trend[^1].OpenTotal);
    }

    [Fact]
    public async Task AFilteredReport_NamesItsFilters_AndSaysWhatTheGradeCovers()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddMixedProject(db);
        await db.SaveChangesAsync();

        var report = await Build(db, ReportTypes.Technical, new ReportScope(ProjectId: project.Id, Severity: FindingSeverity.Low, IsKev: false));
        foreach (var format in new[] { ReportFormats.Html, ReportFormats.Pdf })
        {
            var bytes = ReportRenderers.Render(report, format).Bytes;
            var text = format == ReportFormats.Pdf ? UnitTests.PdfText.Read(bytes) : Encoding.UTF8.GetString(bytes);
            Assert.Contains("severity=Low, excludeKev=true", text);
            Assert.Contains("not changed by finding filters", text);
        }
    }
}
