using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>REP-03: a report marks a finding as accepted by the same rule the finding itself shows. Own schema.</summary>
public sealed class ReportSuppressionTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "repsup_" + Guid.NewGuid().ToString("N");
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

    private static Project AddProject(TrombaDbContext db, string slug) => db.Projects.Add(new Project
    {
        Id = Guid.NewGuid(), Slug = slug, Name = slug, DefaultBranch = "main", LastScanAt = Now, CreatedAt = Now
    }).Entity;

    private static Finding AddFinding(TrombaDbContext db, Project project, string name, string version = "1.0.0",
        FindingType type = FindingType.Vulnerability, string? externalId = null)
    {
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = version, License = "MIT" };
        db.Add(package);
        return db.Findings.Add(new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = type, ExternalId = externalId ?? $"CVE-{name}-{version}",
            Severity = FindingSeverity.High, Status = FindingStatus.Open, FirstSeenAt = Now.AddDays(-1), LastSeenAt = Now
        }).Entity;
    }

    private static void AddRule(TrombaDbContext db, SuppressionTargetType type, string target, Project? project = null,
        SuppressionStatus status = SuppressionStatus.Approved, int days = 30, string why = "Accepted") => db.Add(new Suppression
    {
        Id = Guid.NewGuid(), ProjectId = project?.Id, TargetType = type, TargetValue = target, ReasonType = SuppressionReasonType.Mitigated,
        Justification = why, Status = status, ExpiresAt = Now.AddDays(days), RequestedBy = "dev", ReviewedBy = "auditor", ReviewedAt = Now.AddDays(-2)
    });

    private static async Task<Dictionary<Guid, ReportTechnicalFinding>> Report(TrombaDbContext db, Project project) =>
        (await ReportModelBuilder.BuildAsync(ReportTypes.Technical, new ReportScope(ProjectId: project.Id), "tester", db, CancellationToken.None))
            .TechnicalFindings.ToDictionary(f => f.Id);

    [Theory]
    [InlineData("lib", "lib", true)]
    [InlineData("lib", "lib@1.0.0", true)]
    [InlineData("lib", "npm:lib", true)]
    [InlineData("lib", "npm:LIB@1.0.0", true)]
    [InlineData("@scope/lib", "@scope/lib@1.0.0", true)]
    [InlineData("lib", "lib@2.0.0", false)]
    [InlineData("lib", "nuget:lib@1.0.0", false)]
    public async Task APackageRule_MarksTheVersionsItCovers(string package, string target, bool covered)
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        var finding = AddFinding(db, project, package);
        AddRule(db, SuppressionTargetType.Package, target, project);
        await db.SaveChangesAsync();

        var row = (await Report(db, project))[finding.Id];
        if (!covered)
        {
            Assert.Null(row.VexKind);
            return;
        }
        Assert.Equal(SuppressionTaxonomy.ToVexKind(SuppressionReasonType.Mitigated), row.VexKind);
        Assert.Equal("Accepted", row.VexJustification);
        Assert.Equal(Now.AddDays(30), row.VexExpiresAt!.Value, TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task ALicenseRule_MarksTheLicenseFinding_NotAVulnerabilityInAPackageWithThatLicense()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        var license = AddFinding(db, project, "one", type: FindingType.License, externalId: "MIT");
        var vulnerability = AddFinding(db, project, "two");
        AddRule(db, SuppressionTargetType.License, "MIT");
        await db.SaveChangesAsync();

        var rows = await Report(db, project);
        Assert.NotNull(rows[license.Id].VexKind);
        Assert.Null(rows[vulnerability.Id].VexKind);
    }

    [Fact]
    public async Task ARuleForAnotherIdOfTheAdvisory_MarksTheFinding()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        var finding = AddFinding(db, project, "one");
        finding.Aliases = ["GHSA-aaaa-bbbb-cccc"];
        var other = AddFinding(db, project, "two");
        AddRule(db, SuppressionTargetType.Cve, "ghsa-aaaa-bbbb-cccc");
        await db.SaveChangesAsync();

        var rows = await Report(db, project);
        Assert.NotNull(rows[finding.Id].VexKind);
        Assert.Null(rows[other.Id].VexKind);
    }

    [Fact]
    public async Task OnlyAnApprovalInEffect_ForThisProject_Counts()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        var none = AddFinding(db, project, "none");
        AddRule(db, SuppressionTargetType.Package, "none", project, SuppressionStatus.Pending);
        AddRule(db, SuppressionTargetType.Package, "none", project, SuppressionStatus.Rejected);
        AddRule(db, SuppressionTargetType.Package, "none", project, days: -1);
        AddRule(db, SuppressionTargetType.Package, "none", AddProject(db, "other"));
        var both = AddFinding(db, project, "both");
        AddRule(db, SuppressionTargetType.Cve, both.ExternalId, project, days: 10, why: "Shorter");
        AddRule(db, SuppressionTargetType.Package, "both@1.0.0", project, days: 20, why: "Longer");
        await db.SaveChangesAsync();

        var rows = await Report(db, project);
        Assert.Null(rows[none.Id].VexKind);
        Assert.Equal("Longer", rows[both.Id].VexJustification);

        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
        var shown = (await client.GetFromJsonAsync<JsonElement>($"/api/v1/findings/{both.Id}")).GetProperty("suppression");
        Assert.Equal("both@1.0.0", shown.GetProperty("targetValue").GetString());
        Assert.Equal(shown.GetProperty("expiresAt").GetDateTimeOffset(), rows[both.Id].VexExpiresAt);
    }

    [Fact]
    public async Task TheCsvFile_CarriesTheAcceptedRisk()
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        AddFinding(db, project, "lib");
        AddRule(db, SuppressionTargetType.Package, "lib@1.0.0", project, why: "Behind the gateway");
        await db.SaveChangesAsync();

        var report = await ReportModelBuilder.BuildAsync(ReportTypes.Technical, new ReportScope(ProjectId: project.Id), "tester", db, CancellationToken.None);
        var line = Encoding.UTF8.GetString(ReportRenderers.Render(report, ReportFormats.Csv).Bytes).Split('\n').Single(l => l.Contains("CVE-lib"));
        Assert.Contains("Behind the gateway", line);
    }
}
