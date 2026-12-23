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

/// <summary>REP-04: both SARIF exports carry what a code scanning tool needs to place, rank and track a result. Own schema.</summary>
public sealed class SarifExportTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "sarif_" + Guid.NewGuid().ToString("N");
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
        FindingType type = FindingType.Vulnerability, string? externalId = null,
        FindingSeverity severity = FindingSeverity.High)
    {
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = version, License = "MIT" };
        db.Add(package);
        return db.Findings.Add(new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = type, ExternalId = externalId ?? $"CVE-{name}-{version}",
            Severity = severity, Status = FindingStatus.Open, FirstSeenAt = Now.AddDays(-1), LastSeenAt = Now
        }).Entity;
    }

    private static void AddComponent(TrombaDbContext db, Finding finding, string path, bool direct = false, ComponentStatus status = ComponentStatus.Active)
    {
        var component = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = finding.ProjectId, Path = path, Name = path.Length == 0 ? "Unattributed" : path, Status = status,
            Kind = path.Length == 0 ? ComponentKind.Unattributed : ComponentKind.NpmPackage, FirstSeenAt = Now, LastSeenAt = Now
        };
        db.AddRange(component, new FindingComponent { FindingId = finding.Id, ComponentId = component.Id, IsDirect = direct });
    }

    private const string Workspace = "workspace report", Findings = "findings export";

    /// <summary>The run of a SARIF file, from the report workspace or from the older findings export.</summary>
    private async Task<JsonElement> Run(TrombaDbContext db, string export)
    {
        string text;
        if (export == Workspace)
        {
            var report = await ReportModelBuilder.BuildAsync(ReportTypes.Technical, new ReportScope(), "tester", db, CancellationToken.None);
            text = Encoding.UTF8.GetString(ReportRenderers.Render(report, ReportFormats.Sarif).Bytes);
        }
        else
        {
            using var client = app.CreateClient();
            client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
            text = await client.GetStringAsync("/api/v1/reports/findings/export?format=sarif");
        }
        return JsonDocument.Parse(text).RootElement.GetProperty("runs")[0];
    }

    private static JsonElement[] Results(JsonElement run, string ruleId) =>
        run.GetProperty("results").EnumerateArray().Where(r => r.GetProperty("ruleId").GetString() == ruleId).ToArray();

    private static JsonElement Rule(JsonElement run, string id) =>
        run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Single(r => r.GetProperty("id").GetString() == id);

    private static string[] Paths(JsonElement result) => result.GetProperty("locations").EnumerateArray()
        .Select(l => l.GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString()!).ToArray();

    [Theory]
    [InlineData(Workspace)]
    [InlineData(Findings)]
    public async Task AResult_PointsAtTheManifestsToEdit(string export)
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        var few = AddFinding(db, project, "few", externalId: "CVE-1");
        AddComponent(db, few, "apps/admin/package.json");
        AddComponent(db, few, "apps/my web#1/package.json", direct: true);
        AddComponent(db, few, "apps/old/package.json", direct: true, ComponentStatus.Removed);
        AddComponent(db, few, "");
        var many = AddFinding(db, project, "many", externalId: "CVE-2");
        for (var i = 1; i <= 12; i++) AddComponent(db, many, $"many/{i:00}/package.json");
        AddFinding(db, project, "@scope/none", externalId: "CVE-3");
        await db.SaveChangesAsync();

        var run = await Run(db, export);
        var result = Results(run, "CVE-1").Single();
        Assert.Equal(["apps/my%20web%231/package.json", "apps/admin/package.json"], Paths(result));
        Assert.Equal(1, result.GetProperty("locations")[0].GetProperty("physicalLocation").GetProperty("region").GetProperty("startLine").GetInt32());

        // Code scanning reads at most ten.
        Assert.Equal(10, Paths(Results(run, "CVE-2").Single()).Length);

        // No file is known, so none is made up.
        var unplaced = Results(run, "CVE-3").Single().GetProperty("locations")[0];
        Assert.False(unplaced.TryGetProperty("physicalLocation", out _));
        Assert.Equal("npm:@scope/none@1.0.0", unplaced.GetProperty("logicalLocations")[0].GetProperty("fullyQualifiedName").GetString());
    }

    [Theory]
    [InlineData(Workspace)]
    [InlineData(Findings)]
    public async Task AResult_HasAFingerprint_ThatStaysTheSame_AndTellsProjectsApart(string export)
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var first = AddFinding(db, AddProject(db, "one"), "lib", externalId: "CVE-1");
        db.Add(new Finding
        {
            Id = Guid.NewGuid(), Project = AddProject(db, "two"), PackageId = first.PackageId, Type = first.Type, ExternalId = "CVE-1",
            Severity = first.Severity, Status = FindingStatus.Open, FirstSeenAt = Now, LastSeenAt = Now
        });
        AddFinding(db, db.Projects.Local.First(), "other", externalId: "CVE-1");
        await db.SaveChangesAsync();

        async Task<string[]> Prints(string key) => Results(await Run(db, export), "CVE-1")
            .Select(r => r.GetProperty("partialFingerprints").GetProperty(key).GetString()!).Order().ToArray();

        var prints = await Prints("primaryLocationLineHash");
        Assert.Equal(3, prints.Distinct().Count());
        Assert.Equal(["CVE-1|npm|lib|1.0.0", "CVE-1|npm|lib|1.0.0", "CVE-1|npm|other|1.0.0"], await Prints("trombaFinding/v1"));

        first.Severity = FindingSeverity.Low;
        AddComponent(db, first, "package.json");
        await db.SaveChangesAsync();
        Assert.Equal(prints, await Prints("primaryLocationLineHash"));
    }

    [Theory]
    [InlineData(Workspace)]
    [InlineData(Findings)]
    public async Task ASecurityRule_HasAScore_ForItsWorstFinding(string export)
    {
        using var services = app.Services.CreateScope();
        var db = services.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = AddProject(db, "shop");
        AddFinding(db, project, "a", externalId: "CVE-1", severity: FindingSeverity.Low).IsKev = true; // Listed first.
        AddFinding(db, project, "b", externalId: "CVE-1", severity: FindingSeverity.Critical);
        AddFinding(db, project, "c", externalId: "CVE-2", severity: FindingSeverity.Unknown);
        AddFinding(db, project, "d", type: FindingType.License, externalId: "GPL-3.0-only");
        await db.SaveChangesAsync();

        var run = await Run(db, export);
        string[] Tags(string id) => Rule(run, id).GetProperty("properties").GetProperty("tags").EnumerateArray().Select(t => t.GetString()!).ToArray();

        Assert.Equal("9.5", Rule(run, "CVE-1").GetProperty("properties").GetProperty("security-severity").GetString());
        Assert.Contains("Critical", Rule(run, "CVE-1").GetProperty("shortDescription").GetProperty("text").GetString());
        Assert.Contains("security", Tags("CVE-1"));
        Assert.Contains("kev", Tags("CVE-1"));
        Assert.False(Rule(run, "CVE-2").GetProperty("properties").TryGetProperty("security-severity", out _));

        // A license is a policy question, so it gets no security score.
        Assert.False(Rule(run, "GPL-3.0-only").GetProperty("properties").TryGetProperty("security-severity", out _));
        Assert.Equal(["license", "compliance"], Tags("GPL-3.0-only"));
    }
}
