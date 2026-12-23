using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>ADO-01: a work item names the affected components and the SLA date, and links back to the finding. Own schema.</summary>
public sealed class WorkItemContextTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "ticket_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private readonly List<string> bodies = [];
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
            connection = new NpgsqlConnectionStringBuilder(scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
                { SearchPath = schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {schema}");
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA {schema} CASCADE");
    }

    private async Task ExecuteAsync(string command)
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(command, sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start(string? publicUrl) => root.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
        builder.UseSetting("Database:AutoMigrate", "true");
        builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
        builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
        builder.UseSetting("Portal:PublicUrl", publicUrl);
        builder.ConfigureServices(services => services.AddHttpClient(AzureDevOpsConnector.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new Stub(bodies)));
    });

    private sealed class Stub(List<string> bodies) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal))
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { workItems = Array.Empty<int>() }) };
            bodies.Add(await request.Content!.ReadAsStringAsync(ct));
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { id = 100 + bodies.Count }) };
        }
    }

    private static HttpClient Client(WebApplicationFactory<Program> app)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        return client;
    }

    private static async Task<(Project Project, Scan Scan)> SeedAsync(TrombaDbContext db)
    {
        var now = DateTimeOffset.UtcNow;
        var project = new Project { Id = Guid.NewGuid(), Slug = "shop", Name = "Shop", DefaultBranch = "main", CreatedAt = now };
        var scan = new Scan { Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "abc", Source = ScanSource.CI, ScannedAt = now };
        db.AddRange(project, scan, new ProjectAzureDevOpsIntegration
        {
            Id = Guid.NewGuid(), Enabled = true, OrganizationUrl = "https://azure.test", AzureProject = "Example",
            WorkItemType = "Bug", UpdatedBy = "test", UpdatedAt = now
        });
        await db.SaveChangesAsync();
        return (project, scan);
    }

    private static Finding AddFinding(TrombaDbContext db, Project project, string id, int daysOld = 0, bool nonProduction = false)
    {
        var now = DateTimeOffset.UtcNow;
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "lib-" + id.ToLowerInvariant(), Version = "1.0.0" };
        var finding = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = id,
            Severity = FindingSeverity.Critical, Status = FindingStatus.Open, IsNonProduction = nonProduction,
            FirstSeenAt = now.AddDays(-daysOld), LastSeenAt = now
        };
        db.AddRange(package, finding);
        return finding;
    }

    private static void AddComponent(TrombaDbContext db, Finding finding, string path, bool direct, ComponentStatus status = ComponentStatus.Active, string? name = null)
    {
        var component = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = finding.ProjectId, Path = path, Name = name ?? path, Status = status,
            Kind = path.Length == 0 ? ComponentKind.Unattributed : ComponentKind.NpmPackage,
            FirstSeenAt = finding.FirstSeenAt, LastSeenAt = finding.LastSeenAt
        };
        db.AddRange(component, new FindingComponent { FindingId = finding.Id, ComponentId = component.Id, IsDirect = direct });
    }

    private async Task<string> TicketAsync(HttpClient client, Guid findingId)
    {
        var response = await client.PostAsync($"/api/v1/findings/{findingId}/work-item", null);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return Description(bodies[^1]);
    }

    internal static string Description(string patch) => JsonDocument.Parse(patch).RootElement.EnumerateArray()
        .Single(op => op.GetProperty("path").GetString() == "/fields/System.Description").GetProperty("value").GetString()!;

    [Fact]
    public async Task ATicket_ListsActiveComponents_DirectOnesFirst_AndNotAllOfThem()
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var few = AddFinding(db, project, "CVE-1");
        AddComponent(db, few, "apps/admin/package.json", direct: false);
        AddComponent(db, few, "apps/web/<b>/package.json", direct: true);
        AddComponent(db, few, "apps/old/package.json", direct: true, ComponentStatus.Removed);
        AddComponent(db, few, "", direct: false, name: "Unattributed");
        var many = AddFinding(db, project, "CVE-2");
        for (var i = 1; i <= 12; i++) AddComponent(db, many, $"many/{i:00}/package.json", direct: false);
        var none = AddFinding(db, project, "CVE-3");
        await db.SaveChangesAsync();

        var text = await TicketAsync(client, few.Id);
        Assert.Contains("apps/web/&lt;b&gt;/package.json (direct), Unattributed, apps/admin/package.json</p>", text);
        Assert.DoesNotContain("apps/old", text);

        text = await TicketAsync(client, many.Id);
        Assert.Contains("many/10/package.json and 2 more</p>", text);
        Assert.DoesNotContain("many/11", text);

        Assert.DoesNotContain("Components", await TicketAsync(client, none.Id));
    }

    [Fact]
    public async Task ATicket_StatesTheSlaThePortalShows()
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var current = AddFinding(db, project, "CVE-1");
        var late = AddFinding(db, project, "CVE-2", daysOld: 400);
        var paused = AddFinding(db, project, "CVE-3");
        var test = AddFinding(db, project, "CVE-4", nonProduction: true);
        await SlaRecorder.SaveAsync(db, DateTimeOffset.UtcNow, CancellationToken.None);
        (await client.PostAsJsonAsync("/api/v1/suppressions", new
        {
            projectId = project.Id, targetType = "Cve", targetValue = "CVE-3", reasonType = "Mitigated",
            justification = "Covered elsewhere", expiresAt = DateTimeOffset.UtcNow.AddDays(30)
        })).EnsureSuccessStatusCode();

        async Task<string> Due(Finding finding) =>
            (await client.GetFromJsonAsync<JsonElement>($"/api/v1/findings/{finding.Id}"))
                .GetProperty("slaDueAt").GetDateTimeOffset().ToString("yyyy-MM-dd HH:mm") + " UTC";

        Assert.Contains($"<strong>Fix by:</strong> {await Due(current)} (SLA when this ticket was created)</p>", await TicketAsync(client, current.Id));
        Assert.Contains($"<strong>Fix by:</strong> {await Due(late)}, already overdue (SLA when this ticket was created)</p>", await TicketAsync(client, late.Id));
        Assert.Contains("<strong>Fix by:</strong> SLA paused by a suppression when this ticket was created</p>", await TicketAsync(client, paused.Id));
        Assert.DoesNotContain("Fix by", await TicketAsync(client, test.Id));
    }

    [Theory]
    [InlineData("https://portal.example.test", "https://portal.example.test/findings?finding=")]
    [InlineData("https://portal.example.test/tromba/?x=1#y", "https://portal.example.test/tromba/findings?finding=")]
    [InlineData("", null)]
    [InlineData("javascript:alert(1)", null)]
    [InlineData("https://user:secret@portal.example.test", null)]
    public async Task ATicket_LinksToTheFinding_WhenThePortalAddressIsKnown(string publicUrl, string? expected)
    {
        await using var app = Start(publicUrl);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var finding = AddFinding(db, project, "CVE-1");
        await db.SaveChangesAsync();

        var text = await TicketAsync(client, finding.Id);
        if (expected is null) Assert.DoesNotContain("<a ", text);
        else Assert.Contains($"<a href=\"{expected}{finding.Id}\">Open this finding in Tromba Portal</a>", text);
    }
}
