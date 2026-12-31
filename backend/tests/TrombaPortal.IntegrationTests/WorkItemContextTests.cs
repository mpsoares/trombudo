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
    private readonly List<string> lookups = [];
    private string foundIds = "";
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
            .ConfigurePrimaryHttpMessageHandler(() => new Stub(this)));
    });

    private sealed class Stub(WorkItemContextTests test) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal))
            {
                test.lookups.Add(await request.Content!.ReadAsStringAsync(ct));
                return new(HttpStatusCode.OK) { Content = new StringContent($$"""{"workItems":[{{test.foundIds}}]}""", System.Text.Encoding.UTF8, "application/json") };
            }
            test.bodies.Add(await request.Content!.ReadAsStringAsync(ct));
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { id = 100 + test.bodies.Count }) };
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
        await db.SelectAzureDevOpsAsync();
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

    internal static string Description(string patch) => Field(patch, "Description");

    private static string Field(string patch, string name) => JsonDocument.Parse(patch).RootElement.EnumerateArray()
        .Single(op => op.GetProperty("path").GetString() == "/fields/System." + name).GetProperty("value").GetString()!;

    private static Task<HttpResponseMessage> GroupAsync(HttpClient client, params Guid[] ids) =>
        client.PostAsJsonAsync("/api/v1/findings/work-items", new { findingIds = ids });

    [Fact]
    public async Task ASelection_BecomesOneTicket_GroupedByPackage()
    {
        await using var app = Start("https://portal.example.test");
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var first = AddFinding(db, project, "CVE-2026-0001");
        first.Severity = FindingSeverity.High;
        first.FixedVersion = "1.9.0";
        var second = AddFinding(db, project, "GHSA-AAAA-bbbb-cccc", daysOld: 400);
        second.PackageId = first.PackageId;
        second.Severity = FindingSeverity.High;
        second.FixedVersion = "1.10.0";
        var other = AddFinding(db, project, "CVE-2026-0003");
        other.IsKev = true;
        AddComponent(db, first, "apps/web/package.json", direct: true);
        var linked = AddFinding(db, project, "CVE-2026-0004");
        linked.WorkItemId = "77";
        await db.SaveChangesAsync();
        await SlaRecorder.SaveAsync(db, DateTimeOffset.UtcNow, CancellationToken.None);

        var response = await GroupAsync(client, first.Id, second.Id, other.Id, linked.Id);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("101", body.GetProperty("workItemId").GetString());
        Assert.Equal("https://azure.test/Example/_workitems/edit/101", body.GetProperty("workItemUrl").GetString());
        Assert.Equal(new[] { first.Id, second.Id, other.Id }.Order(), body.GetProperty("findingIds").EnumerateArray().Select(i => i.GetGuid()).Order());
        var patch = Assert.Single(bodies);
        Assert.Equal("[Tromba] Critical: 3 findings in 2 packages (shop)", Field(patch, "Title"));

        var text = Description(patch);
        // The package with the KEV finding comes first, and the newest fix is chosen by version order.
        Assert.True(text.IndexOf("lib-cve-2026-0003", StringComparison.Ordinal) < text.IndexOf("lib-cve-2026-0001", StringComparison.Ordinal));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(text, "lib-cve-2026-0001"));
        Assert.Contains("Upgrade to 1.10.0", text);
        Assert.Contains("No fixed version reported", text);
        Assert.Contains("already overdue", text);
        Assert.Contains("apps/web/package.json (direct)", text);
        Assert.Contains("(CISA KEV)", text);
        foreach (var finding in new[] { first, second, other })
            Assert.Contains($"https://portal.example.test/findings?finding={finding.Id}", text);
        Assert.DoesNotContain("CVE-2026-0004", text);

        db.ChangeTracker.Clear();
        Assert.Equal(["101", "101", "101", "77"], await db.Findings.OrderBy(f => f.WorkItemId).Select(f => f.WorkItemId).ToListAsync());
        Assert.Equal(3, await db.AuditLogs.CountAsync(a => a.Action == "WorkItem.Created"));

        Assert.Equal(HttpStatusCode.Conflict, (await GroupAsync(client, first.Id, linked.Id)).StatusCode);
        Assert.Single(bodies);
    }

    [Fact]
    public async Task ASelection_IsRefused_WhenItSpansProjectsOrIsEmptyOrUnknown()
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var second = new Project { Id = Guid.NewGuid(), Slug = "other", Name = "Other", DefaultBranch = "main", CreatedAt = DateTimeOffset.UtcNow };
        db.Add(second);
        var a = AddFinding(db, project, "CVE-1");
        var b = AddFinding(db, second, "CVE-2");
        await db.SaveChangesAsync();

        Assert.Equal(HttpStatusCode.BadRequest, (await GroupAsync(client, a.Id, b.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await GroupAsync(client)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await GroupAsync(client, [.. Enumerable.Range(0, 101).Select(_ => Guid.NewGuid())])).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await GroupAsync(client, Guid.NewGuid())).StatusCode);
        using var anonymous = app.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await GroupAsync(anonymous, a.Id)).StatusCode);
        Assert.Empty(bodies);
    }

    [Fact]
    public async Task ASelection_FindsItsTicketAgain_AfterALostResponse()
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var a = AddFinding(db, project, "CVE-1");
        var b = AddFinding(db, project, "CVE-2");
        await db.SaveChangesAsync();

        (await GroupAsync(client, a.Id, b.Id)).EnsureSuccessStatusCode();
        var marker = Field(bodies[0], "Tags").Split(';')[^1];
        Assert.Contains(marker, lookups[0]);
        // As if the answer never arrived: Azure DevOps has the ticket and the portal does not know it.
        await db.Findings.ExecuteUpdateAsync(s => s.SetProperty(f => f.WorkItemId, (string?)null));
        foundIds = """{"id":101}""";

        var retry = await (await GroupAsync(client, b.Id, a.Id)).Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal(lookups[0], lookups[1]);
        Assert.Equal("101", retry.GetProperty("workItemId").GetString());
        Assert.Single(bodies);
    }

    [Theory]
    [InlineData("1.2.0", "2.0.0-beta.1", "Upgrade to 2.0.0-beta.1</p>")]
    [InlineData("1.2.0", null, "Upgrade to 1.2.0. 1 of 2 findings has no fixed version yet</p>")]
    [InlineData("1.2.0", "see <vendor>", "Fixed versions reported: 1.2.0, see &lt;vendor&gt;</p>")]
    public async Task ASelection_NamesOneUpgrade_OnlyWhenItFixesEveryFinding(string one, string? two, string expected)
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var a = AddFinding(db, project, "CVE-1");
        var b = AddFinding(db, project, "CVE-2");
        b.PackageId = a.PackageId;
        (a.FixedVersion, b.FixedVersion) = (one, two);
        await db.SaveChangesAsync();

        (await GroupAsync(client, a.Id, b.Id)).EnsureSuccessStatusCode();

        Assert.Contains(expected, Description(bodies[0]));
    }

    [Theory]
    [InlineData("CVE-2026-12345", "https://nvd.nist.gov/vuln/detail/CVE-2026-12345", "https://github.com/advisories?query=CVE-2026-12345", "https://osv.dev/vulnerability/CVE-2026-12345")]
    [InlineData("ghsa-ABCD-efgh-2345", "https://github.com/advisories/GHSA-abcd-efgh-2345", "https://osv.dev/vulnerability/GHSA-abcd-efgh-2345")]
    [InlineData("CVE-2026-1\"><script>")]
    public async Task ATicket_LinksToTheAdvisory_OnlyForAKnownIdentifier(string id, params string[] links)
    {
        await using var app = Start(null);
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var single = AddFinding(db, project, id);
        var a = AddFinding(db, project, id + "x");
        var b = AddFinding(db, project, "other");
        b.ExternalId = id;
        await db.SaveChangesAsync();

        // One finding keeps the single-finding text, whichever way it is created.
        (await GroupAsync(client, single.Id)).EnsureSuccessStatusCode();
        (await GroupAsync(client, a.Id, b.Id)).EnsureSuccessStatusCode();

        Assert.StartsWith("[Tromba] Critical: " + id + " in ", Field(bodies[0], "Title"));
        foreach (var text in bodies.Select(Description))
        {
            Assert.All(links, link => Assert.Contains($"<a href=\"{link}\">", text));
            Assert.Equal(links.Length, System.Text.RegularExpressions.Regex.Matches(text, "<a ").Count);
            Assert.DoesNotContain("<script>", text);
        }
    }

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

    [Fact]
    public async Task ATitle_FitsTheFieldInAzureDevOps()
    {
        await using var app = Start("https://portal.example.test");
        using var client = Client(app);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var (project, _) = await SeedAsync(db);
        var finding = AddFinding(db, project, "CVE-1");
        db.Packages.Local.Single().Name = new string('a', 300);
        await db.SaveChangesAsync();

        await TicketAsync(client, finding.Id);
        // Azure DevOps refuses a longer one, so the ticket could never be created.
        Assert.Equal(255, Field(bodies[^1], "Title").Length);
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
