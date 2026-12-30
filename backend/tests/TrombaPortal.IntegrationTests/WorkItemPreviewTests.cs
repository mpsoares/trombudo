using System.Net;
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
using TrombaPortal.Modules.Governance.Endpoints;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class WorkItemPreviewTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "wi_prev_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-wi-prev-");
    private string _connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        _connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {_schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        if (_keys.Exists) _keys.Delete(true);
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start() =>
        root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("Badges:CacheSeconds", "0");
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
            builder.UseSetting("BackgroundJobs:PackageHealthSync:Enabled", "false");
        });

    private static HttpClient Client(WebApplicationFactory<Program> app, string? role)
    {
        var client = app.CreateClient();
        if (role is not null)
        {
            client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
            client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"wi-prev-{role.ToLowerInvariant()}@test.example");
        }
        return client;
    }

    private static async Task<string> CreateGlobalApiKeyAsync(WebApplicationFactory<Program> app)
    {
        var key = ApiKeyHasher.Generate();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "wi-prev-key",
            KeyPrefix = key.Prefix,
            KeyHash = key.Hash,
            CreatedBy = "test@local",
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
        return key.RawKey;
    }

    private static async Task<CreateScanResponse> PostScanAsync(HttpClient client, string apiKey, CreateScanRequest request)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(request, options: JsonOptions)
        };
        msg.Headers.Add(AuthHeaders.ApiKey, apiKey);
        var resp = await client.SendAsync(msg);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions))!;
    }

    private static CreateScanRequest Scan(string slug, string name, IEnumerable<(string Package, string Cve, FindingSeverity Severity)> findings)
    {
        var rows = findings.ToList();
        return new CreateScanRequest(
            ProjectSlug: slug, ProjectName: name, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
            Branch: "main", CommitSha: "1111111111111111111111111111111111111111", ScannedAt: DateTimeOffset.UtcNow.AddMinutes(-5),
            Packages: rows.Select(r => r.Package).Distinct().Select(p => new ScanPackageInput("npm", p, "1.0.0", false)).ToList(),
            Findings: rows.Select(r => new ScanFindingInput("npm", r.Package, "1.0.0", FindingType.Vulnerability, r.Cve, r.Severity)).ToList());
    }

    private static ProjectAzureDevOpsIntegration Destination(Guid? projectId, string azureProject, bool enabled = true) => new()
    {
        Id = Guid.NewGuid(), ProjectId = projectId, Enabled = enabled, OrganizationUrl = "https://dev.azure.test/org",
        AzureProject = azureProject, WorkItemType = "Bug", AreaPath = "Security", UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
    };

    [Fact]
    public async Task Preview_NamesTheDestinationOfEachFinding_AndCreatesNothing()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var shared = await PostScanAsync(ci, key, Scan("shared", "Shared", [("a", "CVE-1", FindingSeverity.High), ("a", "CVE-2", FindingSeverity.High)]));
        await PostScanAsync(ci, key, Scan("twin", "Twin", [("d", "CVE-5", FindingSeverity.High), ("e", "CVE-6", FindingSeverity.High)]));
        var own = await PostScanAsync(ci, key, Scan("own", "Own", [("b", "CVE-3", FindingSeverity.High)]));
        // A disabled project entry wins over the global default, as it does when the ticket is created.
        var off = await PostScanAsync(ci, key, Scan("off", "Off", [("c", "CVE-4", FindingSeverity.High)]));

        Dictionary<string, Guid> ids;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.SelectAzureDevOpsAsync();
            db.ProjectAzureDevOpsIntegrations.AddRange(
                Destination(null, "Global"), Destination(own.ProjectId, "Own Board"), Destination(off.ProjectId, "Off Board", enabled: false));
            (await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2")).WorkItemId = "77";
            await db.SaveChangesAsync();
            ids = await db.Findings.ToDictionaryAsync(f => f.ExternalId, f => f.Id);
        }

        using var response = await dev.PostAsJsonAsync("/api/v1/findings/work-items/preview", new { findingIds = ids.Values.Append(Guid.NewGuid()) });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var text = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("token", text, StringComparison.OrdinalIgnoreCase);
        var body = JsonSerializer.Deserialize<JsonElement>(text);

        var destinations = body.GetProperty("destinations").EnumerateArray().ToList();
        // Projects that share a destination still get a work item each.
        Assert.Equal(["Own", "Shared", "Twin"], destinations.Select(d => d.GetProperty("projectName").GetString()));
        Assert.Equal(["Own Board", "Global", "Global"], destinations.Select(d => d.GetProperty("azureProject").GetString()));
        Assert.Equal([ids["CVE-3"]], destinations[0].GetProperty("findingIds").EnumerateArray().Select(i => i.GetGuid()));
        Assert.Equal("https://dev.azure.test/org", destinations[0].GetProperty("organizationUrl").GetString());
        Assert.Equal("Bug", destinations[0].GetProperty("workItemType").GetString());
        Assert.Equal("Security", destinations[0].GetProperty("areaPath").GetString());
        Assert.Equal([ids["CVE-1"]], destinations[1].GetProperty("findingIds").EnumerateArray().Select(i => i.GetGuid()));
        Assert.Equal(2, destinations[2].GetProperty("findingIds").GetArrayLength());
        Assert.Equal(["Off"], body.GetProperty("projectsWithoutDestination").EnumerateArray().Select(n => n.GetString()));
        Assert.Equal(1, body.GetProperty("withoutDestinationCount").GetInt32());
        Assert.Equal(1, body.GetProperty("alreadyLinkedCount").GetInt32());

        using var check = app.Services.CreateScope();
        var after = check.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(1, await after.Findings.CountAsync(f => f.WorkItemId != null));
        Assert.False(await after.AuditLogs.AnyAsync(a => a.Action == "WorkItem.Created"));
    }

    [Fact]
    public async Task LinkBases_LetTheUiLinkATicketNumber()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);

        var empty = await dev.GetFromJsonAsync<JsonElement>("/api/v1/work-items/link-bases");
        Assert.Equal(JsonValueKind.Null, empty.GetProperty("default").ValueKind);

        var own = await PostScanAsync(ci, key, Scan("own", "Own", [("b", "CVE-3", FindingSeverity.High)]));
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            // Tickets that exist keep their link after the destination is switched off.
            await db.SelectAzureDevOpsAsync();
            db.ProjectAzureDevOpsIntegrations.AddRange(Destination(null, "Global"), Destination(own.ProjectId, "Own Board", enabled: false));
            await db.SaveChangesAsync();
        }

        var bases = await dev.GetFromJsonAsync<JsonElement>("/api/v1/work-items/link-bases");
        Assert.Equal("https://dev.azure.test/org/Global/_workitems/edit/", bases.GetProperty("default").GetString());
        Assert.Equal("https://dev.azure.test/org/Own%20Board/_workitems/edit/",
            bases.GetProperty("projects").GetProperty(own.ProjectId.ToString()).GetString());
        using var anonymous = Client(app, null);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/work-items/link-bases")).StatusCode);
    }

    [Fact]
    public async Task Preview_RejectsBadRequests()
    {
        await using var app = Start();
        using var dev = Client(app, AuthRoles.Dev);
        using var anonymous = Client(app, null);

        async Task<HttpStatusCode> Send(HttpClient client, int count) => (await client.PostAsJsonAsync(
            "/api/v1/findings/work-items/preview", new { findingIds = Enumerable.Range(0, count).Select(_ => Guid.NewGuid()) })).StatusCode;

        Assert.Equal(HttpStatusCode.BadRequest, await Send(dev, 0));
        Assert.Equal(HttpStatusCode.BadRequest, await Send(dev, 101));
        Assert.Equal(HttpStatusCode.Unauthorized, await Send(anonymous, 1));
    }
}
