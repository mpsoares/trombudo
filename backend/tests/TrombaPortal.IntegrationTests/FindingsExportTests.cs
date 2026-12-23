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

public sealed class FindingsExportTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "fnd_exp_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-fnd-exp-");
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
            client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"fnd-exp-{role.ToLowerInvariant()}@test.example");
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
            Name = "fnd-exp-key",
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

    [Fact]
    public async Task ProjectFindings_UseTheRiskOrderOfTheInbox()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var scan = await PostScanAsync(ci, key, Scan("risk", "Risk", [
            ("a", "CVE-1-CRITICAL", FindingSeverity.Critical), ("a", "CVE-2-CRITICAL-EPSS", FindingSeverity.Critical),
            ("a", "CVE-3-MEDIUM-KEV", FindingSeverity.Medium), ("a", "CVE-4-HIGH", FindingSeverity.High)]));
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            (await db.Findings.SingleAsync(f => f.ExternalId == "CVE-3-MEDIUM-KEV")).IsKev = true;
            (await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2-CRITICAL-EPSS")).EpssScore = 0.9m;
            await db.SaveChangesAsync();
        }

        async Task<List<string?>> Order(string url) => (await dev.GetFromJsonAsync<JsonElement>(url))
            .GetProperty("items").EnumerateArray().Select(f => f.GetProperty("externalId").GetString()).ToList();

        var project = await Order($"/api/v1/projects/{scan.ProjectId}/findings");
        Assert.Equal(["CVE-3-MEDIUM-KEV", "CVE-2-CRITICAL-EPSS", "CVE-1-CRITICAL", "CVE-4-HIGH"], project);
        Assert.Equal(await Order("/api/v1/findings"), project);
    }

    [Fact]
    public async Task AFindingOpensByItsId_WhateverTheInboxFiltersOut()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var scan = await PostScanAsync(ci, key, Scan("link", "Link", [("a", "CVE-1", FindingSeverity.High), ("b", "CVE-2", FindingSeverity.Low)]));

        var listed = (await dev.GetFromJsonAsync<JsonElement>("/api/v1/findings?search=CVE-2")).GetProperty("items")[0];
        var url = $"/api/v1/findings/{listed.GetProperty("id").GetString()}";
        Assert.Equal(listed.GetRawText(), (await dev.GetFromJsonAsync<JsonElement>(url)).GetRawText());

        // A link outlives the finding's place in the inbox: fixed since, in a project that is now archived.
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.Findings.Where(f => f.ExternalId == "CVE-2").ExecuteUpdateAsync(f => f.SetProperty(x => x.Status, FindingStatus.Resolved));
            await db.Projects.Where(p => p.Id == scan.ProjectId).ExecuteUpdateAsync(p => p.SetProperty(x => x.IsArchived, true));
        }
        var later = await dev.GetFromJsonAsync<JsonElement>(url);
        Assert.Equal(("CVE-2", "Resolved"), (later.GetProperty("externalId").GetString(), later.GetProperty("status").GetString()));

        var missing = await dev.GetAsync($"/api/v1/findings/{Guid.NewGuid()}");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal("Finding not found", (await missing.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("title").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await ci.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task Export_HasEveryMatchingFinding_InTheOrderOfTheInbox()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        // More than one inbox page, and all with the same severity and first-seen time.
        await PostScanAsync(ci, key, Scan("many", "Many", Enumerable.Range(0, 230).Select(i => ("pkg", $"CVE-2024-{i:0000}", FindingSeverity.High))));
        await PostScanAsync(ci, key, Scan("other", "Other", [("low", "CVE-LOW", FindingSeverity.Low)]));

        var inbox = new List<string>();
        for (var page = 1; page <= 3; page++)
        {
            var body = await dev.GetFromJsonAsync<JsonElement>($"/api/v1/findings?severity=High&pageSize=100&page={page}");
            inbox.AddRange(body.GetProperty("items").EnumerateArray().Select(f => f.GetProperty("externalId").GetString()!));
        }
        Assert.Equal(230, inbox.Distinct().Count());

        using var response = await dev.GetAsync("/api/v1/findings/export?severity=High");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/csv", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("attachment", response.Content.Headers.ContentDisposition?.DispositionType);
        var lines = (await response.Content.ReadAsStringAsync()).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.StartsWith("ProjectSlug,ProjectName,Tier,Group,OwnerTeam,ExternalId,", lines[0], StringComparison.Ordinal);
        Assert.Equal(inbox, lines.Skip(1).Select(l => l.Split(',')[5]));
    }

    [Fact]
    public async Task Export_NeutralizesFormulas_AndRejectsUnknownFilters()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        await PostScanAsync(ci, key, Scan("evil", "=HYPERLINK(\"http://x\",\"y\")", [("@scope/pkg", "CVE-1", FindingSeverity.High)]));

        var csv = await dev.GetStringAsync("/api/v1/findings/export");
        Assert.Contains("evil,\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\",", csv, StringComparison.Ordinal);
        Assert.Contains(",'@scope/pkg,1.0.0,", csv, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync("/api/v1/findings/export?reachability=nonsense")).StatusCode);
        using var anonymous = Client(app, null);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/findings/export")).StatusCode);
    }
}
