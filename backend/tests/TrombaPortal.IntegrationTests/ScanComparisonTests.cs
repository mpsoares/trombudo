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

public sealed class ScanComparisonTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "scan_cmp_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-scan-cmp-");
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
            client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"scan-cmp-{role.ToLowerInvariant()}@test.example");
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
            Name = "scan-cmp-key",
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

    private static CreateScanRequest Scan(string branch, int minutesAgo, string[] cves, string root = "", AssessmentInput? assessment = null) => new(
        ProjectSlug: "compare", ProjectName: "Compare", CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
        Branch: branch, CommitSha: "1111111111111111111111111111111111111111", ScannedAt: DateTimeOffset.UtcNow.AddMinutes(-minutesAgo),
        ScanRoot: root, Assessment: assessment,
        Packages: [new ScanPackageInput("nuget", "Pkg", "1.0.0", false)],
        Findings: cves.Select(c => new ScanFindingInput("nuget", "Pkg", "1.0.0", FindingType.Vulnerability, c, FindingSeverity.High)).ToList());

    private static async Task<JsonElement> Diff(HttpClient dev, CreateScanResponse scan, string query = "") =>
        await dev.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{scan.ProjectId}/scans/{scan.ScanId}/diff{query}");

    private static string[] Ids(JsonElement diff, string list) =>
        diff.GetProperty(list).EnumerateArray().Select(f => f.GetProperty("externalId").GetString()!).Order(StringComparer.Ordinal).ToArray();

    private static Guid? Baseline(JsonElement diff) =>
        diff.GetProperty("baselineScan") is { ValueKind: JsonValueKind.Object } b ? b.GetProperty("id").GetGuid() : null;

    [Fact]
    public async Task FeatureBranchScan_NamesNewAndResolvedFindings_AgainstTheProtectedBranch()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var main = await PostScanAsync(ci, key, Scan("main", 50, ["CVE-FIXED", "CVE-KEPT"]));
        await PostScanAsync(ci, key, Scan("feature/other", 40, ["CVE-OTHER"]));
        await AddActiveScanAsync(app, main.ProjectId, minutesAgo: 30);
        var added = Enumerable.Range(0, 60).Select(i => $"CVE-NEW-{i:00}").ToArray();
        var pr = await PostScanAsync(ci, key, Scan("feature/x", 20, [.. added, "CVE-KEPT"]));

        var diff = await Diff(dev, pr);
        Assert.Equal(main.ScanId, Baseline(diff));
        Assert.Equal("Compared", diff.GetProperty("findingLists").GetString());
        Assert.Equal(added, Ids(diff, "introducedFindings")); // every one, not the first 50
        Assert.Equal(["CVE-FIXED"], Ids(diff, "resolvedFindings"));
        Assert.Equal(59, diff.GetProperty("delta").GetProperty("totalFindingsDelta").GetInt32());

        // A4: a feature branch still changes nothing in the live findings.
        var live = await dev.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{pr.ProjectId}/findings");
        Assert.Equal(["CVE-FIXED", "CVE-KEPT"], Ids(live, "items"));

        // A later baseline scan does not rewrite what the earlier one found.
        await PostScanAsync(ci, key, Scan("main", 10, []));
        Assert.Equal(["CVE-FIXED"], Ids(await Diff(dev, pr), "resolvedFindings"));
    }

    [Fact]
    public async Task DefaultBaseline_IsTheLatestCompleteScanOfTheSameFolder()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var full = await PostScanAsync(ci, key, Scan("main", 50, ["CVE-A"]));
        await PostScanAsync(ci, key, Scan("main", 40, [], assessment: new AssessmentInput(Status: "partial")));
        await PostScanAsync(ci, key, Scan("main", 30, [], root: "services/other"));
        var pr = await PostScanAsync(ci, key, Scan("feature/x", 20, ["CVE-A", "CVE-B"]));

        var diff = await Diff(dev, pr);
        Assert.Equal(full.ScanId, Baseline(diff));
        Assert.Equal(["CVE-B"], Ids(diff, "introducedFindings"));

        // Nothing comparable: say so, and list what the scan itself found.
        var folder = await PostScanAsync(ci, key, Scan("feature/x", 10, ["CVE-C"], root: "services/new"));
        diff = await Diff(dev, folder);
        Assert.Null(Baseline(diff));
        Assert.Equal("NoBaseline", diff.GetProperty("findingLists").GetString());
        Assert.Equal(["CVE-C"], Ids(diff, "introducedFindings"));
    }

    [Fact]
    public async Task ScansWithoutAStoredList_AreReportedInsteadOfShowingNoChanges()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var main = await PostScanAsync(ci, key, Scan("main", 50, ["CVE-A"]));
        var pr = await PostScanAsync(ci, key, Scan("feature/x", 20, ["CVE-B"]));

        // Scans uploaded before finding lists were stored have none.
        await DeleteFindingListAsync(app, main.ScanId);
        var diff = await Diff(dev, pr);
        Assert.Equal("BaselineNotStored", diff.GetProperty("findingLists").GetString());
        Assert.Empty(Ids(diff, "introducedFindings"));

        await DeleteFindingListAsync(app, pr.ScanId);
        diff = await Diff(dev, pr);
        Assert.Equal("CurrentNotStored", diff.GetProperty("findingLists").GetString());
        Assert.Empty(Ids(diff, "introducedFindings"));
        Assert.Empty(Ids(diff, "resolvedFindings"));
    }

    [Fact]
    public async Task ActiveScan_ListsWhatItReportedFirst_AgainstThePreviousActiveScan()
    {
        await using var app = Start();
        var key = await CreateGlobalApiKeyAsync(app);
        using var ci = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        var main = await PostScanAsync(ci, key, Scan("main", 50, ["CVE-A"]));
        var first = await AddActiveScanAsync(app, main.ProjectId, minutesAgo: 40);
        await PostScanAsync(ci, key, Scan("main", 30, ["CVE-A"]));
        var second = await AddActiveScanAsync(app, main.ProjectId, minutesAgo: 20, finds: "CVE-PUBLISHED");

        var diff = await Diff(dev, main with { ScanId = second });
        Assert.Equal(first, Baseline(diff));
        Assert.Equal("Compared", diff.GetProperty("findingLists").GetString());
        Assert.Equal(["CVE-PUBLISHED"], Ids(diff, "introducedFindings"));
    }

    private static async Task<Guid> AddActiveScanAsync(WebApplicationFactory<Program> app, Guid projectId, int minutesAgo, string? finds = null)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var at = DateTimeOffset.UtcNow.AddMinutes(-minutesAgo);
        var scan = new Scan
        {
            Id = Guid.NewGuid(), ProjectId = projectId, Branch = "main", CommitSha = "active-scan", Source = ScanSource.ActiveScan, ScannedAt = at
        };
        db.Scans.Add(scan);
        if (finds is not null)
        {
            db.Findings.Add(new Finding
            {
                Id = Guid.NewGuid(), ProjectId = projectId, PackageId = (await db.Packages.FirstAsync()).Id, ExternalId = finds,
                Severity = FindingSeverity.High, FirstSeenAt = at, LastSeenAt = at
            });
        }
        await db.SaveChangesAsync();
        return scan.Id;
    }

    private static async Task DeleteFindingListAsync(WebApplicationFactory<Program> app, Guid scanId)
    {
        using var scope = app.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database
            .ExecuteSqlAsync($"""DELETE FROM scan_finding_lists WHERE "ScanId" = {scanId}""");
    }
}
