using System.Net;
using System.Net.Http.Json;
using System.Text;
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
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Endpoints;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>ING-01: protected branches (A4), the tolerant enum reader with warnings (A5) and reachability persistence (B1).</summary>
public sealed class IngestIntegrityTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "ing_" + Guid.NewGuid().ToString("N");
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

    private sealed record Harness(WebApplicationFactory<Program> App, HttpClient Admin, string ApiKey, (string RawKey, string Prefix, string Hash) Key);

    private async Task<Harness> StartAsync()
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        var key = ApiKeyHasher.Generate();
        await AddKeyAsync(app, key, projectId: null);
        var admin = app.CreateClient();
        admin.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        admin.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "admin@ing.test");
        return new Harness(app, admin, key.RawKey, key);
    }

    private static async Task AddKeyAsync(WebApplicationFactory<Program> app, (string RawKey, string Prefix, string Hash) key, Guid? projectId)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(), Name = "ing-test-" + Guid.NewGuid().ToString("N")[..6], KeyPrefix = key.Prefix, KeyHash = key.Hash,
            ProjectId = projectId, CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
    }

    private static string Sha(char c) => new(c, 40);

    private static ScanFindingInput Finding(string id, ReachabilityInput? reachability = null, bool kev = false) =>
        new("npm", "lib-" + id.ToLowerInvariant(), "1.0.0", FindingType.Vulnerability, id, FindingSeverity.High,
            IsKev: kev, Reachability: reachability);

    private static CreateScanRequest Scan(string slug, string branch, string sha, DateTimeOffset at, string? defaultBranch = "main",
        params ScanFindingInput[] findings) =>
        new(slug, "Ing app", defaultBranch, null, branch, sha, ScanSource.CI, at,
            findings.Select(f => new ScanPackageInput(f.Ecosystem, f.PackageName, f.PackageVersion)).Distinct().ToList(), findings, CreateProject: true);

    private static async Task<CreateScanResponse> UploadAsync(Harness h, CreateScanRequest body)
    {
        var response = await PostScanAsync(h, JsonContent.Create(body, options: Json));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
    }

    private static async Task<HttpResponseMessage> PostScanAsync(Harness h, HttpContent content)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans") { Content = content };
        request.Headers.Add(AuthHeaders.ApiKey, h.ApiKey);
        return await h.App.CreateClient().SendAsync(request);
    }

    private static async Task<HttpResponseMessage> PostReachabilityAsync(
        Harness h, string slug, object? items, string? apiKey = null, bool withKey = true)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/projects/{slug}/reachability")
            { Content = JsonContent.Create(items, options: Json) };
        if (withKey) request.Headers.Add(AuthHeaders.ApiKey, apiKey ?? h.ApiKey);
        return await h.App.CreateClient().SendAsync(request);
    }

    private static ReachabilityUploadItem Verdict(string id, string revision, string status = "reachable") =>
        new(id, "npm", "lib-" + id.ToLowerInvariant(), "1.0.0", status, revision, "symbol", ["Vuln.Do"], "called", ["Main -> Vuln.Do"]);

    private static async Task<List<FindingListItem>> FindingsAsync(Harness h, Guid projectId) =>
        (await h.Admin.GetFromJsonAsync<PagedResponse<FindingListItem>>($"/api/v1/projects/{projectId}/findings?pageSize=100", Json))!
            .Items.ToList();

    private static Task<ProjectDetailResponse> DetailAsync(Harness h, Guid projectId) =>
        h.Admin.GetFromJsonAsync<ProjectDetailResponse>($"/api/v1/projects/{projectId}", Json)!;

    private static async Task<string[]> DependencyNamesAsync(Harness h, Guid projectId) =>
        (await h.Admin.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>($"/api/v1/projects/{projectId}/dependencies?pageSize=100", Json))!
            .Items.Select(d => d.Name).Order().ToArray();

    // ---- A4 -------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task AClientDefaultBranchOnlySeedsANewProject_AndIsReportedWhenItDiffers()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;

        var first = await UploadAsync(h, Scan("seed-app", "main", Sha('1'), now.AddMinutes(-30), "main"));
        Assert.Empty(first.Warnings!);

        var second = await UploadAsync(h, Scan("seed-app", "main", Sha('2'), now.AddMinutes(-20), "trunk"));
        Assert.True(second.DefaultBranchUpdated);
        Assert.Contains(second.Warnings!, w => w.Contains("DefaultBranch 'trunk' was ignored") && w.Contains("'main'"));

        var detail = await DetailAsync(h, first.ProjectId);
        Assert.Equal("main", detail.DefaultBranch);
        Assert.Equal(["main"], detail.ProtectedBranches);

        // The same default branch again is not worth a warning.
        Assert.Empty((await UploadAsync(h, Scan("seed-app", "main", Sha('3'), now.AddMinutes(-10), "main"))).Warnings!);
    }

    [Fact]
    public async Task OnlyProtectedBranchesMoveTheBaseline_WithOneHighWaterMarkAcrossThem()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;

        var main1 = await UploadAsync(h, Scan("branch-app", "main", Sha('1'), now.AddMinutes(-60), "main", Finding("CVE-MAIN")));
        var projectId = main1.ProjectId;
        Assert.Equal(["main"], (await DetailAsync(h, projectId)).ProtectedBranches);

        // Not protected yet: develop is just a branch.
        var develop0 = await UploadAsync(h, Scan("branch-app", "develop", Sha('2'), now.AddMinutes(-50), null, Finding("CVE-DEV")));
        Assert.False(develop0.DefaultBranchUpdated);
        Assert.Equal(["CVE-MAIN"], (await FindingsAsync(h, projectId)).Select(f => f.ExternalId));

        var detail = await DetailAsync(h, projectId);
        var put = await h.Admin.PutAsJsonAsync($"/api/v1/projects/{projectId}",
            new UpdateProjectRequest(detail.Name, detail.DefaultBranch, ProtectedBranches: ["develop"]), Json);
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        Assert.Equal(["main", "develop"], (await put.Content.ReadFromJsonAsync<ProjectDetailResponse>(Json))!.ProtectedBranches);

        var develop1 = await UploadAsync(h, Scan("branch-app", "develop", Sha('3'), now.AddMinutes(-40), null, Finding("CVE-DEV")));
        Assert.True(develop1.DefaultBranchUpdated);
        Assert.Equal(["lib-cve-dev"], await DependencyNamesAsync(h, projectId));

        // A late upload from another protected branch never reopens or resolves a newer baseline.
        var lateMain = await UploadAsync(h, Scan("branch-app", "main", Sha('4'), now.AddMinutes(-45), null, Finding("CVE-OLD")));
        Assert.False(lateMain.DefaultBranchUpdated);
        Assert.Equal(["lib-cve-dev"], await DependencyNamesAsync(h, projectId));

        // A branch that is protected by nobody still leaves the baseline alone.
        Assert.False((await UploadAsync(h, Scan("branch-app", "feature/x", Sha('5'), now.AddMinutes(-5), null, Finding("CVE-X")))).DefaultBranchUpdated);
        Assert.Equal(["lib-cve-dev"], await DependencyNamesAsync(h, projectId));
        Assert.Equal(["CVE-DEV", "CVE-MAIN"], (await FindingsAsync(h, projectId)).OrderBy(f => f.ExternalId).Select(f => f.ExternalId));
    }

    [Fact]
    public async Task AFirstScanFromAnUnprotectedBranchRecordsNoBaseline_AndSaysSo()
    {
        var h = await StartAsync();
        await using var app = h.App;

        var scan = await UploadAsync(h, Scan("unprotected-app", "feature/x", Sha('1'), DateTimeOffset.UtcNow.AddMinutes(-5), "main", Finding("CVE-A")));
        Assert.False(scan.DefaultBranchUpdated);
        Assert.Contains(scan.Warnings!, w => w.Contains("no baseline yet") && w.Contains("'feature/x'") && w.Contains("main"));
        Assert.Empty(await FindingsAsync(h, scan.ProjectId));
        Assert.Empty(await DependencyNamesAsync(h, scan.ProjectId));

        var main = await UploadAsync(h, Scan("unprotected-app", "main", Sha('2'), DateTimeOffset.UtcNow.AddMinutes(-1), null, Finding("CVE-A")));
        Assert.True(main.DefaultBranchUpdated);
        Assert.Empty(main.Warnings!);
        Assert.Single(await FindingsAsync(h, scan.ProjectId));
    }

    [Fact]
    public async Task ProjectSetup_AlwaysProtectsTheDefaultBranch_AndAnUpdateWithoutTheListKeepsIt()
    {
        var h = await StartAsync();
        await using var app = h.App;

        var created = await h.Admin.PostAsJsonAsync("/api/v1/projects",
            new CreateProjectRequest("setup-app", "Setup", "main", ProtectedBranches: [" develop ", "develop", "main"]), Json);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var project = (await created.Content.ReadFromJsonAsync<ProjectDetailResponse>(Json))!;
        Assert.Equal(["main", "develop"], project.ProtectedBranches);

        var plain = await h.Admin.PostAsJsonAsync("/api/v1/projects", new CreateProjectRequest("plain-app", "Plain", "trunk"), Json);
        Assert.Equal(["trunk"], (await plain.Content.ReadFromJsonAsync<ProjectDetailResponse>(Json))!.ProtectedBranches);

        // An older client that does not know the list must not wipe it.
        var kept = await h.Admin.PutAsJsonAsync($"/api/v1/projects/{project.Id}", new UpdateProjectRequest("Setup 2", "main"), Json);
        Assert.Equal(["main", "develop"], (await kept.Content.ReadFromJsonAsync<ProjectDetailResponse>(Json))!.ProtectedBranches);

        // Moving the default branch keeps the old one protected and protects the new one.
        var moved = await h.Admin.PutAsJsonAsync($"/api/v1/projects/{project.Id}", new UpdateProjectRequest("Setup 2", "release"), Json);
        Assert.Equal(["release", "main", "develop"], (await moved.Content.ReadFromJsonAsync<ProjectDetailResponse>(Json))!.ProtectedBranches);

        var blank = await h.Admin.PutAsJsonAsync($"/api/v1/projects/{project.Id}",
            new UpdateProjectRequest("Setup 2", "release", ProtectedBranches: ["main", " "]), Json);
        Assert.Equal(HttpStatusCode.BadRequest, blank.StatusCode);
        Assert.Contains("ProtectedBranches", await blank.Content.ReadAsStringAsync());

        var list = await h.Admin.GetFromJsonAsync<PagedResponse<ProjectListItem>>("/api/v1/projects?pageSize=100", Json);
        Assert.Equal(["release", "main", "develop"], list!.Items.Single(p => p.Slug == "setup-app").ProtectedBranches);
    }

    // ---- A5 -------------------------------------------------------------------------------------------------------------

    private static StringContent Raw(string json) => new(json, Encoding.UTF8, "application/json");

    [Fact]
    public async Task UnknownEnumValuesBecomeWarnings_InsteadOfFailingTheUpload()
    {
        var h = await StartAsync();
        await using var app = h.App;

        var response = await PostScanAsync(h, Raw($$"""
            {"ProjectSlug":"tolerant-app","ProjectName":"Tolerant","DefaultBranch":"main","Branch":"main","CommitSha":"{{Sha('1')}}",
             "Source":"Nightly","createProject":true,
             "Packages":[{"ecosystem":"npm","name":"lib-a","version":"1.0.0"}],
             "Findings":[
               {"ecosystem":"npm","packageName":"lib-a","packageVersion":"1.0.0","type":"Vulnerability","externalId":"CVE-A","severity":"Blocker"},
               {"ecosystem":"npm","packageName":"lib-a","packageVersion":"1.0.0","type":"Vulnerability","externalId":"CVE-B","severity":99},
               {"ecosystem":"npm","packageName":"lib-a","packageVersion":"1.0.0","type":"Secret","externalId":"SECRET-1","severity":"High"},
               {"ecosystem":"npm","packageName":"lib-a","packageVersion":"1.0.0","type":"Vulnerability","externalId":"CVE-C","severity":"critical"}],
             "LocalSuppressions":[
               {"targetType":"Namespace","targetValue":"x","reasonType":"Temporary","justification":"j","expiresAt":"{{DateTimeOffset.UtcNow.AddDays(5):O}}"}]}
            """));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
        Assert.Equal(ScanSource.CI, body.Source);
        Assert.Equal(3, body.Summary.TotalFindings);
        Assert.Contains(body.Warnings!, w => w.StartsWith("source: 'Nightly'") && w.EndsWith("read as CI."));
        Assert.Contains(body.Warnings!, w => w.StartsWith("findings[].severity: 'Blocker'") && w.EndsWith("read as Unknown."));
        Assert.Contains(body.Warnings!, w => w.StartsWith("findings[].severity: '99'"));
        Assert.Contains(body.Warnings!, w => w.StartsWith("findings[].type: 'Secret'") && w.EndsWith("left out."));
        Assert.Contains(body.Warnings!, w => w.StartsWith("localSuppressions[].targetType: 'Namespace'"));
        Assert.Contains(body.Warnings!, w => w.Contains("1 finding(s) with an unrecognised type were left out"));
        Assert.Contains(body.Warnings!, w => w.Contains("1 local suppression(s) with an unrecognised target type were not imported"));

        var severities = (await FindingsAsync(h, body.ProjectId)).ToDictionary(f => f.ExternalId, f => f.Severity);
        Assert.Equal(FindingSeverity.Unknown, severities["CVE-A"]);
        Assert.Equal(FindingSeverity.Unknown, severities["CVE-B"]);
        Assert.Equal(FindingSeverity.Critical, severities["CVE-C"]);
        Assert.DoesNotContain("SECRET-1", severities.Keys);

        await using var scope = app.Services.CreateAsyncScope();
        Assert.False(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Suppressions.AnyAsync());
    }

    [Fact]
    public async Task AFindingLeftOutOfAnUpload_NeverResolvesTheOnesTheScanDidNotList()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;
        var first = await UploadAsync(h, Scan("hold-app", "main", Sha('1'), now.AddMinutes(-20), "main", Finding("CVE-A"), Finding("CVE-B")));

        var response = await PostScanAsync(h, Raw($$"""
            {"projectSlug":"hold-app","branch":"main","commitSha":"{{Sha('2')}}","scannedAt":"{{now.AddMinutes(-10):O}}",
             "packages":[{"ecosystem":"npm","name":"lib-cve-a","version":"1.0.0"}],
             "findings":[
               {"ecosystem":"npm","packageName":"lib-cve-a","packageVersion":"1.0.0","type":"Vulnerability","externalId":"CVE-A","severity":"High"},
               {"ecosystem":"npm","packageName":"lib-x","packageVersion":"1.0.0","type":"Malware","externalId":"MAL-1","severity":"High"}]}
            """));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
        Assert.Equal(0, body.Summary.ResolvedFindings);
        Assert.Equal(1, body.Summary.UnconfirmedFindings);

        var findings = await FindingsAsync(h, first.ProjectId);
        var b = findings.Single(f => f.ExternalId == "CVE-B");
        Assert.Equal((FindingStatus.Open, true), (b.Status, b.IsUnconfirmed));
        Assert.False(findings.Single(f => f.ExternalId == "CVE-A").IsUnconfirmed);
        Assert.DoesNotContain(findings, f => f.ExternalId == "MAL-1");

        // A clean upload afterwards does resolve it.
        var third = await UploadAsync(h, Scan("hold-app", "main", Sha('3'), now.AddMinutes(-5), null, Finding("CVE-A")));
        Assert.Equal(1, third.Summary.ResolvedFindings);
    }

    [Fact]
    public async Task AMalformedBodyIsStillA400_AndANonJsonBodyA415()
    {
        var h = await StartAsync();
        await using var app = h.App;

        var broken = await PostScanAsync(h, Raw("{ not json"));
        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Equal("application/problem+json", broken.Content.Headers.ContentType?.MediaType);

        var wrongShape = await PostScanAsync(h, Raw("""{"projectSlug":"a","packages":"nope"}"""));
        Assert.Equal(HttpStatusCode.BadRequest, wrongShape.StatusCode);

        var text = await PostScanAsync(h, new StringContent("{}", Encoding.UTF8, "text/plain"));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, text.StatusCode);

        // Auth is unchanged.
        using var anonymous = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans") { Content = Raw("{}") };
        Assert.Equal(HttpStatusCode.Unauthorized, (await h.App.CreateClient().SendAsync(anonymous)).StatusCode);
    }

    [Fact]
    public async Task TheOpenApiDocumentStillDescribesTheScanBody_AndNowTheWarningsAndTheUpload()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var doc = JsonDocument.Parse(await h.App.CreateClient().GetStringAsync("/openapi/v1.json")).RootElement;

        var paths = doc.GetProperty("paths");
        var scan = paths.GetProperty("/api/v1/scans").GetProperty("post");
        Assert.Equal("CreateScan", scan.GetProperty("operationId").GetString());
        foreach (var status in new[] { "404", "409" })
        {
            var problem = scan.GetProperty("responses").GetProperty(status)
                .GetProperty("content").GetProperty("application/problem+json").GetProperty("schema");
            Assert.Contains("ProblemDetails", problem.ToString());
        }
        var scanBody = scan.GetProperty("requestBody")
            .GetProperty("content").GetProperty("application/json").GetProperty("schema").ToString();
        Assert.Contains("CreateScanRequest", scanBody);

        var upload = paths.GetProperty("/api/v1/projects/{slug}/reachability").GetProperty("post");
        Assert.Contains("ReachabilityUploadItem", upload.GetProperty("requestBody").ToString());
        Assert.True(upload.GetProperty("responses").TryGetProperty("200", out _));

        var schemas = doc.GetProperty("components").GetProperty("schemas");
        Assert.True(schemas.GetProperty("CreateScanRequest").GetProperty("properties").TryGetProperty("createProject", out _));
        Assert.True(schemas.GetProperty("CreateScanResponse").GetProperty("properties").TryGetProperty("projectCreated", out _));
        Assert.True(schemas.GetProperty("CreateScanResponse").GetProperty("properties").TryGetProperty("warnings", out _));
        // The enums the reader is tolerant of are still real enums to a client.
        Assert.True(schemas.GetProperty("ScanFindingInput").GetProperty("properties").TryGetProperty("severity", out var severity));
        Assert.Contains("FindingSeverity", severity.ToString());
        Assert.True(schemas.TryGetProperty("FindingSeverity", out var severityEnum));
        Assert.True(severityEnum.TryGetProperty("enum", out _));
    }

    // ---- B1 -------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task AVerdictSurvivesAScanOfTheSameCommit_AndOnlyAScanOfAnotherCommitClearsIt()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;
        var withVerdict = Finding("CVE-A", new ReachabilityInput("reachable", "symbol", ["Vuln.Do"], ["Main -> Vuln.Do"], "called"));

        var first = await UploadAsync(h, Scan("persist-app", "main", Sha('1'), now.AddMinutes(-40), "main", withVerdict));
        var stored = (await FindingsAsync(h, first.ProjectId)).Single().Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, Sha('1')), (stored.Status, stored.SourceRevision));
        Assert.NotNull(stored.AnalyzedAt);

        // The post-merge scan of the same commit has no verdict (reachability runs apart): it must not wipe it.
        await UploadAsync(h, Scan("persist-app", "main", Sha('1'), now.AddMinutes(-30), null, Finding("CVE-A")));
        var kept = (await FindingsAsync(h, first.ProjectId)).Single().Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, Sha('1'), "called"), (kept.Status, kept.SourceRevision, kept.Reason));
        Assert.Equal(["Main -> Vuln.Do"], kept.Evidence);
        Assert.Equal(stored.AnalyzedAt, kept.AnalyzedAt);

        // A feature branch on another commit changes nothing either.
        await UploadAsync(h, Scan("persist-app", "feature/x", Sha('2'), now.AddMinutes(-20), null, Finding("CVE-A")));
        Assert.Equal(ReachabilityStatus.Reachable, (await FindingsAsync(h, first.ProjectId)).Single().Reachability!.Status);

        // A new commit on the baseline without a verdict: the old one no longer describes the code.
        await UploadAsync(h, Scan("persist-app", "main", Sha('3'), now.AddMinutes(-10), null, Finding("CVE-A")));
        Assert.Null((await FindingsAsync(h, first.ProjectId)).Single().Reachability);

        // A verdict brought by a scan replaces whatever was there, and records its own commit.
        await UploadAsync(h, Scan("persist-app", "main", Sha('4'), now.AddMinutes(-5), null,
            Finding("CVE-A", new ReachabilityInput("unreachable"))));
        var replaced = (await FindingsAsync(h, first.ProjectId)).Single().Reachability!;
        Assert.Equal((ReachabilityStatus.Unreachable, Sha('4')), (replaced.Status, replaced.SourceRevision));
    }

    [Fact]
    public async Task PostReachability_DoesNotInventResolutionTimesForLegacyFindings()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;
        var scan = await UploadAsync(h, Scan("legacy-sla", "main", Sha('a'), now.AddDays(-4), "main",
            Finding("CVE-LEGACY"), Finding("CVE-FIXED"), Finding("CVE-LIVE")));
        await UploadAsync(h, Scan("legacy-sla", "main", Sha('b'), now.AddDays(-2), "main", Finding("CVE-LIVE")));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        // Recreate a pre-checkpoint resolution in this test's disposable schema.
        var legacy = await db.Findings.SingleAsync(f => f.ExternalId == "CVE-LEGACY");
        Assert.Equal(FindingStatus.Resolved, legacy.Status);
        await db.Set<SlaCheckpoint>().Where(c => c.FindingId == legacy.Id).ExecuteDeleteAsync();
        var metrics = $"/api/v1/sla/metrics?projectId={scan.ProjectId}";
        var before = (await h.Admin.GetFromJsonAsync<SlaReport>(metrics, Json))!;
        Assert.Equal(1, before.Summary.ResolvedCount);

        var upload = await PostReachabilityAsync(h, "legacy-sla",
            new[] { Verdict("CVE-LEGACY", Sha('b')), Verdict("CVE-FIXED", Sha('b')), Verdict("CVE-LIVE", Sha('b')) });
        upload.EnsureSuccessStatusCode();
        var after = (await h.Admin.GetFromJsonAsync<SlaReport>(metrics, Json))!;
        Assert.Equal(before.Summary.ResolvedCount, after.Summary.ResolvedCount);
        Assert.Equal(before.Summary.MttrHours, after.Summary.MttrHours);
        Assert.False(await db.Set<SlaCheckpoint>().AnyAsync(c => c.FindingId == legacy.Id));
        Assert.Equal("CVE-FIXED", Assert.Single(after.Items).Advisory);
    }

    [Fact]
    public async Task PostReachability_UpdatesOpenDeadlines_AndKeepsKevEnforced()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;
        var scan = await UploadAsync(h, Scan("async-sla", "main", Sha('a'), now.AddDays(-50), "main",
            Finding("CVE-A"), Finding("CVE-KEV", kev: true)));
        const string policies = "/api/v1/sla-policies";
        var view = (await h.Admin.GetFromJsonAsync<SlaPolicyView>($"{policies}?projectId={scan.ProjectId}", Json))!;
        var edit = new SlaRuleEdit(SlaCondition.High, false, 1080, 80, UnreachableBehavior.Extend, 1440);
        (await h.Admin.PutAsJsonAsync(policies,
            new UpdateSlaPolicy(scan.ProjectId, null, view.Revision, [edit]), Json)).EnsureSuccessStatusCode();
        var before = (await FindingsAsync(h, scan.ProjectId)).ToDictionary(f => f.ExternalId);
        Assert.All(before.Values, f => Assert.Equal(SlaStatus.Breached, f.Sla!.Status));
        (await PostReachabilityAsync(h, "async-sla",
            new[] { Verdict("CVE-A", Sha('a'), "unreachable"), Verdict("CVE-KEV", Sha('a'), "unreachable") })).EnsureSuccessStatusCode();
        var after = (await FindingsAsync(h, scan.ProjectId)).ToDictionary(f => f.ExternalId);
        Assert.Equal(SlaStatus.AtRisk, after["CVE-A"].Sla!.Status);
        Assert.Equal(after["CVE-A"].FirstSeenAt.AddHours(1440), after["CVE-A"].SlaDueAt);
        Assert.Equal(before["CVE-KEV"].SlaDueAt, after["CVE-KEV"].SlaDueAt);
        Assert.Equal(SlaStatus.Breached, after["CVE-KEV"].Sla!.Status);
    }

    [Fact]
    public async Task PostReachability_StoresVerdictsWithoutTouchingTheInventory_AndASameCommitScanKeepsThem()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var now = DateTimeOffset.UtcNow;
        var scan = await UploadAsync(h, Scan("upload-app", "main", Sha('a'), now.AddMinutes(-30), "main",
            Finding("CVE-A"), Finding("CVE-B"), Finding("CVE-KEV", kev: true)));
        var before = await FindingsAsync(h, scan.ProjectId);
        Assert.All(before, f => Assert.Null(f.Reachability));
        var dependenciesBefore = await DependencyNamesAsync(h, scan.ProjectId);

        var response = await PostReachabilityAsync(h, "UPLOAD-APP",
            new[] { Verdict("CVE-A", Sha('a')), Verdict("CVE-KEV", Sha('a')[..12], "unreachable") });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = (await response.Content.ReadFromJsonAsync<ReachabilityUploadResponse>(Json))!;
        Assert.Equal((2, 2, 0, 0), (body.Received, body.Updated, body.Unmatched, body.Stale));
        Assert.Empty(body.Warnings);

        var after = (await FindingsAsync(h, scan.ProjectId)).ToDictionary(f => f.ExternalId);
        var a = after["CVE-A"].Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, ReachabilityLevel.Symbol, "called", Sha('a')), (a.Status, a.Level, a.Reason, a.SourceRevision));
        Assert.Equal(["Main -> Vuln.Do"], a.Evidence);
        Assert.Equal(["Vuln.Do"], a.Symbols);
        Assert.NotNull(a.AnalyzedAt);
        Assert.Null(after["CVE-B"].Reachability);
        // The verdict is information: an unreachable KEV finding stays open and keeps its flag.
        Assert.Equal((ReachabilityStatus.Unreachable, FindingStatus.Open, true),
            (after["CVE-KEV"].Reachability!.Status, after["CVE-KEV"].Status, after["CVE-KEV"].IsKev));
        Assert.All(before, f => Assert.Equal(f.LastSeenAt, after[f.ExternalId].LastSeenAt));
        Assert.Equal(dependenciesBefore, await DependencyNamesAsync(h, scan.ProjectId));

        // Sending it again changes nothing.
        var again = (await (await PostReachabilityAsync(h, "upload-app", new[] { Verdict("CVE-A", Sha('a')) }))
            .Content.ReadFromJsonAsync<ReachabilityUploadResponse>(Json))!;
        Assert.Equal(1, again.Updated);
        var repeated = (await FindingsAsync(h, scan.ProjectId)).Single(f => f.ExternalId == "CVE-A").Reachability!;
        Assert.Equal((a.Status, a.Level, a.Reason, a.SourceRevision), (repeated.Status, repeated.Level, repeated.Reason, repeated.SourceRevision));
        Assert.Equal(a.Evidence, repeated.Evidence);

        // The scan of the same commit that arrives afterwards keeps the verdicts, then a new commit clears them.
        await UploadAsync(h, Scan("upload-app", "main", Sha('a'), now.AddMinutes(-20), null, Finding("CVE-A"), Finding("CVE-B"), Finding("CVE-KEV", kev: true)));
        Assert.Equal(2, (await FindingsAsync(h, scan.ProjectId)).Count(f => f.Reachability is not null));
        await UploadAsync(h, Scan("upload-app", "main", Sha('b'), now.AddMinutes(-10), null, Finding("CVE-A"), Finding("CVE-B"), Finding("CVE-KEV", kev: true)));
        Assert.All(await FindingsAsync(h, scan.ProjectId), f => Assert.Null(f.Reachability));
    }

    [Fact]
    public async Task PostReachability_RefusesStaleVerdicts_ReportsUnmatchedOnes_AndRejectsBadInput()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var scan = await UploadAsync(h, Scan("guard-app", "main", Sha('a'), DateTimeOffset.UtcNow.AddMinutes(-5), "main", Finding("CVE-A")));

        var response = await PostReachabilityAsync(h, "guard-app", new[]
        {
            Verdict("CVE-A", Sha('f')),
            Verdict("CVE-NONE", Sha('a')),
            Verdict("CVE-A", Sha('a')) with { Version = "9.9.9" }
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = (await response.Content.ReadFromJsonAsync<ReachabilityUploadResponse>(Json))!;
        Assert.Equal((3, 0, 2, 1), (body.Received, body.Updated, body.Unmatched, body.Stale));
        Assert.Contains(body.Warnings, w => w.Contains("2 verdict(s) matched no finding") && w.Contains("CVE-NONE"));
        Assert.Contains(body.Warnings, w => w.Contains($"revision '{Sha('f')}'") && w.Contains($"'{Sha('a')}'"));
        Assert.Null((await FindingsAsync(h, scan.ProjectId)).Single().Reachability);

        // Bad input is a 400 that names the item, and nothing is stored.
        var bad = await PostReachabilityAsync(h, "guard-app", new[]
        {
            Verdict("CVE-A", Sha('a'), "maybe"),
            Verdict("CVE-A", ""),
            Verdict("CVE-A", Sha('a')) with { Level = "deep", ExternalId = " " }
        });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var errors = JsonDocument.Parse(await bad.Content.ReadAsStringAsync()).RootElement.GetProperty("errors");
        Assert.True(errors.TryGetProperty("Items[0].Status", out _));
        Assert.True(errors.TryGetProperty("Items[1].SourceRevision", out _));
        Assert.True(errors.TryGetProperty("Items[2].Level", out _));
        Assert.True(errors.TryGetProperty("Items[2].ExternalId", out _));
        Assert.Null((await FindingsAsync(h, scan.ProjectId)).Single().Reachability);

        // Two verdicts for one finding on different revisions are one analysis too many.
        var twoRevisions = await PostReachabilityAsync(h, "guard-app", new[] { Verdict("CVE-A", Sha('a')), Verdict("CVE-A", Sha('b')) });
        Assert.Equal(HttpStatusCode.BadRequest, twoRevisions.StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, (await PostReachabilityAsync(h, "guard-app", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostReachabilityAsync(h, "guard-app", Array.Empty<ReachabilityUploadItem>())).StatusCode);
    }

    [Fact]
    public async Task PostReachability_UsesPipelineAuth_ScopedKeys_AndNeverCreatesAProject()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var one = await UploadAsync(h, Scan("scope-one", "main", Sha('a'), DateTimeOffset.UtcNow.AddMinutes(-5), "main", Finding("CVE-A")));
        await UploadAsync(h, Scan("scope-two", "main", Sha('a'), DateTimeOffset.UtcNow.AddMinutes(-5), "main", Finding("CVE-A")));
        var items = new[] { Verdict("CVE-A", Sha('a')) };

        Assert.Equal(HttpStatusCode.Unauthorized, (await PostReachabilityAsync(h, "scope-one", items, withKey: false)).StatusCode);

        // A user role is not a pipeline.
        using (var dev = new HttpRequestMessage(HttpMethod.Post, "/api/v1/projects/scope-one/reachability") { Content = JsonContent.Create(items, options: Json) })
        {
            dev.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
            Assert.Equal(HttpStatusCode.Unauthorized, (await h.App.CreateClient().SendAsync(dev)).StatusCode);
        }

        var scoped = ApiKeyHasher.Generate();
        await AddKeyAsync(h.App, scoped, one.ProjectId);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostReachabilityAsync(h, "scope-two", items, scoped.RawKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostReachabilityAsync(h, "no-such-project", items, scoped.RawKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostReachabilityAsync(h, "scope-one", items, scoped.RawKey)).StatusCode);

        Assert.Equal(HttpStatusCode.NotFound, (await PostReachabilityAsync(h, "no-such-project", items)).StatusCode);
        await using var scope = app.Services.CreateAsyncScope();
        Assert.False(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Projects.AnyAsync(p => p.Slug == "no-such-project"));
    }
}
