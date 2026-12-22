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

public sealed class ProjectComponentEndpointsTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "comp_api_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-comp-api-");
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
            client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"comp-{role.ToLowerInvariant()}@test.example");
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
            Name = "comp-api-key",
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

    [Fact]
    public async Task ComponentGroups_CountASharedFindingOnce()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var anon = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        ScanPackageComponentInput Uses(string path) => new(path, IsTransitive: false, IsDev: false);
        var scan = await PostScanAsync(anon, apiKey, new CreateScanRequest(
            ProjectSlug: "group-proj", ProjectName: "Group Project", CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
            Branch: "main", CommitSha: "1111111111111111111111111111111111111111", ScannedAt: DateTimeOffset.UtcNow, ScanRoot: "",
            Components:
            [
                new ScanComponentInput("a/A.csproj", "dotnet-project", "nuget", "A", ["App.sln", "All.sln"], null, "production", "default"),
                new ScanComponentInput("b/B.csproj", "dotnet-project", "nuget", "B", ["App.sln"], null, "production", "default"),
                new ScanComponentInput("web/x/package.json", "npm-package", "npm", "x", [], "web/package.json", "production", "default"),
                new ScanComponentInput("web/y/package.json", "npm-package", "npm", "y", [], "web/package.json", "production", "default"),
                new ScanComponentInput("lone/package.json", "npm-package", "npm", "lone", [], null, "production", "default")
            ],
            Packages:
            [
                new ScanPackageInput("nuget", "Shared", "1.0.0", false, Components: [Uses("a/A.csproj"), Uses("b/B.csproj")]),
                new ScanPackageInput("nuget", "OnlyB", "1.0.0", false, Components: [Uses("b/B.csproj")]),
                new ScanPackageInput("npm", "shared-js", "1.0.0", false, Components: [Uses("web/x/package.json"), Uses("web/y/package.json")])
            ],
            Findings:
            [
                new ScanFindingInput("nuget", "Shared", "1.0.0", FindingType.Vulnerability, "CVE-SHARED", FindingSeverity.High),
                new ScanFindingInput("nuget", "OnlyB", "1.0.0", FindingType.Vulnerability, "CVE-B", FindingSeverity.Low),
                new ScanFindingInput("npm", "shared-js", "1.0.0", FindingType.Vulnerability, "CVE-JS", FindingSeverity.High)
            ]));

        async Task<string[]> Groups(string query = "") =>
            (await dev.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{scan.ProjectId}/components{query}")).GetProperty("groups").EnumerateArray()
                .Select(g => $"{g.GetProperty("path").GetString()}|{g.GetProperty("componentCount").GetInt32()}|{g.GetProperty("openFindingCount").GetInt32()}").ToArray();

        // An empty path holds the components that belong to no solution and no workspace.
        Assert.Equal(["|1|0", "All.sln|1|1", "App.sln|2|2", "web/package.json|2|1"], await Groups());
        Assert.Equal(["All.sln|1|1", "App.sln|2|2"], await Groups("?solution=App.sln"));
        Assert.Empty(await Groups("?status=removed"));
    }

    [Fact]
    public async Task ComponentsApi_Classification_SlaExclusion_Metrics_HealthScore_AndFilters_MeetComp02Criteria()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var anon = Client(app, null);
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var admin = Client(app, AuthRoles.Admin);

        var t0 = DateTimeOffset.UtcNow.AddDays(-10);
        var t1 = DateTimeOffset.UtcNow.AddDays(-5);

        // Seed project with:
        // - ProdApi (Production, in App.sln)
        // - UnitTests (Test, in App.sln)
        // - ToolsApp (DevOnly, no solution)
        // Findings:
        // - CVE-SHARED (High): used by ProdApi + UnitTests => Production (mixed)
        // - CVE-TEST-KEV (Critical, KEV): used ONLY by UnitTests => NonProduction (Excluded from SLA even though KEV!)
        // - CVE-UNLINKED (Medium): package has no component link => Production (rule 3.3.3)
        var scan = await PostScanAsync(anon, apiKey, new CreateScanRequest(
            ProjectSlug: "comp-api-proj",
            ProjectName: "Comp API Project",
            CreateProject: true,
            DefaultBranch: "main",
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "1111111111111111111111111111111111111111",
            ScannedAt: t0,
            ScanRoot: "",
            Components:
            [
                new ScanComponentInput("src/ProdApi/ProdApi.csproj", "dotnet-project", "nuget", "ProdApi", ["App.sln"], null, "production", "default"),
                new ScanComponentInput("tests/UnitTests/UnitTests.csproj", "dotnet-project", "nuget", "UnitTests", ["App.sln"], null, "test", "msbuild IsTestProject"),
                new ScanComponentInput("tools/ToolsApp/package.json", "npm-package", "npm", "tools-app", [], null, "dev-only", "dev-only path pattern")
            ],
            Packages:
            [
                new ScanPackageInput("nuget", "Shared.Pkg", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("src/ProdApi/ProdApi.csproj", IsTransitive: false, IsDev: false),
                    new ScanPackageComponentInput("tests/UnitTests/UnitTests.csproj", IsTransitive: true, IsDev: false)
                ]),
                new ScanPackageInput("nuget", "TestOnly.KevPkg", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("tests/UnitTests/UnitTests.csproj", IsTransitive: false, IsDev: false)
                ]),
                new ScanPackageInput("npm", "unlinked-pkg", "1.0.0", false)
            ],
            Findings:
            [
                new ScanFindingInput("nuget", "Shared.Pkg", "1.0.0", FindingType.Vulnerability, "CVE-SHARED", FindingSeverity.High),
                new ScanFindingInput("nuget", "TestOnly.KevPkg", "1.0.0", FindingType.Vulnerability, "CVE-TEST-KEV", FindingSeverity.Critical, IsKev: true),
                new ScanFindingInput("npm", "unlinked-pkg", "1.0.0", FindingType.Vulnerability, "CVE-UNLINKED", FindingSeverity.Medium)
            ]));

        var projectId = scan.ProjectId;

        // Criterion #12: GET /components auth, counts (shared counted in each), filters (status, classification, solution).
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync($"/api/v1/projects/{projectId}/components")).StatusCode);
        var listResp = await dev.GetFromJsonAsync<ProjectComponentListResponse>($"/api/v1/projects/{projectId}/components", JsonOptions);
        Assert.Equal(3, listResp!.Items.Count);
        Assert.Single(listResp.Solutions);
        Assert.Equal("App.sln", listResp.Solutions[0].Path);
        Assert.Equal(2, listResp.Solutions[0].ComponentCount);

        var prodComp = listResp.Items.Single(c => c.Name == "ProdApi");
        var testComp = listResp.Items.Single(c => c.Name == "UnitTests");
        var devComp = listResp.Items.Single(c => c.Name == "tools-app");
        Assert.Equal(1, prodComp.OpenFindings.High);
        Assert.Equal(1, testComp.OpenFindings.High); // shared finding counted in each!
        Assert.Equal(1, testComp.OpenFindings.Critical);
        Assert.Equal(1, testComp.OpenFindings.Kev);

        var noSol = await dev.GetFromJsonAsync<ProjectComponentListResponse>($"/api/v1/projects/{projectId}/components?solution=-", JsonOptions);
        Assert.Single(noSol!.Items);
        Assert.Equal("tools-app", noSol.Items[0].Name);

        var onlyTest = await dev.GetFromJsonAsync<ProjectComponentListResponse>($"/api/v1/projects/{projectId}/components?classification=Test", JsonOptions);
        Assert.Single(onlyTest!.Items);
        Assert.Equal("UnitTests", onlyTest.Items[0].Name);

        // Criterion #15 & #17: KEV finding in Test-only component is Excluded from SLA, metrics, MTTR, and SlaAlerts; mixed & unlinked are Production.
        var projFindings = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?pageSize=20", JsonOptions);
        var sharedF = projFindings!.Items.Single(f => f.ExternalId == "CVE-SHARED");
        var testKevF = projFindings.Items.Single(f => f.ExternalId == "CVE-TEST-KEV");
        var unlinkedF = projFindings.Items.Single(f => f.ExternalId == "CVE-UNLINKED");

        Assert.False(sharedF.IsNonProduction);
        Assert.Equal(2, sharedF.ComponentCount);
        Assert.False(unlinkedF.IsNonProduction);
        Assert.Equal(0, unlinkedF.ComponentCount);

        Assert.True(testKevF.IsNonProduction);
        Assert.Equal(1, testKevF.ComponentCount);
        Assert.Equal(SlaStatus.Excluded, testKevF.Sla!.Status);
        Assert.Null(testKevF.Sla.DueAt);

        // Uncapped finding components endpoint (#19).
        var findingComps = await dev.GetFromJsonAsync<List<FindingComponentDetailRef>>(
            $"/api/v1/projects/{projectId}/findings/{sharedF.Id}/components", JsonOptions);
        Assert.Equal(2, findingComps!.Count);
        Assert.True(findingComps[0].IsDirect); // direct first
        Assert.Equal(["App.sln"], findingComps[0].SolutionPaths);

        // SlaMetrics excludes CVE-TEST-KEV and reports excludedNonProduction == 1 (#15).
        var slaReport = await dev.GetFromJsonAsync<SlaReport>($"/api/v1/sla/metrics?projectId={projectId}&range=30d", JsonOptions);
        Assert.Equal(1, slaReport!.ExcludedNonProduction);
        Assert.Equal(0, slaReport.Summary.Breached); // CVE-TEST-KEV is 10d old (>72h KEV window) but excluded!

        // SlaAlerts records nothing for the excluded KEV finding after its would-be deadline (#15).
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var enqueued = await SlaAlerts.EnqueueAsync(db, DateTimeOffset.UtcNow, CancellationToken.None);
            Assert.Equal(0, enqueued);
        }

        // Criterion #18: Dashboard health score & project badge skip excluded KEV finding while lists still show it.
        var dashBefore = await dev.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", JsonOptions);
        Assert.Equal(0, dashBefore!.KevOpenCount);
        Assert.Equal(2, dashBefore.OpenFindings.Total); // only CVE-SHARED + CVE-UNLINKED

        var badgeEnabled = await admin.PutAsync($"/api/v1/projects/{projectId}/badges", null);
        var badgeCfg = await badgeEnabled.Content.ReadFromJsonAsync<BadgeSettingsResponse>(JsonOptions);
        var badgeSvgBefore = await anon.GetStringAsync($"/api/v1/badges/comp-api-proj.svg?badge=findings&token={badgeCfg!.Token}");
        Assert.DoesNotContain("KEV", badgeSvgBefore, StringComparison.OrdinalIgnoreCase);

        // Criterion #19: Findings filters (componentId, solution, nonProduction, scope=test) + dependencies?componentId.
        var onlyNonProd = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?nonProduction=only", JsonOptions);
        Assert.Single(onlyNonProd!.Items);
        Assert.Equal("CVE-TEST-KEV", onlyNonProd.Items[0].ExternalId);

        var excludeNonProd = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?nonProduction=exclude", JsonOptions);
        Assert.Equal(2, excludeNonProd!.TotalCount);

        var byComp = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?componentId={prodComp.Id}", JsonOptions);
        Assert.Single(byComp!.Items);
        Assert.Equal("CVE-SHARED", byComp.Items[0].ExternalId);

        var bySolution = await dev.GetFromJsonAsync<PagedResponse<GlobalFindingListItem>>(
            $"/api/v1/findings?solution=App.sln&nonProduction=only", JsonOptions);
        Assert.Single(bySolution!.Items);
        Assert.Equal("CVE-TEST-KEV", bySolution.Items[0].ExternalId);
        Assert.True(bySolution.Items[0].IsNonProduction);
        Assert.Equal(1, bySolution.Items[0].ComponentCount);

        var byScopeTest = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?scope=test", JsonOptions);
        Assert.Single(byScopeTest!.Items);
        Assert.Equal("CVE-TEST-KEV", byScopeTest.Items[0].ExternalId);

        var depsByComp = await dev.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>(
            $"/api/v1/projects/{projectId}/dependencies?componentId={prodComp.Id}", JsonOptions);
        Assert.Single(depsByComp!.Items);
        Assert.Equal("Shared.Pkg", depsByComp.Items[0].Name);
        Assert.Equal(2, depsByComp.Items[0].ComponentCount);

        // Criterion #13: Classification endpoint RBAC, validation, Unattributed/foreign guard, idempotency, audit.
        Assert.Equal(HttpStatusCode.Forbidden,
            (await dev.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([prodComp.Id], ComponentClassification.Test, "dev cannot"))).StatusCode);

        // Missing reason -> 400.
        Assert.Equal(HttpStatusCode.BadRequest,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([prodComp.Id], ComponentClassification.Test, ""))).StatusCode);

        // Foreign ID -> 404 and nothing changed.
        Assert.Equal(HttpStatusCode.NotFound,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([prodComp.Id, Guid.NewGuid()], ComponentClassification.Test, "valid reason"))).StatusCode);

        // Auditor sets ProdApi -> Test with reason -> 200 + 1 audit row.
        var setTestResp = await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
            new SetComponentClassificationRequest([prodComp.Id], ComponentClassification.Test, "Actually a test harness"));
        Assert.Equal(HttpStatusCode.OK, setTestResp.StatusCode);
        var updatedComps = await setTestResp.Content.ReadFromJsonAsync<List<ProjectComponentItem>>(JsonOptions);
        Assert.Equal(ComponentClassification.Test, updatedComps![0].Effective);
        Assert.Equal(ComponentClassification.Test, updatedComps[0].Override);

        // Repeating same call is idempotent and writes NO second audit row.
        Assert.Equal(HttpStatusCode.OK,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([prodComp.Id], ComponentClassification.Test, "Actually a test harness"))).StatusCode);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audits = await db.AuditLogs.AsNoTracking()
                .Where(a => a.Action == "ProjectComponent.ClassificationChanged" && a.EntityId == prodComp.Id.ToString())
                .ToListAsync();
            Assert.Single(audits);
        }

        // Criterion #14: Rescan suggesting production keeps Override==Test & Effective==Test.
        await PostScanAsync(anon, apiKey, new CreateScanRequest(
            ProjectSlug: "comp-api-proj",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "2222222222222222222222222222222222222222",
            ScannedAt: t1,
            ScanRoot: "src/ProdApi",
            Components:
            [
                new ScanComponentInput("src/ProdApi/ProdApi.csproj", "dotnet-project", "nuget", "ProdApi", ["App.sln"], null, "production", "default")
            ],
            Packages:
            [
                new ScanPackageInput("nuget", "Shared.Pkg", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("src/ProdApi/ProdApi.csproj", IsTransitive: false, IsDev: false)
                ])
            ],
            Findings:
            [
                new ScanFindingInput("nuget", "Shared.Pkg", "1.0.0", FindingType.Vulnerability, "CVE-SHARED", FindingSeverity.High)
            ]));

        var afterRescan = await dev.GetFromJsonAsync<ProjectComponentListResponse>($"/api/v1/projects/{projectId}/components", JsonOptions);
        var prodAfterRescan = afterRescan!.Items.Single(c => c.Id == prodComp.Id);
        Assert.Equal(ComponentClassification.Test, prodAfterRescan.Override);
        Assert.Equal(ComponentClassification.Test, prodAfterRescan.Effective);

        // Criterion #16: Reclassifying UnitTests -> Production starts a fresh SLA clock at the reclassification time (not FirstSeenAt t0!).
        var beforeReclass = DateTimeOffset.UtcNow.AddSeconds(-2);
        Assert.Equal(HttpStatusCode.OK,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([testComp.Id], ComponentClassification.Production, "Shipped in runtime"))).StatusCode);

        var afterReclassFindings = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings", JsonOptions);
        var kevNowCounted = afterReclassFindings!.Items.Single(f => f.ExternalId == "CVE-TEST-KEV");
        Assert.False(kevNowCounted.IsNonProduction);
        Assert.Equal(SlaStatus.OnTrack, kevNowCounted.Sla!.Status); // fresh 72h clock starting NOW, not breached from t0 (-10d)!
        Assert.True(kevNowCounted.Sla.DueAt > beforeReclass.AddHours(70));

        // Put UnitTests back to Test (clear override -> Suggested=Test) so we can test criterion #16a (SlaIncludesNonProduction).
        Assert.Equal(HttpStatusCode.OK,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}/components/classification",
                new SetComponentClassificationRequest([testComp.Id], null, null))).StatusCode);

        // Criterion #16a: PUT /api/v1/projects/{id} with slaIncludesNonProduction: true (Admin only; Auditor -> 403).
        var updateBase = new UpdateProjectRequest("Comp API Project", "main", CriticalityTier: ProjectCriticalityTier.Tier2, SlaIncludesNonProduction: true);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await auditor.PutAsJsonAsync($"/api/v1/projects/{projectId}", updateBase)).StatusCode);

        var enableSettingResp = await admin.PutAsJsonAsync($"/api/v1/projects/{projectId}", updateBase);
        Assert.Equal(HttpStatusCode.OK, enableSettingResp.StatusCode);
        var detailEnabled = await enableSettingResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
        Assert.True(detailEnabled!.SlaIncludesNonProduction);

        // Omitting SlaIncludesNonProduction leaves it true.
        var omitResp = await admin.PutAsJsonAsync($"/api/v1/projects/{projectId}",
            new UpdateProjectRequest("Comp API Project", "main", CriticalityTier: ProjectCriticalityTier.Tier2));
        Assert.True((await omitResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions))!.SlaIncludesNonProduction);

        // Now CVE-TEST-KEV counts toward SLA (OnTrack with fresh clock), metrics (excludedNonProduction==0), and dashboard/badge health!
        var slaWithSettingOn = await dev.GetFromJsonAsync<SlaReport>($"/api/v1/sla/metrics?projectId={projectId}&range=30d", JsonOptions);
        Assert.Equal(0, slaWithSettingOn!.ExcludedNonProduction);
        var dashWithSettingOn = await dev.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", JsonOptions);
        Assert.Equal(1, dashWithSettingOn!.KevOpenCount);
        Assert.True(dashWithSettingOn.HealthScore < dashBefore.HealthScore);

        // Audit row recorded from/to values.
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var projAudit = await db.AuditLogs.AsNoTracking()
                .Where(a => a.Action == "Project.Updated" && a.EntityId == projectId.ToString())
                .OrderByDescending(a => a.Timestamp)
                .ToListAsync();
            Assert.Contains(projAudit, a =>
            {
                using var doc = JsonDocument.Parse(a.DetailsJson);
                return doc.RootElement.TryGetProperty("SlaIncludesNonProduction", out var prop)
                    && prop.ValueKind == JsonValueKind.Object
                    && prop.GetProperty("From").GetBoolean() == false
                    && prop.GetProperty("To").GetBoolean() == true;
            });
        }

        // Turning SlaIncludesNonProduction back off makes CVE-TEST-KEV Excluded again.
        Assert.Equal(HttpStatusCode.OK,
            (await admin.PutAsJsonAsync($"/api/v1/projects/{projectId}",
                new UpdateProjectRequest("Comp API Project", "main", CriticalityTier: ProjectCriticalityTier.Tier2, SlaIncludesNonProduction: false))).StatusCode);
        var afterOff = await dev.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings", JsonOptions);
        Assert.Equal(SlaStatus.Excluded, afterOff!.Items.Single(f => f.ExternalId == "CVE-TEST-KEV").Sla!.Status);
    }
}
