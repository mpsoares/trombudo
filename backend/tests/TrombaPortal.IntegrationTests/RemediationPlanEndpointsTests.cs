using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Endpoints;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class RemediationPlanEndpointsTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "remplan_" + Guid.NewGuid().ToString("N");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
        {
            SearchPath = schema,
            Pooling = false
        }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start() =>
        root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
        });

    private static HttpClient Client(WebApplicationFactory<Program> app, string role, string user = "tester@example.com")
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, user);
        return client;
    }

    [Fact]
    public async Task ProjectAndGlobalRemediationPlans_RankFilterPaginateAndEnforceRbac()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

        var now = DateTimeOffset.UtcNow;
        var group = new ProjectGroup { Id = Guid.NewGuid(), Slug = "core", Name = "Core Platform", CreatedAt = now };
        var projA = new Project
        {
            Id = Guid.NewGuid(), Slug = "web-app", Name = "Web App", DefaultBranch = "main",
            GroupId = group.Id, OwnerTeam = "Frontend", CriticalityTier = ProjectCriticalityTier.Tier1,
            LastScanAt = now, CreatedAt = now
        };
        var projB = new Project
        {
            Id = Guid.NewGuid(), Slug = "billing-api", Name = "Billing API", DefaultBranch = "main",
            OwnerTeam = "Billing", CriticalityTier = ProjectCriticalityTier.Tier2,
            LastScanAt = now, CreatedAt = now
        };
        var scanA = new Scan { Id = Guid.NewGuid(), ProjectId = projA.Id, Branch = "main", CommitSha = "aaaa111", Source = ScanSource.CI, ScannedAt = now };
        var scanB = new Scan { Id = Guid.NewGuid(), ProjectId = projB.Id, Branch = "main", CommitSha = "bbbb222", Source = ScanSource.CI, ScannedAt = now };
        projA.BaselineScanId = scanA.Id;
        projB.BaselineScanId = scanB.Id;

        var pkgVite = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "vite", Version = "5.1.5", License = "MIT" };
        var pkgJson = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Newtonsoft.Json", Version = "13.0.1", License = "MIT" };

        var compWeb = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = projA.Id, Path = "apps/web/package.json", Kind = ComponentKind.NpmPackage,
            Ecosystem = "npm", Name = "web", SuggestedClassification = ComponentClassification.Production,
            EffectiveClassification = ComponentClassification.Production, Status = ComponentStatus.Active,
            FirstSeenAt = now, LastSeenAt = now
        };
        var compTest = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = projA.Id, Path = "tests/Api.Tests/Api.Tests.csproj", Kind = ComponentKind.DotnetProject,
            Ecosystem = "nuget", Name = "Api.Tests", SuggestedClassification = ComponentClassification.Test,
            EffectiveClassification = ComponentClassification.Test, Status = ComponentStatus.Active,
            FirstSeenAt = now, LastSeenAt = now
        };

        var findingVite = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = projA.Id, PackageId = pkgVite.Id, Type = FindingType.Vulnerability,
            ExternalId = "CVE-2026-140097", Aliases = ["GHSA-p4f5-76q4-ffq7"],
            Severity = FindingSeverity.Critical, SeveritySource = FindingSeveritySource.Advisory,
            Summary = "Vite dev server RCE", CvssScore = 9.1m, FixedVersion = "6.4.6", EpssScore = 0.76m,
            IsKev = true, Status = FindingStatus.Open, Reachability = ReachabilityStatus.Reachable,
            FirstSeenAt = now.AddDays(-3), LastSeenAt = now
        };
        var findingJson = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = projA.Id, PackageId = pkgJson.Id, Type = FindingType.Vulnerability,
            ExternalId = "CVE-2024-21907", Severity = FindingSeverity.High, SeveritySource = FindingSeveritySource.Nvd,
            Summary = "Improper handling of exceptional conditions", CvssScore = 7.5m, FixedVersion = "13.0.3",
            IsKev = false, Status = FindingStatus.Open, Reachability = ReachabilityStatus.Unknown,
            FirstSeenAt = now.AddDays(-1), LastSeenAt = now
        };
        var findingViteB = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = projB.Id, PackageId = pkgVite.Id, Type = FindingType.Vulnerability,
            ExternalId = "CVE-2026-140097", Aliases = ["GHSA-p4f5-76q4-ffq7"],
            Severity = FindingSeverity.Critical, SeveritySource = FindingSeveritySource.Advisory,
            Summary = "Vite dev server RCE", CvssScore = 9.1m, FixedVersion = "6.4.6", EpssScore = 0.76m,
            IsKev = true, Status = FindingStatus.Open, FirstSeenAt = now.AddDays(-2), LastSeenAt = now
        };

        db.AddRange(
            group, projA, projB, scanA, scanB, pkgVite, pkgJson, compWeb, compTest,
            new ProjectDependency
            {
                ProjectId = projA.Id, PackageId = pkgVite.Id, IsTransitive = true, LastSeenScanId = scanA.Id,
                DependencyPath = ["apps/web/package.json", "builder@1.0.0", "vite@5.1.5"]
            },
            new ProjectDependency
            {
                ProjectId = projA.Id, PackageId = pkgJson.Id, IsTransitive = false, IsTestProject = true, LastSeenScanId = scanA.Id
            },
            new ProjectDependency
            {
                ProjectId = projB.Id, PackageId = pkgVite.Id, IsTransitive = false, LastSeenScanId = scanB.Id
            },
            new ComponentDependency
            {
                ComponentId = compWeb.Id, PackageId = pkgVite.Id, IsTransitive = true, LastSeenScanId = scanA.Id,
                DependencyPath = ["apps/web/package.json", "builder@1.0.0", "vite@5.1.5"]
            },
            new ComponentDependency
            {
                ComponentId = compTest.Id, PackageId = pkgJson.Id, IsTransitive = false, LastSeenScanId = scanA.Id
            },
            findingVite, findingJson, findingViteB,
            new FindingComponent { FindingId = findingVite.Id, ComponentId = compWeb.Id, IsDirect = false },
            new FindingComponent { FindingId = findingJson.Id, ComponentId = compTest.Id, IsDirect = true }
        );
        await db.SaveChangesAsync();

        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.AppSecAuditor);

        // 1. Unknown project returns 404 ProblemDetails.
        var notFound = await dev.GetAsync($"/api/v1/projects/{Guid.NewGuid()}/remediation-plan");
        Assert.Equal(HttpStatusCode.NotFound, notFound.StatusCode);

        // 2. Invalid query param returns 400.
        var badReq = await dev.GetAsync($"/api/v1/projects/{projA.Id}/remediation-plan?upgradeType=Bogus");
        Assert.Equal(HttpStatusCode.BadRequest, badReq.StatusCode);

        // 3. Single-project plan for Dev returns ranked packages, facets, NVD notice, paths, and links.
        var projPlan = await dev.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{projA.Id}/remediation-plan");
        Assert.NotNull(projPlan);
        Assert.Equal(2, projPlan!.TotalPackages);
        Assert.True(projPlan.HasNvdRatings);
        Assert.NotNull(projPlan.NvdNotice);
        Assert.Equal(2, projPlan.Facets.Components.Count);
        Assert.Equal("vite", projPlan.Items[0].PackageName);
        Assert.Equal("P0", projPlan.Items[0].Priority);
        Assert.Equal("MajorUpgrade", projPlan.Items[0].UpgradeType);
        Assert.Equal(["apps/web/package.json", "builder@1.0.0", "vite@5.1.5"], Assert.Single(projPlan.Items[0].DependencyPaths));
        Assert.Contains(projPlan.Items[0].Advisories[0].Links, l => l.Url == "https://github.com/advisories/GHSA-p4f5-76q4-ffq7");
        Assert.Equal("Newtonsoft.Json", projPlan.Items[1].PackageName);
        Assert.Equal("QuickWin", projPlan.Items[1].UpgradeType);

        // 4. Component & upgrade filters narrow accurately.
        var byComp = await dev.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{projA.Id}/remediation-plan?componentId={compTest.Id}");
        Assert.Single(byComp!.Items);
        Assert.Equal("Newtonsoft.Json", byComp.Items[0].PackageName);

        var quickWins = await dev.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{projA.Id}/remediation-plan?upgradeType=QuickWin");
        Assert.Single(quickWins!.Items);
        Assert.Equal("Newtonsoft.Json", quickWins.Items[0].PackageName);

        // 5. Pagination works cleanly.
        var page2 = await dev.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{projA.Id}/remediation-plan?page=2&pageSize=1");
        Assert.Equal(2, page2!.TotalPackages);
        Assert.Single(page2.Items);
        Assert.Equal("Newtonsoft.Json", page2.Items[0].PackageName);

        // 6. Global endpoint returns 403 for Dev and 200 for AppSecAuditor with cross-project rollup.
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync("/api/v1/remediation-plan")).StatusCode);
        var globalPlan = await auditor.GetFromJsonAsync<RemediationPlanResponse>("/api/v1/remediation-plan");
        Assert.Equal(2, globalPlan!.TotalPackages);
        var rolledVite = globalPlan.Items.Single(i => i.PackageName == "vite");
        Assert.Equal(["billing-api", "web-app"], rolledVite.ProjectSlugs);
        Assert.Equal(2, rolledVite.Advisories.Count);

        var groupOnly = await auditor.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/remediation-plan?groupId={group.Id}");
        var groupVite = groupOnly!.Items.Single(i => i.PackageName == "vite");
        Assert.Equal(["web-app"], groupVite.ProjectSlugs);
    }
}
