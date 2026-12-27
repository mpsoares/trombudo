using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class MonorepoComponentIngestionTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "comp_ing_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-comp-test-");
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
        keysSafeDelete(_keys);
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private static void keysSafeDelete(DirectoryInfo dir)
    {
        if (dir.Exists) dir.Delete(true);
    }

    private WebApplicationFactory<Program> Start(IVulnerabilityFeedClient? fakeFeed = null)
    {
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
            builder.UseSetting("BackgroundJobs:PackageHealthSync:Enabled", "false");
            if (fakeFeed is not null)
            {
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<IVulnerabilityFeedClient>();
                    services.AddSingleton(fakeFeed);
                });
            }
        });
    }

    private static async Task<string> CreateGlobalApiKeyAsync(WebApplicationFactory<Program> app)
    {
        var key = ApiKeyHasher.Generate();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "comp-test-key",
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUploadWithoutASeverity_KeepsTheStoredOneAndItsDeadline(bool withComponents)
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var minute = 0;

        async Task<(FindingSeverity Severity, FindingSeveritySource? Source, DateTimeOffset? DueAt)> UploadAsync(FindingSeverity severity)
        {
            var package = new ScanPackageInput("npm", "unrated-lib", "1.0.0");
            var scan = await PostScanAsync(client, apiKey, new CreateScanRequest(
                ProjectSlug: "unrated", ProjectName: "Unrated", CreateProject: true, DefaultBranch: "main", RepositoryUrl: null, Branch: "main",
                CommitSha: new string('a', 40), ScannedAt: DateTimeOffset.UtcNow.AddHours(-1).AddMinutes(++minute),
                ScanRoot: withComponents ? "" : null,
                Components: withComponents ? [new ScanComponentInput("package.json", "npm-package", "npm", "app", [], null, "production", "default")] : null,
                Packages: [withComponents ? package with { Components = [new ScanPackageComponentInput("package.json")] } : package],
                Findings: [new ScanFindingInput("npm", "unrated-lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-1002", severity),
                    new ScanFindingInput("npm", "unrated-lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-1003", FindingSeverity.Unknown)]));
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Null((await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == scan.ProjectId && f.ExternalId == "CVE-2026-1003")).SeveritySource);
            var finding = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == scan.ProjectId && f.ExternalId == "CVE-2026-1002");
            var checkpoint = await db.Set<SlaCheckpoint>().AsNoTracking().Where(c => c.FindingId == finding.Id).OrderByDescending(c => c.At).ThenByDescending(c => c.Id).FirstAsync();
            return (finding.Severity, finding.SeveritySource, checkpoint.Clock.DueAt);
        }

        var rated = await UploadAsync(FindingSeverity.High);
        Assert.Equal(FindingSeveritySource.Report, rated.Source);
        Assert.NotNull(rated.DueAt);

        Assert.Equal(rated, await UploadAsync(FindingSeverity.Unknown));
        Assert.Equal(FindingSeverity.Medium, (await UploadAsync(FindingSeverity.Medium)).Severity);
    }

    [Theory]
    [InlineData("no components")]
    [InlineData("components")]
    [InlineData("from before components")]
    public async Task AnUploadThatChangesAFinding_UpdatesItsSlaClock(string project)
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var withComponents = project == "components";
        var minute = 0;

        async Task<(int Count, SlaCheckpoint Latest)> UploadAsync(FindingSeverity? severity, bool isKev = false)
        {
            var package = new ScanPackageInput("npm", "clock-lib", "1.0.0");
            var scan = await PostScanAsync(client, apiKey, new CreateScanRequest(
                ProjectSlug: "clock", ProjectName: "Clock", CreateProject: true, DefaultBranch: "main", RepositoryUrl: null, Branch: "main",
                CommitSha: new string('a', 40), ScannedAt: DateTimeOffset.UtcNow.AddHours(-1).AddMinutes(++minute),
                ScanRoot: withComponents ? "" : null,
                Components: withComponents ? [new ScanComponentInput("package.json", "npm-package", "npm", "app", [], null, "production", "default")] : null,
                Packages: [withComponents ? package with { Components = [new ScanPackageComponentInput("package.json")] } : package],
                Findings: severity is { } s
                    ? [new ScanFindingInput("npm", "clock-lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-1004", s, IsKev: isKev)]
                    : []));
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            if (project == "from before components" && minute == 1)
            {
                // The migration gave these projects an Unattributed component.
                db.ProjectComponents.Add(new ProjectComponent
                {
                    Id = Guid.NewGuid(), ProjectId = scan.ProjectId, Path = string.Empty, Kind = ComponentKind.Unattributed,
                    Name = "Unattributed (before components)", Status = ComponentStatus.Active,
                    FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
                });
                await db.SaveChangesAsync();
            }

            var checkpoints = await db.Set<SlaCheckpoint>().AsNoTracking().Where(c => c.Finding.ProjectId == scan.ProjectId)
                .OrderBy(c => c.At).ThenBy(c => c.Id).ToListAsync();
            return (checkpoints.Count, checkpoints[^1]);
        }

        Assert.Null((await UploadAsync(FindingSeverity.Unknown)).Latest.Clock.DueAt);

        var high = (await UploadAsync(FindingSeverity.High)).Latest;
        Assert.Equal(FindingSeverity.High, high.Severity);
        Assert.NotNull(high.Clock.DueAt);

        var critical = (await UploadAsync(FindingSeverity.Critical)).Latest;
        Assert.Equal(FindingSeverity.Critical, critical.Severity);
        Assert.True(critical.Clock.DueAt < high.Clock.DueAt);

        var kev = await UploadAsync(FindingSeverity.Critical, isKev: true);
        Assert.True(kev.Latest.IsKev);
        Assert.Equal(kev.Count, (await UploadAsync(FindingSeverity.Critical, isKev: true)).Count);

        Assert.NotNull((await UploadAsync(null)).Latest.ResolvedAt);
        Assert.Null((await UploadAsync(FindingSeverity.Critical, isKev: true)).Latest.ResolvedAt);
    }

    [Fact]
    public async Task FullPartialLegacyReactivateIncompleteAndTolerantIngest_MeetComp01Criteria()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();

        var t0 = DateTimeOffset.UtcNow.AddMinutes(-30);
        var t1 = DateTimeOffset.UtcNow.AddMinutes(-20);
        var t2 = DateTimeOffset.UtcNow.AddMinutes(-15);
        var t3 = DateTimeOffset.UtcNow.AddMinutes(-10);
        var t4 = DateTimeOffset.UtcNow.AddMinutes(-5);
        var t5 = DateTimeOffset.UtcNow.AddMinutes(-2);

        // Seed an Unattributed project first via legacy scan, then verify full-coverage scan removes Unattributed (criteria #2, #3).
        var legacyInit = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: "Monorepo",
            CreateProject: true,
            DefaultBranch: "main",
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "0000000000000000000000000000000000000000",
            ScannedAt: t0,
            Packages: [new ScanPackageInput("npm", "shared-lib", "1.0.0", IsTransitive: true)],
            Findings: [new ScanFindingInput("npm", "shared-lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-1001", FindingSeverity.High)]));

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ProjectComponents.Add(new ProjectComponent
            {
                Id = Guid.NewGuid(),
                ProjectId = legacyInit.ProjectId,
                Path = string.Empty,
                Kind = ComponentKind.Unattributed,
                Name = "Unattributed (before components)",
                Status = ComponentStatus.Active,
                FirstSeenAt = t0,
                LastSeenAt = t0,
                LastBaselineScanId = legacyInit.ScanId,
                LastBaselineScanAt = t0
            });
            await db.SaveChangesAsync();
        }

        // Criterion #2 & #3: Full-coverage scan with A (.csproj in X.sln), B (frontend), C (test project).
        var fullScan = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "1111111111111111111111111111111111111111",
            ScannedAt: t1,
            ScanRoot: "",
            Components:
            [
                new ScanComponentInput("src/backend/Api.csproj", "dotnet-project", "nuget", "Api", ["X.sln"], null, "production", "default"),
                new ScanComponentInput("src/frontend/app/package.json", "npm-package", "npm", "app", [], "src/frontend/package.json", "production", "default"),
                new ScanComponentInput("src/frontend/e2e/package.json", "npm-package", "npm", "e2e", [], "src/frontend/package.json", "test", "test path pattern")
            ],
            Packages:
            [
                new ScanPackageInput("npm", "shared-lib", "1.0.0", IsTransitive: false, Components:
                [
                    new ScanPackageComponentInput("src/backend/Api.csproj", IsTransitive: false, IsDev: false),
                    new ScanPackageComponentInput("src/frontend/app/package.json", IsTransitive: true, IsDev: false)
                ]),
                new ScanPackageInput("npm", "fe-only", "2.0.0", IsTransitive: false, Components:
                [
                    new ScanPackageComponentInput("src/frontend/app/package.json", IsTransitive: false, IsDev: false)
                ]),
                new ScanPackageInput("npm", "e2e-only", "3.0.0", IsTransitive: false, Components:
                [
                    new ScanPackageComponentInput("src/frontend/e2e/package.json", IsTransitive: false, IsDev: true)
                ])
            ],
            Findings:
            [
                new ScanFindingInput("npm", "shared-lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-1001", FindingSeverity.High),
                new ScanFindingInput("npm", "fe-only", "2.0.0", FindingType.Vulnerability, "CVE-2026-1002", FindingSeverity.Medium),
                new ScanFindingInput("npm", "e2e-only", "3.0.0", FindingType.Vulnerability, "CVE-2026-1003", FindingSeverity.Low)
            ]));

        Assert.True(fullScan.DefaultBranchUpdated);
        Assert.NotNull(fullScan.Components);
        Assert.Equal(3, fullScan.Components!.Created);
        Assert.Equal(1, fullScan.Components.Removed); // Unattributed removed

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var comps = await db.ProjectComponents.Where(c => c.ProjectId == legacyInit.ProjectId).ToListAsync();
            Assert.Equal(ComponentStatus.Removed, comps.Single(c => c.Kind == ComponentKind.Unattributed).Status);
            Assert.Equal(["X.sln"], comps.Single(c => c.Path == "src/backend/Api.csproj").SolutionPaths);

            // Set an override on e2e so criterion #5 verifies reactivation keeps overrides intact.
            var e2eComp = comps.Single(c => c.Path == "src/frontend/e2e/package.json");
            e2eComp.ClassificationOverride = ComponentClassification.DevOnly;
            e2eComp.OverrideReason = "Verified dev-only";
            e2eComp.RecomputeEffectiveClassification();
            await db.SaveChangesAsync();

            // Criterion #3: shared-lib finding has 1 Findings row and 2 FindingComponents links with per-component IsDirect.
            var sharedFinding = await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2026-1001");
            Assert.Equal(FindingStatus.Open, sharedFinding.Status);
            Assert.False(sharedFinding.IsNonProduction);
            var sharedLinks = await db.FindingComponents.Include(fc => fc.Component)
                .Where(fc => fc.FindingId == sharedFinding.Id).ToListAsync();
            Assert.Equal(2, sharedLinks.Count);
            Assert.True(sharedLinks.Single(l => l.Component.Path == "src/backend/Api.csproj").IsDirect);
            Assert.False(sharedLinks.Single(l => l.Component.Path == "src/frontend/app/package.json").IsDirect);

            // e2e-only finding is non-production.
            var e2eFinding = await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2026-1003");
            Assert.True(e2eFinding.IsNonProduction);
        }

        // Criterion #4 & #5: Partial scan under src/frontend reporting ONLY app (drops fe-only & shared-lib from app; drops e2e component).
        var partialScan = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "2222222222222222222222222222222222222222",
            ScannedAt: t2,
            ScanRoot: "src/frontend",
            Components:
            [
                new ScanComponentInput("src/frontend/app/package.json", "npm-package", "npm", "app", [], "src/frontend/package.json", "production", "default")
            ],
            Packages:
            [
                new ScanPackageInput("npm", "fe-fresh", "1.0.0", IsTransitive: false, Components:
                [
                    new ScanPackageComponentInput("src/frontend/app/package.json", IsTransitive: false, IsDev: false)
                ])
            ],
            Findings: []));

        Assert.True(partialScan.DefaultBranchUpdated);
        Assert.Equal(1, partialScan.Components!.Removed); // e2e removed
        Assert.Equal(1, partialScan.Components.OutOfCoverage); // Api.csproj out of coverage

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            // fe-only finding resolved; shared-lib stays Open with 1 link (Api.csproj); e2e marked Removed.
            Assert.Equal(FindingStatus.Resolved, (await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2026-1002")).Status);
            var sharedFinding = await db.Findings.SingleAsync(f => f.ExternalId == "CVE-2026-1001");
            Assert.Equal(FindingStatus.Open, sharedFinding.Status);
            var remainingLink = Assert.Single(await db.FindingComponents.Include(fc => fc.Component)
                .Where(fc => fc.FindingId == sharedFinding.Id).ToListAsync());
            Assert.Equal("src/backend/Api.csproj", remainingLink.Component.Path);

            Assert.Equal(ComponentStatus.Removed,
                (await db.ProjectComponents.SingleAsync(c => c.Path == "src/frontend/e2e/package.json")).Status);

            // ProjectDependencies equals union of active components: shared-lib (from Api) + fe-fresh (from app).
            var depNames = await db.ProjectDependencies.Where(d => d.ProjectId == legacyInit.ProjectId)
                .Select(d => d.Package.Name).ToListAsync();
            Assert.Equal(2, depNames.Count);
            Assert.Contains("shared-lib", depNames);
            Assert.Contains("fe-fresh", depNames);
        }

        // Criterion #5: Reactivating e2e restores Active and keeps ClassificationOverride == DevOnly intact.
        var reactivateScan = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "3333333333333333333333333333333333333333",
            ScannedAt: t3,
            ScanRoot: "src/frontend",
            Components:
            [
                new ScanComponentInput("src/frontend/app/package.json", "npm-package", "npm", "app", [], null, "production", "default"),
                new ScanComponentInput("src/frontend/e2e/package.json", "npm-package", "npm", "e2e", [], null, "test", "test path pattern")
            ],
            Packages:
            [
                new ScanPackageInput("npm", "fe-fresh", "1.0.0", IsTransitive: false, Components:
                [
                    new ScanPackageComponentInput("src/frontend/app/package.json", IsTransitive: false, IsDev: false)
                ])
            ],
            Findings: [new ScanFindingInput("npm", "fe-fresh", "1.0.0", FindingType.Vulnerability, "CVE-2026-2001", FindingSeverity.Medium)]));

        Assert.Equal(1, reactivateScan.Components!.Reactivated);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var e2eComp = await db.ProjectComponents.SingleAsync(c => c.Path == "src/frontend/e2e/package.json");
            Assert.Equal(ComponentStatus.Active, e2eComp.Status);
            Assert.Equal(ComponentClassification.DevOnly, e2eComp.ClassificationOverride);
            Assert.Equal(ComponentClassification.DevOnly, e2eComp.EffectiveClassification);
        }

        // Criterion #6: Partial scan older than covered component's LastBaselineScanAt -> recorded, baseline unchanged, warning.
        var olderScan = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "old0000000000000000000000000000000000000",
            ScannedAt: t1,
            ScanRoot: "src/frontend",
            Components:
            [
                new ScanComponentInput("src/frontend/app/package.json", "npm-package", "npm", "app", [], null, "production", "default")
            ],
            Packages: [],
            Findings: []));
        Assert.False(olderScan.DefaultBranchUpdated);
        Assert.False(olderScan.Components!.BaselineMoved);
        Assert.Contains(olderScan.Warnings!, w => w.Contains("older than the current baseline", StringComparison.OrdinalIgnoreCase));

        // Criterion #7: Legacy scan on component-tracked project -> 201, DefaultBranchUpdated=false, exact rule 3.4.8 warning.
        var legacyBlocked = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "4444444444444444444444444444444444444444",
            ScannedAt: t4,
            Packages: [],
            Findings: []));
        Assert.False(legacyBlocked.DefaultBranchUpdated);
        Assert.Null(legacyBlocked.Components);
        Assert.Contains(legacyBlocked.Warnings!, w => w.Contains("tracked by component", StringComparison.OrdinalIgnoreCase));

        // Criterion #8: Incomplete partial scan holds unlisted covered finding as Open + IsUnconfirmed.
        var partialIncomplete = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "5555555555555555555555555555555555555555",
            ScannedAt: t4,
            ScanRoot: "src/frontend",
            Assessment: new AssessmentInput(Status: "partial"),
            Components:
            [
                new ScanComponentInput("src/frontend/app/package.json", "npm-package", "npm", "app", [], null, "production", "default")
            ],
            Packages: [],
            Findings: []));
        Assert.True(partialIncomplete.DefaultBranchUpdated);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var f = await db.Findings.SingleAsync(x => x.ExternalId == "CVE-2026-2001");
            Assert.Equal(FindingStatus.Open, f.Status);
            Assert.True(f.IsUnconfirmed);
        }

        // Criterion #9: Unknown kind/classification, invalid path (/abs, ../bad), and unmatched package component path -> 201 + warnings, never 400.
        var tolerant = await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "mono-repo",
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "6666666666666666666666666666666666666666",
            ScannedAt: t5,
            ScanRoot: "src/tolerant",
            Components:
            [
                new ScanComponentInput("src/tolerant/ok/package.json", "future-kind", "npm", "ok", [], null, "weird-class", "custom"),
                new ScanComponentInput("/etc/passwd", "npm-package", "npm", "abs"),
                new ScanComponentInput("../escape/package.json", "npm-package", "npm", "dotdot")
            ],
            Packages:
            [
                new ScanPackageInput("npm", "unmatched-pkg", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("src/tolerant/does-not-exist/package.json", false, false)
                ])
            ],
            Findings: []));
        Assert.True(tolerant.DefaultBranchUpdated);
        Assert.Contains(tolerant.Warnings!, w => w.Contains("invalid repository-relative path", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tolerant.Warnings!, w => w.Contains("components[].kind", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tolerant.Warnings!, w => w.Contains("components[].classification", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(tolerant.Warnings!, w => w.Contains("did not match any entry in components[]", StringComparison.OrdinalIgnoreCase));

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var okComp = await db.ProjectComponents.SingleAsync(c => c.Path == "src/tolerant/ok/package.json");
            Assert.Equal(ComponentKind.Other, okComp.Kind);
            Assert.Equal(ComponentClassification.Production, okComp.SuggestedClassification);
            Assert.Equal(ComponentClassification.Production, okComp.EffectiveClassification);
        }
    }

    [Fact]
    public async Task ActiveScanCoordinator_LinksNewFindingsToActiveComponentsAndSetsIsNonProduction()
    {
        var fakeFeed = new StubVulnFeed();
        await using var app = Start(fakeFeed);
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();

        // Seed project with two components: test-only package and prod+test shared package, zero findings initially.
        await PostScanAsync(client, apiKey, new CreateScanRequest(
            ProjectSlug: "active-comp-proj",
            ProjectName: "Active Comp Proj",
            CreateProject: true,
            DefaultBranch: "main",
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ScanRoot: "",
            Components:
            [
                new ScanComponentInput("src/App/App.csproj", "dotnet-project", "nuget", "App", [], null, "production", "default"),
                new ScanComponentInput("tests/App.Tests/App.Tests.csproj", "dotnet-project", "nuget", "App.Tests", [], null, "test", "msbuild IsTestProject")
            ],
            Packages:
            [
                new ScanPackageInput("nuget", "Shared.Vuln", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("src/App/App.csproj", IsTransitive: false, IsDev: false),
                    new ScanPackageComponentInput("tests/App.Tests/App.Tests.csproj", IsTransitive: true, IsDev: false)
                ]),
                new ScanPackageInput("nuget", "TestOnly.Vuln", "1.0.0", false, Components:
                [
                    new ScanPackageComponentInput("tests/App.Tests/App.Tests.csproj", IsTransitive: false, IsDev: false)
                ])
            ],
            Findings: []));

        using var scope = app.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>();
        var result = await coordinator.RunOnceAsync(CancellationToken.None);
        Assert.Equal(2, result.NewFindings);

        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var sharedFinding = await db.Findings.Include(f => f.Components).ThenInclude(fc => fc.Component)
            .SingleAsync(f => f.ExternalId == "CVE-2026-SHARED");
        Assert.False(sharedFinding.IsNonProduction);
        Assert.NotNull(sharedFinding.SlaCountedSince);
        Assert.Equal(2, sharedFinding.Components.Count);

        var testOnlyFinding = await db.Findings.Include(f => f.Components).ThenInclude(fc => fc.Component)
            .SingleAsync(f => f.ExternalId == "CVE-2026-TESTONLY");
        Assert.True(testOnlyFinding.IsNonProduction);
        Assert.Null(testOnlyFinding.SlaCountedSince);
        var onlyLink = Assert.Single(testOnlyFinding.Components);
        Assert.Equal("tests/App.Tests/App.Tests.csproj", onlyLink.Component.Path);
        Assert.True(onlyLink.IsDirect);
    }

    [Fact]
    public async Task DeleteProject_WithComponentInventory_RemovesProjectAndInventory()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var scan = await PostScanAsync(client, apiKey, ComponentScan("delete-proj"));
        var other = await PostScanAsync(client, apiKey, ComponentScan("keep-proj"));

        var response = await DeleteProjectAsync(client, scan.ProjectId);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.False(await db.Projects.AnyAsync(p => p.Id == scan.ProjectId));
        Assert.False(await db.Scans.AnyAsync(s => s.ProjectId == scan.ProjectId));
        Assert.False(await db.Findings.AnyAsync(f => f.ProjectId == scan.ProjectId));
        Assert.False(await db.ProjectDependencies.AnyAsync(d => d.ProjectId == scan.ProjectId));
        Assert.False(await db.ProjectComponents.AnyAsync(c => c.ProjectId == scan.ProjectId));
        Assert.Equal(1, await db.AuditLogs.CountAsync(a =>
            a.Action == "Project.Deleted" && a.EntityId == scan.ProjectId.ToString()));

        // The other project keeps its whole inventory.
        Assert.Equal(1, await db.ProjectDependencies.CountAsync(d => d.ProjectId == other.ProjectId));
        Assert.Equal(1, await db.ComponentDependencies.CountAsync(d => d.Component.ProjectId == other.ProjectId));
    }

    [Fact]
    public async Task DeleteProject_WhenDatabaseRejectsIt_KeepsInventoryAndWritesNoAudit()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var scan = await PostScanAsync(client, apiKey, ComponentScan("blocked-proj"));

        // Any reference that restricts the delete must leave the project exactly as it was.
        await using (var sql = new NpgsqlConnection(_connection))
        {
            await sql.OpenAsync();
            await using var block = new NpgsqlCommand(
                """
                CREATE TABLE delete_blocker (scan_id uuid NOT NULL REFERENCES scans ("Id") ON DELETE RESTRICT);
                INSERT INTO delete_blocker SELECT "Id" FROM scans;
                """, sql);
            await block.ExecuteNonQueryAsync();
        }

        var response = await DeleteProjectAsync(client, scan.ProjectId);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.True(await db.Projects.AnyAsync(p => p.Id == scan.ProjectId));
        Assert.Equal(1, await db.ProjectDependencies.CountAsync(d => d.ProjectId == scan.ProjectId));
        Assert.Equal(1, await db.ComponentDependencies.CountAsync(d => d.Component.ProjectId == scan.ProjectId));
        Assert.False(await db.AuditLogs.AnyAsync(a =>
            a.Action == "Project.Deleted" && a.EntityId == scan.ProjectId.ToString()));
    }

    [Fact]
    public async Task LegacyScan_MissingAWholeEcosystem_KeepsItsInventoryAndHoldsItsFindings()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-30);

        ScanPackageInput nugetA = new("nuget", "Lib.A", "1.0.0", IsTransitive: false);
        ScanPackageInput nugetB = new("nuget", "Lib.B", "1.0.0", IsTransitive: true);
        ScanPackageInput npm = new("npm", "lib-n", "1.0.0", IsTransitive: false);
        ScanFindingInput findingA = new("nuget", "Lib.A", "1.0.0", FindingType.Vulnerability, "CVE-2026-3001", FindingSeverity.Critical);
        ScanFindingInput findingB = new("nuget", "Lib.B", "1.0.0", FindingType.Vulnerability, "CVE-2026-3002", FindingSeverity.High);
        ScanFindingInput findingN = new("npm", "lib-n", "1.0.0", FindingType.Vulnerability, "CVE-2026-3003", FindingSeverity.High);

        Task<CreateScanResponse> Upload(int minute, ScanPackageInput[] packages, ScanFindingInput[] findings) =>
            PostScanAsync(client, apiKey, new CreateScanRequest(
                ProjectSlug: "eco-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
                Branch: "main", CommitSha: "dddddddddddddddddddddddddddddddddddddddd", ScannedAt: t0.AddMinutes(minute),
                Packages: packages, Findings: findings));

        async Task AssertStateAsync(string[] packages, Dictionary<string, (FindingStatus, bool)> findings)
        {
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(packages, await db.ProjectDependencies.Select(d => d.Package.Name).OrderBy(n => n).ToArrayAsync());
            Assert.Equal(packages, await db.ComponentDependencies.Select(d => d.Package.Name).OrderBy(n => n).ToArrayAsync());
            var actual = await db.Findings.ToDictionaryAsync(f => f.ExternalId, f => (f.Status, f.IsUnconfirmed));
            Assert.Equal(findings.OrderBy(f => f.Key), actual.OrderBy(f => f.Key));
        }

        var first = await Upload(0, [nugetA, nugetB, npm], [findingA, findingB, findingN]);
        using (var scope = app.Services.CreateScope())
        {
            // Projects that predate components carry an Unattributed component, as the migration creates it.
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ProjectComponents.Add(new ProjectComponent
            {
                Id = Guid.NewGuid(), ProjectId = first.ProjectId, Path = string.Empty, Kind = ComponentKind.Unattributed,
                Name = "Unattributed (before components)", Status = ComponentStatus.Active, FirstSeenAt = t0, LastSeenAt = t0
            });
            await db.SaveChangesAsync();
        }
        Assert.Empty((await Upload(1, [nugetA, nugetB, npm], [findingA, findingB, findingN])).Warnings ?? []);

        // An npm-only scan says nothing about NuGet, so nothing NuGet may be closed or dropped.
        var npmOnly = await Upload(2, [npm], [findingN]);
        Assert.Equal(0, npmOnly.Summary.ResolvedFindings);
        Assert.Equal(2, npmOnly.Summary.UnconfirmedFindings);
        Assert.Contains(npmOnly.Warnings!, w => w.Contains("nuget", StringComparison.Ordinal) && w.Contains("kept", StringComparison.Ordinal));
        await AssertStateAsync(["Lib.A", "Lib.B", "lib-n"], new()
        {
            ["CVE-2026-3001"] = (FindingStatus.Open, true),
            ["CVE-2026-3002"] = (FindingStatus.Open, true),
            ["CVE-2026-3003"] = (FindingStatus.Open, false)
        });
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var direct = await db.FindingComponents.Include(l => l.Finding).ToDictionaryAsync(l => l.Finding.ExternalId, l => l.IsDirect);
            Assert.True(direct["CVE-2026-3001"]);
            Assert.False(direct["CVE-2026-3002"]);
        }

        // The next NuGet-only scan still closes a real NuGet fix, and now holds npm.
        var nugetOnly = await Upload(3, [nugetA], [findingA]);
        Assert.Equal(1, nugetOnly.Summary.ResolvedFindings);
        await AssertStateAsync(["Lib.A", "lib-n"], new()
        {
            ["CVE-2026-3001"] = (FindingStatus.Open, false),
            ["CVE-2026-3002"] = (FindingStatus.Resolved, false),
            ["CVE-2026-3003"] = (FindingStatus.Open, true)
        });

        // A scan that found no packages at all proves nothing is fixed.
        var empty = await Upload(4, [], []);
        Assert.Equal(0, empty.Summary.ResolvedFindings);
        Assert.Equal(2, empty.Summary.UnconfirmedFindings);
    }

    [Fact]
    public async Task UncheckedComponent_KeepsItsPackagesAndHoldsItsFindings_UntilItIsCheckedOrRemoved()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-30);
        ScanComponentInput web = new("web/package.json", "npm-package", "npm", "web");
        ScanComponentInput api = new("api/package.json", "npm-package", "npm", "api");
        ScanFindingInput Finding(string package, string version, string id) =>
            new("npm", package, version, FindingType.Vulnerability, id, FindingSeverity.High);
        ScanPackageInput Package(string name, string version, params ScanComponentInput[] components) =>
            new("npm", name, version, Components: components.Select(c => new ScanPackageComponentInput(c.Path)).ToList());

        Task<CreateScanResponse> Upload(int minute, ScanComponentInput[] components, ScanPackageInput[] packages, ScanFindingInput[] findings, string[]? unchecked_ = null) =>
            PostScanAsync(client, apiKey, new CreateScanRequest(
                ProjectSlug: "unchecked-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
                Branch: "main", CommitSha: "dddddddddddddddddddddddddddddddddddddddd", ScannedAt: t0.AddMinutes(minute),
                Packages: packages, Findings: findings, ScanRoot: "", Components: components, UncheckedComponents: unchecked_));

        async Task AssertStateAsync(string[] packages, Dictionary<string, (FindingStatus, bool)> findings)
        {
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(packages, await db.ProjectDependencies.Select(d => d.Package.Name + "@" + d.Package.Version).OrderBy(n => n).ToArrayAsync());
            var actual = await db.Findings.ToDictionaryAsync(f => f.ExternalId, f => (f.Status, f.IsUnconfirmed));
            Assert.Equal(findings.OrderBy(f => f.Key), actual.OrderBy(f => f.Key));
        }

        await Upload(0, [web, api],
            [Package("api-only", "1.0.0", api), Package("shared", "1.0.0", web, api), Package("web-only", "1.0.0", web)],
            [Finding("api-only", "1.0.0", "CVE-2026-4001"), Finding("shared", "1.0.0", "CVE-2026-4002"), Finding("web-only", "1.0.0", "CVE-2026-4003")]);

        // The api folder lost its lockfile. Web really fixed both of its packages, but api may still use the shared one.
        // Twice, because the second scan must not read the first one's leftovers as a fix.
        for (var minute = 1; minute <= 2; minute++)
        {
            var held = await Upload(minute, [web], [Package("shared", "2.0.0", web), Package("web-only", "2.0.0", web)], [], ["API/package.json"]);
            Assert.Equal(2, held.Summary.UnconfirmedFindings);
            Assert.Equal(0, held.Components!.Removed);
            Assert.Contains(held.Warnings!, w => w.Contains("api/package.json", StringComparison.Ordinal) && w.Contains("kept", StringComparison.Ordinal));
            await AssertStateAsync(["api-only@1.0.0", "shared@1.0.0", "shared@2.0.0", "web-only@2.0.0"], new()
            {
                ["CVE-2026-4001"] = (FindingStatus.Open, true),
                ["CVE-2026-4002"] = (FindingStatus.Open, true),
                ["CVE-2026-4003"] = (FindingStatus.Resolved, false)
            });
        }

        // Checked again: what is still there is confirmed.
        await Upload(3, [web, api],
            [Package("api-only", "1.0.0", api), Package("shared", "2.0.0", web, api), Package("web-only", "2.0.0", web)],
            [Finding("api-only", "1.0.0", "CVE-2026-4001")]);
        await AssertStateAsync(["api-only@1.0.0", "shared@2.0.0", "web-only@2.0.0"], new()
        {
            ["CVE-2026-4001"] = (FindingStatus.Open, false),
            ["CVE-2026-4002"] = (FindingStatus.Resolved, false),
            ["CVE-2026-4003"] = (FindingStatus.Resolved, false)
        });

        // A deleted folder is not reported as unchecked, so its findings close.
        var removed = await Upload(4, [web], [Package("shared", "2.0.0", web), Package("web-only", "2.0.0", web)], []);
        Assert.Equal(1, removed.Components!.Removed);
        await AssertStateAsync(["shared@2.0.0", "web-only@2.0.0"], new()
        {
            ["CVE-2026-4001"] = (FindingStatus.Resolved, false),
            ["CVE-2026-4002"] = (FindingStatus.Resolved, false),
            ["CVE-2026-4003"] = (FindingStatus.Resolved, false)
        });
    }

    [Fact]
    public async Task UncheckedComponent_HoldsAFindingThePortalCreatedWithoutAComponentLink()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        ScanComponentInput web = new("web/package.json", "npm-package", "npm", "web");
        ScanComponentInput api = new("api/package.json", "npm-package", "npm", "api");
        CreateScanRequest Request(int minute, ScanComponentInput[] components, string[]? unchecked_) => new(
            ProjectSlug: "unlinked-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
            Branch: "main", CommitSha: "dddddddddddddddddddddddddddddddddddddddd", ScannedAt: DateTimeOffset.UtcNow.AddMinutes(minute - 30),
            Packages: components.Select(c => new ScanPackageInput("npm", c.Name + "-lib", "1.0.0", Components: [new ScanPackageComponentInput(c.Path)])).ToList(),
            Findings: [], ScanRoot: "", Components: components, UncheckedComponents: unchecked_);

        var first = await PostScanAsync(client, apiKey, Request(0, [web, api], null));
        using (var scope = app.Services.CreateScope())
        {
            // As a license denial in the portal writes it.
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            foreach (var name in new[] { "web-lib", "api-lib" })
            {
                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(), ProjectId = first.ProjectId, PackageId = (await db.Packages.SingleAsync(p => p.Name == name)).Id,
                    Type = FindingType.License, ExternalId = "denied:" + name, Severity = FindingSeverity.High, Status = FindingStatus.Open,
                    FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
                });
            }
            await db.SaveChangesAsync();
        }

        var second = await PostScanAsync(client, apiKey, Request(1, [web], ["api/package.json"]));

        Assert.Equal(1, second.Summary.ResolvedFindings);
        Assert.Equal(1, second.Summary.UnconfirmedFindings);
        using var check = app.Services.CreateScope();
        var state = await check.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.ToDictionaryAsync(f => f.ExternalId, f => (f.Status, f.IsUnconfirmed));
        Assert.Equal((FindingStatus.Open, true), state["denied:api-lib"]);
        Assert.Equal((FindingStatus.Resolved, false), state["denied:web-lib"]);
    }

    [Fact]
    public async Task ComponentThatIsBothReportedAndUnchecked_CountsAsReported()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        ScanComponentInput web = new("web/package.json", "npm-package", "npm", "web");

        CreateScanRequest Request(int minute, params ScanFindingInput[] findings) => new(
            ProjectSlug: "both-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
            Branch: "main", CommitSha: "dddddddddddddddddddddddddddddddddddddddd", ScannedAt: DateTimeOffset.UtcNow.AddMinutes(minute - 30),
            Packages: [new ScanPackageInput("npm", "lib", "1.0.0", Components: [new ScanPackageComponentInput(web.Path)])],
            Findings: findings, ScanRoot: "", Components: [web], UncheckedComponents: [web.Path, "../outside", "never/seen/package.json"]);

        await PostScanAsync(client, apiKey, Request(0, new ScanFindingInput("npm", "lib", "1.0.0", FindingType.Vulnerability, "CVE-2026-4010", FindingSeverity.High)));
        var second = await PostScanAsync(client, apiKey, Request(1));

        Assert.Equal(1, second.Summary.ResolvedFindings);
        Assert.Equal(0, second.Summary.UnconfirmedFindings);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExcludedPackage_HoldsItsVulnerabilitiesOnly_AndStaysInReports(bool sendsComponents)
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        ScanComponentInput web = new("web/package.json", "npm-package", "npm", "web");
        ScanPackageInput Package(string name, string version, bool excluded) => new("npm", name, version,
            Excluded: excluded, ExcludedBy: excluded ? "npm:" + name : null,
            Components: sendsComponents ? [new ScanPackageComponentInput(web.Path)] : null);
        ScanFindingInput Finding(string package, FindingType type, string id) => new("npm", package, "1.0.0", type, id, FindingSeverity.High);

        Task<CreateScanResponse> Upload(int minute, ScanPackageInput[] packages, params ScanFindingInput[] findings) =>
            PostScanAsync(client, apiKey, new CreateScanRequest(
                ProjectSlug: "excluded-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
                Branch: "main", CommitSha: "dddddddddddddddddddddddddddddddddddddddd", ScannedAt: DateTimeOffset.UtcNow.AddMinutes(minute - 30),
                Packages: packages, Findings: findings, ScanRoot: sendsComponents ? "" : null, Components: sendsComponents ? [web] : null));

        var first = await Upload(0, [Package("hidden", "1.0.0", false), Package("fixed", "1.0.0", false)],
            Finding("hidden", FindingType.Vulnerability, "CVE-2026-4021"), Finding("hidden", FindingType.License, "AGPL-3.0-only"),
            Finding("fixed", FindingType.Vulnerability, "CVE-2026-4022"));

        var excluded = await Upload(1, [Package("hidden", "1.0.0", true), Package("fixed", "2.0.0", false)]);
        Assert.Equal(1, excluded.Summary.UnconfirmedFindings);
        Assert.Equal(2, excluded.Summary.ResolvedFindings);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var state = await db.Findings.ToDictionaryAsync(f => f.ExternalId, f => (f.Status, f.IsUnconfirmed));
            Assert.Equal((FindingStatus.Open, true), state["CVE-2026-4021"]);
            // Licenses are checked for excluded packages too, so a missing license finding is gone.
            Assert.Equal((FindingStatus.Resolved, false), state["AGPL-3.0-only"]);
            Assert.Equal((FindingStatus.Resolved, false), state["CVE-2026-4022"]);

            // A pipeline's exclusion must not hide the open finding, or the package, from a default report.
            var report = await ReportModelBuilder.BuildAsync(ReportTypes.Technical, new ReportScope(ProjectId: first.ProjectId), "tester", db, CancellationToken.None);
            Assert.Contains(report.TechnicalFindings, f => f.ExternalId == "CVE-2026-4021");
            Assert.True(new GenerateReportRequest(ReportTypes.Technical, ReportFormats.Json).IncludeExcluded);
        }

        var upgraded = await Upload(2, [Package("hidden", "2.0.0", true), Package("fixed", "2.0.0", false)]);
        Assert.Equal(1, upgraded.Summary.ResolvedFindings);
        Assert.Equal(0, upgraded.Summary.UnconfirmedFindings);
    }

    [Fact]
    public async Task LegacyScan_MissingAnEcosystemKnownOnlyFromFindings_HoldsThoseFindings()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-30);
        ScanPackageInput npm = new("npm", "lib-n", "1.0.0", IsTransitive: false);

        CreateScanRequest Request(int minute, params ScanFindingInput[] findings) => new(
            ProjectSlug: "orphan-proj", ProjectName: null, CreateProject: true, DefaultBranch: "main", RepositoryUrl: null,
            Branch: "main", CommitSha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", ScannedAt: t0.AddMinutes(minute),
            Packages: [npm], Findings: findings);

        // The finding's package is not in the uploaded package list, so the project has no NuGet dependency row.
        await PostScanAsync(client, apiKey, Request(0,
            new ScanFindingInput("nuget", "Lib.Orphan", "1.0.0", FindingType.Vulnerability, "CVE-2026-3004", FindingSeverity.Critical)));

        var second = await PostScanAsync(client, apiKey, Request(1));

        Assert.Equal(0, second.Summary.ResolvedFindings);
        Assert.Equal(1, second.Summary.UnconfirmedFindings);
        Assert.Contains(second.Warnings!, w => w.Contains("nuget", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ScanWithoutThreatIntel_KeepsKnownKevAndEpss(bool sendsComponents)
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-30);

        async Task<(bool IsKev, decimal? Epss)> UploadAsync(int minute, bool isKev, decimal? epss)
        {
            var scan = ComponentScan("intel-proj");
            await PostScanAsync(client, apiKey, scan with
            {
                ScannedAt = t0.AddMinutes(minute),
                ScanRoot = sendsComponents ? "" : null,
                Components = sendsComponents ? scan.Components : null,
                Findings = [scan.Findings![0] with { IsKev = isKev, EpssScore = epss }]
            });
            using var scope = app.Services.CreateScope();
            var finding = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.SingleAsync();
            return (finding.IsKev, finding.EpssScore);
        }

        Assert.Equal((true, 0.5m), await UploadAsync(0, isKev: true, epss: 0.5m));

        // A CLI run without --enrich sends false and null: it did not look, so it knows nothing new.
        Assert.Equal((true, 0.5m), await UploadAsync(1, isKev: false, epss: null));

        // A newer score still replaces the old one, down to zero.
        Assert.Equal((true, 0.2m), await UploadAsync(2, isKev: false, epss: 0.2m));
        Assert.Equal((true, 0m), await UploadAsync(3, isKev: false, epss: 0m));
    }

    [Fact]
    public async Task ScanWithThreatIntel_AddsKevAndEpssToAKnownFinding()
    {
        await using var app = Start();
        var apiKey = await CreateGlobalApiKeyAsync(app);
        using var client = app.CreateClient();
        var scan = ComponentScan("intel-add");
        await PostScanAsync(client, apiKey, scan with { ScannedAt = DateTimeOffset.UtcNow.AddMinutes(-10) });

        await PostScanAsync(client, apiKey, scan with { Findings = [scan.Findings![0] with { IsKev = true, EpssScore = 0.9m }] });

        using var scope = app.Services.CreateScope();
        var finding = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.SingleAsync();
        Assert.True(finding.IsKev);
        Assert.Equal(0.9m, finding.EpssScore);
    }

    private static CreateScanRequest ComponentScan(string slug) => new(
        ProjectSlug: slug,
        ProjectName: slug,
        CreateProject: true,
        DefaultBranch: "main",
        RepositoryUrl: null,
        Branch: "main",
        CommitSha: "cccccccccccccccccccccccccccccccccccccccc",
        ScanRoot: "",
        Components: [new ScanComponentInput("src/App/App.csproj", "dotnet-project", "nuget", "App", [], null, "production", "default")],
        Packages:
        [
            new ScanPackageInput("nuget", "Delete.Pkg", "1.0.0", false, Components:
                [new ScanPackageComponentInput("src/App/App.csproj", IsTransitive: false, IsDev: false)])
        ],
        Findings: [new ScanFindingInput("nuget", "Delete.Pkg", "1.0.0", FindingType.Vulnerability, "CVE-2026-2001", FindingSeverity.High)]);

    private static async Task<HttpResponseMessage> DeleteProjectAsync(HttpClient client, Guid projectId)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/projects/{projectId}");
        msg.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        return await client.SendAsync(msg);
    }

    private sealed class StubVulnFeed : IVulnerabilityFeedClient
    {
        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(
            IReadOnlyList<FeedPackageQuery> packages,
            CancellationToken ct)
        {
            var map = new Dictionary<Guid, IReadOnlyList<FeedAdvisory>>();
            foreach (var p in packages)
            {
                if (p.Name == "Shared.Vuln")
                {
                    map[p.PackageId] = [new FeedAdvisory("CVE-2026-SHARED", FindingSeverity.High, "1.0.1", "CVE-2026-SHARED")];
                }
                else if (p.Name == "TestOnly.Vuln")
                {
                    map[p.PackageId] = [new FeedAdvisory("CVE-2026-TESTONLY", FindingSeverity.Critical, "1.0.1", "CVE-2026-TESTONLY")];
                }
            }

            return Task.FromResult(map);
        }

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) =>
            Task.FromResult(new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct) =>
            Task.FromResult(new Dictionary<string, decimal>());
    }
}
