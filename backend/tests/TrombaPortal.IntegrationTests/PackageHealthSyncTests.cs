using System.Collections.Concurrent;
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
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Endpoints;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class PackageHealthSyncTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "pkghealth_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-ph-test-");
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
        _keys.Delete(true);
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start(
        IPackageRegistryClient fakeRegistry,
        Action<IWebHostBuilder>? configure = null)
    {
        var app = root.WithWebHostBuilder(builder =>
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
            configure?.Invoke(builder);
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IPackageRegistryClient>();
                services.AddSingleton(fakeRegistry);
            });
        });

        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(_schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
        return app;
    }

    private static HttpClient Client(WebApplicationFactory<Program> app, string role)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"ph-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private static async Task<(Project Project, List<Package> Packages)> SeedProjectAsync(
        TrombaDbContext db,
        string slug,
        bool archived,
        params (string Ecosystem, string Name, string Version, bool IsTransitive)[] packages)
    {
        var now = DateTimeOffset.UtcNow;
        var project = new Project
        {
            Id = Guid.NewGuid(),
            Slug = slug,
            Name = slug,
            DefaultBranch = "main",
            IsArchived = archived,
            ArchivedAt = archived ? now : null,
            LastScanAt = now,
            CreatedAt = now
        };
        var scan = new Scan
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            Branch = "main",
            CommitSha = "1111111111111111111111111111111111111111",
            Source = ScanSource.CI,
            ScannedAt = now,
            SummaryJson = "{}"
        };
        db.Projects.Add(project);
        db.Scans.Add(scan);

        var createdPackages = new List<Package>();
        foreach (var (eco, name, version, isTransitive) in packages)
        {
            var existing = await db.Packages.FirstOrDefaultAsync(p => p.Ecosystem == eco && p.Name == name && p.Version == version);
            if (existing is null)
            {
                existing = new Package
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = eco,
                    Name = name,
                    Version = version
                };
                db.Packages.Add(existing);
            }

            createdPackages.Add(existing);
            db.ProjectDependencies.Add(new ProjectDependency
            {
                ProjectId = project.Id,
                PackageId = existing.Id,
                IsTransitive = isTransitive,
                LastSeenScanId = scan.Id
            });
        }

        await db.SaveChangesAsync();
        return (project, createdPackages);
    }

    [Fact]
    public async Task Sync_ReadEndpoints_Settings_ManualTrigger_AndNoFindingsOrPostureChange()
    {
        var oldPublished = DateTimeOffset.UtcNow.AddDays(-800);
        var recentPublished = DateTimeOffset.UtcNow.AddDays(-30);

        var fake = new FakeRegistryClient((eco, name) => (eco, name) switch
        {
            ("nuget", "Legacy.Pkg") => new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "2.0.0",
                LatestPublishedAt: recentPublished,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase)
                {
                    ["1.0.0"] = new(true, "Use Modern.Pkg", ["CriticalBugs"], "Modern.Pkg", false),
                    ["1.5.0"] = new(false, null, null, null, true)
                }),
            ("npm", "old-npm") => new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: oldPublished,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.Ordinal)
                {
                    ["1.0.0"] = new(true, "deprecated on npm", null, null, false)
                },
                TimeVersions: new HashSet<string>(StringComparer.Ordinal) { "1.0.0", "0.9.0" }),
            ("npm", "lodahs") => RegistryPackageMetadata.NotFound(),
            ("nuget", "Private.Internal") => RegistryPackageMetadata.NotFound(),
            _ => RegistryPackageMetadata.NotFound()
        });

        await using var app = Start(fake);
        using var admin = Client(app, AuthRoles.Admin);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var dev = Client(app, AuthRoles.Dev);

        Project project;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            (project, _) = await SeedProjectAsync(db, "ph-main", archived: false,
                ("nuget", "Legacy.Pkg", "1.0.0", false),
                ("nuget", "Legacy.Pkg", "1.5.0", true),
                ("npm", "old-npm", "1.0.0", false),
                ("npm", "old-npm", "0.9.0", true),
                ("npm", "lodahs", "1.0.0", false),
                ("nuget", "Private.Internal", "1.0.0", false),
                ("pypi", "requests", "2.31.0", false));

            // Unused package (should not be returned by org-wide health search).
            var unused = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "unused-old", Version = "1.0.0" };
            db.Packages.Add(unused);
            db.PackageHealth.Add(new PackageHealth
            {
                PackageId = unused.Id,
                RegistryStatus = PackageRegistryStatus.Ok,
                IsDeprecated = true,
                CheckedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        // Capture baseline posture/findings/outbox before health sync (criterion #13).
        var postureBefore = await dev.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview");
        var scoreBefore = postureBefore.GetProperty("healthScore").GetInt32();

        // Trigger via manual admin endpoint (criterion #12).
        var runResp = await admin.PostAsync("/api/v1/admin/jobs/PackageHealthSync/run", null);
        Assert.Equal(HttpStatusCode.Accepted, runResp.StatusCode);

        using (var scope = app.Services.CreateScope())
        {
            var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            while (!await runner.JobRuns.AnyAsync(r => r.JobName == "PackageHealthSync" && r.FinishedAt != null, timeout.Token))
            {
                await Task.Delay(50, timeout.Token);
            }

            var run = await runner.JobRuns.SingleAsync(r => r.JobName == "PackageHealthSync");
            Assert.Equal("Succeeded", run.Status);
            Assert.Equal("Manual", run.Trigger);
            // 4 unique nuget/npm names: Legacy.Pkg, old-npm, lodahs, Private.Internal (pypi skipped).
            Assert.Equal(4, run.ItemsProcessed);

            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(0, await db.Findings.CountAsync());
            Assert.Equal(0, await db.OutboxMessages.CountAsync());
        }

        var postureAfter = await dev.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview");
        Assert.Equal(scoreBefore, postureAfter.GetProperty("healthScore").GetInt32());

        // Verify NuGet + npm signals & project dependencies health filter (criteria #2, #8).
        var depsAll = await dev.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>(
            $"/api/v1/projects/{project.Id}/dependencies?pageSize=50", JsonOptions);
        Assert.NotNull(depsAll);
        Assert.Equal(7, depsAll!.TotalCount);

        var legacyDep = depsAll.Items.Single(i => i.Name == "Legacy.Pkg" && i.Version == "1.0.0");
        Assert.NotNull(legacyDep.Health);
        Assert.True(legacyDep.Health!.IsDeprecated);
        Assert.Equal(["CriticalBugs"], legacyDep.Health.DeprecationReasons);
        Assert.Equal("Modern.Pkg", legacyDep.Health.AlternativePackage);
        Assert.Equal([PackageHealthSignal.Deprecated], legacyDep.Health.Signals);

        var legacyUnlisted = depsAll.Items.Single(i => i.Name == "Legacy.Pkg" && i.Version == "1.5.0");
        Assert.True(legacyUnlisted.Health!.IsUnlisted);
        Assert.Equal([PackageHealthSignal.Unlisted], legacyUnlisted.Health.Signals);

        var npmDep = depsAll.Items.Single(i => i.Name == "old-npm" && i.Version == "1.0.0");
        Assert.True(npmDep.Health!.IsDeprecated);
        Assert.True(npmDep.Health.IsAbandoned);
        Assert.Equal([PackageHealthSignal.Deprecated, PackageHealthSignal.Abandoned], npmDep.Health.Signals);

        var npmUnpublished = depsAll.Items.Single(i => i.Name == "old-npm" && i.Version == "0.9.0");
        Assert.True(npmUnpublished.Health!.IsUnlisted);
        Assert.True(npmUnpublished.Health.IsAbandoned);
        Assert.Equal([PackageHealthSignal.Unlisted, PackageHealthSignal.Abandoned], npmUnpublished.Health.Signals);

        var typo = depsAll.Items.Single(i => i.Name == "lodahs");
        Assert.Equal(PackageRegistryStatus.NotFound, typo.Health!.RegistryStatus);
        Assert.Equal("lodash", typo.Health.TyposquatOf);
        Assert.Equal([PackageHealthSignal.Typosquat], typo.Health.Signals);

        var pypi = depsAll.Items.Single(i => i.Ecosystem == "pypi");
        Assert.Null(pypi.Health);

        // Filter dependencies by deprecated,typosquat (criterion #8).
        var filteredDeps = await dev.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>(
            $"/api/v1/projects/{project.Id}/dependencies?health=deprecated,typosquat", JsonOptions);
        Assert.Equal(3, filteredDeps!.TotalCount);
        Assert.Equal(3, filteredDeps.Items.Count);
        Assert.All(filteredDeps.Items, i => Assert.True(
            i.Health!.Signals.Contains(PackageHealthSignal.Deprecated)
            || i.Health.Signals.Contains(PackageHealthSignal.Typosquat)));

        // Invalid health filter -> 400.
        Assert.Equal(HttpStatusCode.BadRequest,
            (await dev.GetAsync($"/api/v1/projects/{project.Id}/dependencies?health=bogus")).StatusCode);

        // Project package-health summary (criterion #9).
        var summary = await dev.GetFromJsonAsync<ProjectPackageHealthSummary>(
            $"/api/v1/projects/{project.Id}/package-health", JsonOptions);
        Assert.True(summary!.Enabled);
        Assert.Equal(2, summary.Deprecated);
        Assert.Equal(2, summary.Unlisted);
        Assert.Equal(2, summary.Abandoned);
        Assert.Equal(1, summary.Typosquat);
        Assert.Equal(5, summary.AnySignal);
        Assert.Equal(1, summary.NotChecked); // pypi
        Assert.Equal(2, summary.NotOnPublicRegistry); // lodahs + Private.Internal
        Assert.NotNull(summary.OldestCheckedAt);

        Assert.Equal(HttpStatusCode.NotFound,
            (await dev.GetAsync($"/api/v1/projects/{Guid.NewGuid()}/package-health")).StatusCode);

        // Org-wide package search with health=any and no name (criterion #10).
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync("/api/v1/packages/search")).StatusCode);
        var orgSearch = await dev.GetFromJsonAsync<PagedResponse<PackageSearchResultItem>>(
            "/api/v1/packages/search?health=any&includeUnused=true", JsonOptions);
        Assert.Equal(5, orgSearch!.TotalCount);
        Assert.DoesNotContain(orgSearch.Items, i => i.Name == "unused-old");

        // Settings RBAC, validation, read-time Abandoned threshold change, and audit (criteria #3, #11).
        Assert.Equal(HttpStatusCode.OK, (await dev.GetAsync("/api/v1/package-health/settings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await dev.PutAsJsonAsync("/api/v1/package-health/settings", new UpdatePackageHealthSettingsRequest(true, 900))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await auditor.PutAsJsonAsync("/api/v1/package-health/settings", new UpdatePackageHealthSettingsRequest(true, 900))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await admin.PutAsJsonAsync("/api/v1/package-health/settings", new UpdatePackageHealthSettingsRequest(true, 30))).StatusCode);

        var putResp = await admin.PutAsJsonAsync("/api/v1/package-health/settings", new UpdatePackageHealthSettingsRequest(true, 1000));
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        // Abandoned stops firing immediately without re-running the job (criterion #3).
        var summaryAfterThreshold = await dev.GetFromJsonAsync<ProjectPackageHealthSummary>(
            $"/api/v1/projects/{project.Id}/package-health", JsonOptions);
        Assert.Equal(0, summaryAfterThreshold!.Abandoned);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audit = await db.AuditLogs.AsNoTracking()
                .SingleAsync(a => a.Action == "PackageHealth.SettingsUpdated");
            Assert.Equal("PackageHealthSettings", audit.EntityType);
            Assert.Contains("1000", audit.DetailsJson);
        }

        // Disabling health hides data, rejects health filter with 400, and skips job with 0 HTTP calls (criterion #7).
        Assert.Equal(HttpStatusCode.OK,
            (await admin.PutAsJsonAsync("/api/v1/package-health/settings", new UpdatePackageHealthSettingsRequest(false, 1000))).StatusCode);

        var depsDisabled = await dev.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>(
            $"/api/v1/projects/{project.Id}/dependencies", JsonOptions);
        Assert.All(depsDisabled!.Items, i => Assert.Null(i.Health));
        Assert.Equal(HttpStatusCode.BadRequest,
            (await dev.GetAsync($"/api/v1/projects/{project.Id}/dependencies?health=deprecated")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await dev.GetAsync("/api/v1/packages/search?health=any")).StatusCode);
        var summaryDisabled = await dev.GetFromJsonAsync<ProjectPackageHealthSummary>(
            $"/api/v1/projects/{project.Id}/package-health", JsonOptions);
        Assert.False(summaryDisabled!.Enabled);
        Assert.Equal(0, summaryDisabled.AnySignal);

        var callsBeforeDisabledRun = fake.Calls.Count;
        using (var scope = app.Services.CreateScope())
        {
            var sync = scope.ServiceProvider.GetRequiredService<PackageHealthSyncService>();
            var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
            var result = await sync.RunOnceAsync(CancellationToken.None);
            Assert.Equal("Package health is disabled", result.SkippedReason);
            Assert.Equal(callsBeforeDisabledRun, fake.Calls.Count);

            var latestRun = await runner.JobRuns
                .Where(r => r.JobName == "PackageHealthSync")
                .OrderByDescending(r => r.StartedAt)
                .FirstAsync();
            Assert.Equal("Skipped", latestRun.Status);
        }
    }

    [Fact]
    public async Task Sync_RespectsDueSelectionOrder_ErrorRetry_MaxNames_ArchivedUnused_And429HostCutoff()
    {
        var nugetCalls = 0;
        var fake = new FakeRegistryClient((eco, name) =>
        {
            if (eco == "nuget")
            {
                var callNum = Interlocked.Increment(ref nugetCalls);
                if (name == "Flaky.Pkg")
                {
                    return RegistryPackageMetadata.Error("HTTP 503");
                }

                if (name.StartsWith("Throttle.", StringComparison.Ordinal))
                {
                    return RegistryPackageMetadata.HostRateLimited();
                }

                return new RegistryPackageMetadata(
                    PackageRegistryStatus.Ok,
                    LatestVersion: "1.0.0",
                    LatestPublishedAt: DateTimeOffset.UtcNow,
                    Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["1.0.0"] = new(false, null, null, null, false)
                    });
            }

            return new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.Ordinal)
                {
                    ["1.0.0"] = new(false, null, null, null, false)
                });
        });

        await using var app = Start(fake, configure: b =>
        {
            b.UseSetting("BackgroundJobs:PackageHealthSync:RefreshHours", "24");
            b.UseSetting("BackgroundJobs:PackageHealthSync:ErrorRetryHours", "6");
            b.UseSetting("BackgroundJobs:PackageHealthSync:MaxNamesPerRun", "3");
            b.UseSetting("BackgroundJobs:PackageHealthSync:MaxConcurrency", "1");
        });

        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

        var (_, activePkgs) = await SeedProjectAsync(db, "due-active", archived: false,
            ("nuget", "Fresh.Pkg", "1.0.0", false),
            ("nuget", "Stale.Pkg", "1.0.0", false),
            ("nuget", "ErrorOld.Pkg", "1.0.0", false),
            ("nuget", "NeverChecked.Pkg", "1.0.0", false),
            ("nuget", "Flaky.Pkg", "1.0.0", false));

        // Archived project package must never be fetched (criterion #6).
        await SeedProjectAsync(db, "due-archived", archived: true,
            ("nuget", "ArchivedOnly.Pkg", "1.0.0", false));

        // Unused package must never be fetched.
        db.Packages.Add(new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Unused.Pkg", Version = "1.0.0" });

        // Pre-populate health timestamps.
        var now = DateTimeOffset.UtcNow;
        db.PackageHealth.AddRange(
            new PackageHealth { PackageId = activePkgs[0].Id, RegistryStatus = PackageRegistryStatus.Ok, CheckedAt = now.AddHours(-2) }, // fresh (within 24h)
            new PackageHealth { PackageId = activePkgs[1].Id, RegistryStatus = PackageRegistryStatus.Ok, CheckedAt = now.AddHours(-30) }, // stale (>24h)
            new PackageHealth { PackageId = activePkgs[2].Id, RegistryStatus = PackageRegistryStatus.Error, LastError = "HTTP 500", CheckedAt = now.AddHours(-8) } // error retry due (>6h)
        );
        await db.SaveChangesAsync();

        var sync = scope.ServiceProvider.GetRequiredService<PackageHealthSyncService>();
        var firstRun = await sync.RunOnceAsync(CancellationToken.None);

        // MaxNamesPerRun = 3: 2 never-checked (Flaky.Pkg, NeverChecked.Pkg) first, then oldest CheckedAt (Stale.Pkg at -30h).
        Assert.Equal(3, firstRun.NamesDue);
        Assert.Equal(2, firstRun.NamesFetched);
        Assert.Equal(1, firstRun.NamesErrored);

        var firstBatchNames = fake.Calls.Select(c => c.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("NeverChecked.Pkg", firstBatchNames);
        Assert.Contains("Flaky.Pkg", firstBatchNames);
        Assert.Contains("Stale.Pkg", firstBatchNames);
        Assert.DoesNotContain("Fresh.Pkg", firstBatchNames);
        Assert.DoesNotContain("ArchivedOnly.Pkg", firstBatchNames);
        Assert.DoesNotContain("Unused.Pkg", firstBatchNames);

        var flakyRow = await db.PackageHealth.AsNoTracking().SingleAsync(h => h.PackageId == activePkgs[4].Id);
        Assert.Equal(PackageRegistryStatus.Error, flakyRow.RegistryStatus);
        Assert.Equal("HTTP 503", flakyRow.LastError);

        // Now add two rate-limited NuGet packages and one npm package:
        // hitting 429 on Throttle.A stops further NuGet calls (Throttle.B is not called and stays unchecked/due),
        // while npm still succeeds (criterion #4).
        await SeedProjectAsync(db, "due-throttle", archived: false,
            ("nuget", "Throttle.A", "1.0.0", false),
            ("nuget", "Throttle.B", "1.0.0", false),
            ("npm", "healthy-npm", "1.0.0", false));

        fake.Calls.Clear();
        var secondRun = await sync.RunOnceAsync(CancellationToken.None);
        Assert.Equal(1, secondRun.HostsRateLimited);
        Assert.Contains(fake.Calls, c => c.Ecosystem == "npm" && c.Name == "healthy-npm");
        Assert.Contains(fake.Calls, c => c.Ecosystem == "nuget" && c.Name == "Throttle.A");
        Assert.DoesNotContain(fake.Calls, c => c.Ecosystem == "nuget" && c.Name == "Throttle.B");

        // Rate-limited packages were NOT marked Error (remain without rows so they stay due).
        var throttleIds = await db.Packages.AsNoTracking()
            .Where(p => p.Name == "Throttle.A" || p.Name == "Throttle.B")
            .Select(p => p.Id)
            .ToArrayAsync();
        Assert.False(await db.PackageHealth.AsNoTracking().AnyAsync(h => throttleIds.Contains(h.PackageId)));
    }

    private sealed class FakeRegistryClient(Func<string, string, RegistryPackageMetadata> handler) : IPackageRegistryClient
    {
        public ConcurrentBag<(string Ecosystem, string Name)> Calls { get; } = [];

        public Task<RegistryPackageMetadata> FetchAsync(string ecosystem, string packageName, CancellationToken ct)
        {
            Calls.Add((ecosystem, packageName));
            return Task.FromResult(handler(ecosystem, packageName));
        }
    }
}
