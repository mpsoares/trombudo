using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class RegistryLicenseFillTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "reg_lic_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-reglic-test-");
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

    private sealed class FakeRegistryClient(
        Dictionary<(string Eco, string Name), RegistryPackageMetadata> responses) : IPackageRegistryClient
    {
        public Task<RegistryPackageMetadata> FetchAsync(string ecosystem, string packageName, CancellationToken ct) =>
            Task.FromResult(responses.TryGetValue((ecosystem.ToLowerInvariant(), packageName.ToLowerInvariant()), out var meta)
                ? meta
                : RegistryPackageMetadata.NotFound());
    }

    private WebApplicationFactory<Program> Start(IPackageRegistryClient? fakeRegistry = null) =>
        root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("Auth:EnableDevAuth", "true");
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
            builder.UseSetting("BackgroundJobs:PackageHealthSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:LicenseEvaluation:Enabled", "false");
            if (fakeRegistry is not null)
            {
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<IPackageRegistryClient>();
                    services.AddSingleton(fakeRegistry);
                });
            }
        });

    private static HttpClient CreateDevClient(WebApplicationFactory<Program> app, string role = "Admin")
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-Dev-Role", role);
        client.DefaultRequestHeaders.Add("X-Dev-User", $"{role.ToLowerInvariant()}@test.local");
        return client;
    }

    [Fact]
    public async Task PackageHealthSync_FillsNullLicenses_PreservesExisting_FeedsLicenseEvaluation_AndIngestClearsSource()
    {
        var fakeRegistry = new FakeRegistryClient(new Dictionary<(string, string), RegistryPackageMetadata>
        {
            [("nuget", "null.nuget")] = new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase)
                {
                    ["1.0.0"] = new(false, null, null, null, false, License: "MIT")
                }),
            [("nuget", "existing.nuget")] = new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase)
                {
                    ["1.0.0"] = new(false, null, null, null, false, License: "MIT")
                }),
            [("nuget", "unknown.nuget")] = new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.OrdinalIgnoreCase)
                {
                    ["1.0.0"] = new(false, null, null, null, false, License: "MIT"),
                    // The registry does not know either: nothing to fill in.
                    ["2.0.0"] = new(false, null, null, null, false, License: "NOASSERTION")
                }),
            [("npm", "gpl-registry-npm")] = new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "2.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.Ordinal)
                {
                    ["2.0.0"] = new(false, null, null, null, false, License: "GPL-3.0-only")
                }),
            [("npm", "obj-license-npm")] = new RegistryPackageMetadata(
                PackageRegistryStatus.Ok,
                LatestVersion: "1.0.0",
                LatestPublishedAt: DateTimeOffset.UtcNow,
                Versions: new Dictionary<string, RegistryVersionMetadata>(StringComparer.Ordinal)
                {
                    // Legacy object form -> HttpPackageRegistryClient yields License = null
                    ["1.0.0"] = new(false, null, null, null, false, License: null)
                })
        });

        using var app = Start(fakeRegistry);
        var now = DateTimeOffset.UtcNow;

        Guid projectId;
        string apiKey;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

            var project = new Project
            {
                Id = Guid.NewGuid(),
                Slug = "reg-lic-proj",
                Name = "Registry License Project",
                DefaultBranch = "main",
                ProtectedBranches = ["main"],
                CreatedAt = now,
                LastScanAt = now
            };
            var scan = new Scan
            {
                Id = Guid.NewGuid(),
                ProjectId = project.Id,
                Branch = "main",
                CommitSha = "sbom-111122223333",
                Source = ScanSource.SbomImport,
                ScannedAt = now,
                SummaryJson = "{}"
            };
            project.BaselineScanId = scan.Id;
            projectId = project.Id;

            var pNullNuget = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Null.NuGet", Version = "1.0.0", License = null };
            var pExistingNuget = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Existing.NuGet", Version = "1.0.0", License = "Apache-2.0" };
            var pGplNpm = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "gpl-registry-npm", Version = "2.0.0", License = null };
            var pObjNpm = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "obj-license-npm", Version = "1.0.0", License = null };

            // The CLI sends the word UNKNOWN when it finds no license.
            var pUnknown = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Unknown.NuGet", Version = "1.0.0", License = "UNKNOWN", IdentifiedLicense = "LicenseRef-Rule" };
            var pUnknown2 = new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Unknown.NuGet", Version = "2.0.0", License = "UNKNOWN", IdentifiedLicense = "LicenseRef-Rule" };

            db.Projects.Add(project);
            db.Scans.Add(scan);
            db.Packages.AddRange(pNullNuget, pExistingNuget, pGplNpm, pObjNpm, pUnknown, pUnknown2);
            db.ProjectDependencies.AddRange(
                new ProjectDependency { ProjectId = project.Id, PackageId = pUnknown.Id, LastSeenScanId = scan.Id, License = "UNKNOWN" },
                new ProjectDependency { ProjectId = project.Id, PackageId = pUnknown2.Id, LastSeenScanId = scan.Id, License = "UNKNOWN" },
                new ProjectDependency { ProjectId = project.Id, PackageId = pNullNuget.Id, LastSeenScanId = scan.Id, License = null },
                new ProjectDependency { ProjectId = project.Id, PackageId = pExistingNuget.Id, LastSeenScanId = scan.Id, License = "Apache-2.0", LicenseSource = "sbom" },
                new ProjectDependency { ProjectId = project.Id, PackageId = pGplNpm.Id, LastSeenScanId = scan.Id, License = null },
                new ProjectDependency { ProjectId = project.Id, PackageId = pObjNpm.Id, LastSeenScanId = scan.Id, License = null });

            db.LicensePolicies.Add(new LicensePolicy
            {
                Id = Guid.NewGuid(),
                SpdxId = "GPL-3.0-only",
                ProjectId = null,
                Decision = LicenseDecision.Denied,
                UpdatedBy = "test",
                UpdatedAt = now
            });

            apiKey = "trmb_" + Guid.NewGuid().ToString("N");
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(),
                Name = "test-key",
                KeyPrefix = apiKey[..12],
                KeyHash = ApiKeyHasher.Hash(apiKey),
                ProjectId = project.Id,
                CreatedBy = "test",
                CreatedAt = now
            });

            await db.SaveChangesAsync();
        }

        // 1. Criterion #23: PackageHealthSync fills null Licenses with LicenseSource = "registry", leaves existing untouched, skips object-form null.
        using (var scope = app.Services.CreateScope())
        {
            var sync = scope.ServiceProvider.GetRequiredService<PackageHealthSyncService>();
            var syncResult = await sync.RunOnceAsync(CancellationToken.None, cadence: null, trigger: "Manual");
            Assert.True(syncResult.LockAcquired);
        }

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var nullNuget = await db.Packages.AsNoTracking().SingleAsync(p => p.Name == "Null.NuGet");
            Assert.Equal("MIT", nullNuget.License);
            Assert.Equal("registry", nullNuget.LicenseSource);

            var unknown = await db.Packages.AsNoTracking().Where(p => p.Name == "Unknown.NuGet").OrderBy(p => p.Version).ToListAsync();
            Assert.Equal(("MIT", "registry"), (unknown[0].License, unknown[0].LicenseSource));
            Assert.Equal(("UNKNOWN", null), (unknown[1].License, unknown[1].LicenseSource));
            // A registry license beats an identification rule; without one the rule stays.
            Assert.Null(unknown[0].IdentifiedLicense);
            Assert.Equal("LicenseRef-Rule", unknown[1].IdentifiedLicense);

            var existingNuget = await db.Packages.AsNoTracking().SingleAsync(p => p.Name == "Existing.NuGet");
            Assert.Equal("Apache-2.0", existingNuget.License);
            Assert.Null(existingNuget.LicenseSource);

            var gplNpm = await db.Packages.AsNoTracking().SingleAsync(p => p.Name == "gpl-registry-npm");
            Assert.Equal("GPL-3.0-only", gplNpm.License);
            Assert.Equal("registry", gplNpm.LicenseSource);

            var objNpm = await db.Packages.AsNoTracking().SingleAsync(p => p.Name == "obj-license-npm");
            Assert.Null(objNpm.License);
            Assert.Null(objNpm.LicenseSource);
        }

        // 2. Criterion #26 (DTO): GET /api/v1/projects/{id}/dependencies returns EffectiveLicense & EffectiveLicenseSource
        using (var client = CreateDevClient(app, "Dev"))
        {
            var deps = await client.GetFromJsonAsync<PagedResponse<ProjectDependencyItem>>(
                $"/api/v1/projects/{projectId}/dependencies?page=1&pageSize=50", JsonOptions);
            Assert.NotNull(deps);

            var nugetItem = deps!.Items.Single(d => d.Name == "Null.NuGet");
            Assert.Equal("MIT", nugetItem.EffectiveLicense);
            Assert.Equal("registry", nugetItem.EffectiveLicenseSource);

            var unknownItem = deps.Items.Single(d => d.Name == "Unknown.NuGet" && d.Version == "1.0.0");
            Assert.Equal("MIT", unknownItem.EffectiveLicense);
            Assert.Equal("registry", unknownItem.EffectiveLicenseSource);

            var existingItem = deps.Items.Single(d => d.Name == "Existing.NuGet");
            Assert.Equal("Apache-2.0", existingItem.EffectiveLicense);
            Assert.Equal("sbom", existingItem.EffectiveLicenseSource);

            var objItem = deps.Items.Single(d => d.Name == "obj-license-npm");
            Assert.Null(objItem.EffectiveLicense);
            Assert.Null(objItem.EffectiveLicenseSource);
        }

        // 3. Criterion #25: LicenseEvaluation uses registry license for import-fed dependency whose SBOM had none
        using (var scope = app.Services.CreateScope())
        {
            var evaluator = scope.ServiceProvider.GetRequiredService<LicenseEvaluationCoordinator>();
            var evalRes = await evaluator.RunOnceAsync(CancellationToken.None, cadence: null, trigger: "Manual");
            Assert.Equal(1, evalRes.Created);

            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var finding = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == projectId && f.Type == FindingType.License);
            Assert.Equal("GPL-3.0-only", finding.ExternalId);
            Assert.Equal(FindingSeverity.High, finding.Severity);
        }

        // 4. Criterion #24: Later ingest sending a license for Null.NuGet replaces Packages.License and clears Packages.LicenseSource
        using (var cliClient = app.CreateClient())
        {
            cliClient.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
            var scanReq = new CreateScanRequest(
                ProjectSlug: "reg-lic-proj",
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "cli-commit-999",
                Source: ScanSource.CI,
                ScannedAt: DateTimeOffset.UtcNow.AddMinutes(1),
                Packages:
                [
                    new ScanPackageInput("nuget", "Null.NuGet", "1.0.0", License: "BSD-3-Clause", LicenseSource: "nuspec")
                ],
                Findings: []);
            var resp = await cliClient.PostAsJsonAsync("/api/v1/scans", scanReq, JsonOptions);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        }

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var nullNuget = await db.Packages.AsNoTracking().SingleAsync(p => p.Name == "Null.NuGet");
            Assert.Equal("BSD-3-Clause", nullNuget.License);
            Assert.Null(nullNuget.LicenseSource);
        }

        // 5. Criterion #26: Migration applies and reverts cleanly
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
            var migrations = db.Database.GetMigrations().ToList();
            var licMigration = migrations.Single(m => m.EndsWith("_AddPackageLicenseSource", StringComparison.Ordinal));
            var previousMigration = migrations[migrations.IndexOf(licMigration) - 1];

            await migrator.MigrateAsync(previousMigration);
            await migrator.MigrateAsync(licMigration);
        }
    }
}
