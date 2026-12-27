using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>What a scan does with a finding that is already stored.</summary>
public sealed class ActiveScanStoredFindingTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Cve = "CVE-2026-5150";
    private readonly string _schema = "fixed_version_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-fixedversion-test-");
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

    [Theory]
    [InlineData(ScanSource.SbomImport, "7.5.2", "5.7.2", "5.7.2")] // The portal wrote it, so the portal corrects it.
    [InlineData(ScanSource.SbomImport, "5.7.2", null, "5.7.2")]
    [InlineData(ScanSource.CI, "5.7.9", "5.7.2", "5.7.9")] // The CLI wrote it.
    [InlineData(ScanSource.CI, null, "5.7.2", "5.7.2")]
    public async Task Scan_UpdatesTheStoredFixedVersion(ScanSource baseline, string? stored, string? fromFeed, string expected)
    {
        await using var app = Start(new Feed(new FeedAdvisory(Cve, FindingSeverity.High, fromFeed, Cve)));
        var findingId = await SeedAsync(app, baseline, Cve, FindingStatus.Open, stored);

        using (var scope = app.Services.CreateScope())
        {
            var run = await scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(CancellationToken.None);
            Assert.True(run.LockAcquired);
        }

        using var check = app.Services.CreateScope();
        var finding = await check.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.AsNoTracking().SingleAsync(f => f.Id == findingId);
        Assert.Equal(expected, finding.FixedVersion);
    }

    [Theory]
    [InlineData(ScanSource.SbomImport, FindingStatus.Open, FindingStatus.Resolved)]
    [InlineData(ScanSource.SbomImport, FindingStatus.Suppressed, FindingStatus.Suppressed)] // Someone accepted this risk.
    [InlineData(ScanSource.CI, FindingStatus.Open, FindingStatus.Open)] // The CLI reported it.
    public async Task Scan_ResolvesTheDuplicateOfAMergedAdvisory(ScanSource baseline, FindingStatus stored, FindingStatus expected)
    {
        await using var app = Start(new Feed(new FeedAdvisory("GHSA-kept", FindingSeverity.High, null, null, "GHSA-kept") { MergedIds = ["RUSTSEC-1"] }));
        var duplicateId = await SeedAsync(app, baseline, "RUSTSEC-1", stored);

        using (var scope = app.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(CancellationToken.None);

        using var check = app.Services.CreateScope();
        var findings = await check.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.AsNoTracking().ToListAsync();
        Assert.Equal(expected, findings.Single(f => f.Id == duplicateId).Status);
        Assert.Equal(FindingStatus.Open, findings.Single(f => f.ExternalId == "GHSA-kept").Status);
    }

    private WebApplicationFactory<Program> Start(IVulnerabilityFeedClient feed) => root.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
        builder.UseSetting("Database:AutoMigrate", "true");
        builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
        foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation" })
            builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IVulnerabilityFeedClient>();
            services.AddSingleton(feed);
        });
    });

    private static async Task<Guid> SeedAsync(WebApplicationFactory<Program> app, ScanSource baseline, string externalId, FindingStatus status, string? fixedVersion = null)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var now = DateTimeOffset.UtcNow;
        var project = new Project
        {
            Id = Guid.NewGuid(), Slug = "fixed-version", Name = "Fixed version", DefaultBranch = "main",
            ProtectedBranches = ["main"], CreatedAt = now, LastScanAt = now
        };
        var scan = new Scan
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "abc123", Source = baseline, ScannedAt = now, SummaryJson = "{}"
        };
        project.BaselineScanId = scan.Id;
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "semver", Version = "5.7.1" };
        var finding = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = externalId,
            Severity = FindingSeverity.High, FixedVersion = fixedVersion, Status = status, FirstSeenAt = now, LastSeenAt = now
        };
        db.AddRange(project, scan, package, finding,
            new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        await db.SaveChangesAsync();
        return finding.Id;
    }

    private sealed class Feed(FeedAdvisory advisory) : IVulnerabilityFeedClient
    {
        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct) =>
            Task.FromResult(packages.ToDictionary(p => p.PackageId,
                IReadOnlyList<FeedAdvisory> (_) => [advisory]));

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) => Task.FromResult(new HashSet<string>());

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct) =>
            Task.FromResult(new Dictionary<string, decimal>());
    }
}
