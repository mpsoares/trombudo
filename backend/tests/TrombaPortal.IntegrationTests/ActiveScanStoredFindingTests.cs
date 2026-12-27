using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning;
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

    [Theory]
    [InlineData(ScanSource.SbomImport, FindingSeverity.Unknown, FindingSeverity.High)]
    [InlineData(ScanSource.SbomImport, FindingSeverity.Low, FindingSeverity.High)] // NVD changed its rating.
    [InlineData(ScanSource.CI, FindingSeverity.Unknown, FindingSeverity.High)]
    [InlineData(ScanSource.CI, FindingSeverity.Low, FindingSeverity.Low)] // The CLI rated it.
    public async Task Scan_TakesTheNvdRatingOfAnUnratedAdvisory(ScanSource baseline, FindingSeverity stored, FindingSeverity expected)
    {
        await using var app = Start(Unrated, _ => NvdAnswer("HIGH"));
        var findingId = await SeedAsync(app, baseline, Cve, FindingStatus.Open, severity: stored);

        var (finding, summary) = await ScanAsync(app, findingId);

        Assert.Equal(expected, finding.Severity);
        Assert.Equal(1, summary.GetProperty(expected == FindingSeverity.High ? "highFindings" : "lowFindings").GetInt32());
    }

    [Theory]
    [InlineData(ScanSource.CI)]
    [InlineData(ScanSource.SbomImport)]
    public async Task Scan_FollowsNvdWhenItChangesItsOwnRating(ScanSource baseline)
    {
        Guid findingId;
        await using (var first = Start(Unrated, _ => NvdAnswer("LOW")))
        {
            findingId = await SeedAsync(first, baseline, Cve, FindingStatus.Open, severity: FindingSeverity.Unknown);
            var (rated, _) = await ScanAsync(first, findingId);
            Assert.Equal((FindingSeverity.Low, FindingSeveritySource.Nvd), (rated.Severity, rated.SeveritySource));
        }

        // A new process, so nothing is cached.
        await using var second = Start(Unrated, _ => NvdAnswer("CRITICAL"));
        var (finding, summary) = await ScanAsync(second, findingId);

        Assert.Equal((FindingSeverity.Critical, FindingSeveritySource.Nvd), (finding.Severity, finding.SeveritySource));
        Assert.Equal(1, summary.GetProperty("criticalFindings").GetInt32());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Scan_UsesTheSavedNvdKey_AndSurvivesAnUnreadableOne(bool readable)
    {
        var keys = new List<string?>();
        await using var app = Start(Unrated, request =>
        {
            keys.Add(request.Headers.TryGetValues("apiKey", out var values) ? string.Join(',', values) : null);
            return NvdAnswer("CRITICAL");
        });
        var findingId = await SeedAsync(app, ScanSource.SbomImport, Cve, FindingStatus.Open);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var protector = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>().CreateProtector("TrombaPortal.NvdApiKey.v1");
            db.AdvisoryFeedSettings.Add(new() { Id = 1, ProtectedNvdApiKey = readable ? protector.Protect("synthetic-key") : "unreadable" });
            await db.SaveChangesAsync();
        }

        var (finding, _) = await ScanAsync(app, findingId);

        Assert.Equal(readable ? FindingSeverity.Critical : FindingSeverity.High, finding.Severity);
        Assert.Equal(readable ? ["synthetic-key"] : [], keys);
    }

    [Fact]
    public async Task Scan_RecordsWhoRatedANewFinding()
    {
        await using var app = Start(new Feed(new FeedAdvisory(Cve, FindingSeverity.Low, null, Cve)), _ => NvdAnswer("HIGH"));
        var otherId = await SeedAsync(app, ScanSource.CI, "CVE-2026-5151", FindingStatus.Open);

        await ScanAsync(app, otherId);

        using var scope = app.Services.CreateScope();
        var created = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.AsNoTracking().SingleAsync(f => f.ExternalId == Cve);
        Assert.Equal((FindingSeverity.Low, FindingSeveritySource.Advisory), (created.Severity, created.SeveritySource));
    }

    [Fact]
    public async Task FindingDetails_SayWhoRatedTheFinding()
    {
        await using var app = Start(Unrated, _ => NvdAnswer("HIGH"));
        var findingId = await SeedAsync(app, ScanSource.CI, Cve, FindingStatus.Open, severity: FindingSeverity.Unknown);
        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Dev);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "severity-source@test.example");

        Assert.All(await ReadSourcesAsync(), Assert.Null);
        await ScanAsync(app, findingId);
        Assert.All(await ReadSourcesAsync(), source => Assert.Equal("Nvd", source));

        async Task<string?[]> ReadSourcesAsync()
        {
            Guid projectId;
            using (var scope = app.Services.CreateScope())
                projectId = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.Where(f => f.Id == findingId).Select(f => f.ProjectId).SingleAsync();
            var single = await client.GetFromJsonAsync<JsonElement>($"/api/v1/findings/{findingId}");
            var global = await client.GetFromJsonAsync<JsonElement>("/api/v1/findings");
            var ofProject = await client.GetFromJsonAsync<JsonElement>($"/api/v1/projects/{projectId}/findings");
            return [.. new[] { single, global.GetProperty("items")[0], ofProject.GetProperty("items")[0] }.Select(f => f.GetProperty("severitySource").GetString())];
        }
    }

    [Fact]
    public async Task Scan_KeepsTheStoredSeverityWhenNvdFails()
    {
        await using var app = Start(Unrated, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var findingId = await SeedAsync(app, ScanSource.SbomImport, Cve, FindingStatus.Open);

        var (finding, summary) = await ScanAsync(app, findingId);

        Assert.Equal(FindingSeverity.High, finding.Severity);
        Assert.Equal((1, 0), (summary.GetProperty("highFindings").GetInt32(), summary.GetProperty("unknownFindings").GetInt32()));
    }

    [Fact]
    public async Task RatingArrivesAfterThePause_AlthoughThePackageIsStillCached()
    {
        var clock = new SkippingClock();
        var failing = true;
        var requests = 0;
        await using var app = Start(Unrated, _ =>
        {
            requests++;
            return failing ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : NvdAnswer("HIGH");
        }, clock);
        var findingId = await SeedAsync(app, ScanSource.SbomImport, Cve, FindingStatus.Open, severity: FindingSeverity.Unknown);

        Assert.Equal(FindingSeverity.Unknown, (await ScanAsync(app, findingId)).Finding.Severity);
        failing = false;
        Assert.Equal(FindingSeverity.Unknown, (await ScanAsync(app, findingId)).Finding.Severity);
        Assert.Equal(1, requests);
        clock.Now += TimeSpan.FromMinutes(31);
        Assert.Equal(FindingSeverity.High, (await ScanAsync(app, findingId)).Finding.Severity);
    }

    private static Feed Unrated => new(new FeedAdvisory(Cve, FindingSeverity.Unknown, null, Cve));

    private static HttpResponseMessage NvdAnswer(string severity) => new(HttpStatusCode.OK)
    {
        Content = new StringContent($$$"""{"vulnerabilities":[{"cve":{"id":"{{{Cve}}}","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"baseSeverity":"{{{severity}}}"}}]} } }]}""")
    };

    private static async Task<(Finding Finding, JsonElement Summary)> ScanAsync(WebApplicationFactory<Program> app, Guid findingId)
    {
        using var scope = app.Services.CreateScope();
        Assert.True((await scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(CancellationToken.None)).LockAcquired);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var summary = await db.Scans.Where(s => s.Source == ScanSource.ActiveScan).OrderByDescending(s => s.ScannedAt).Select(s => s.SummaryJson).FirstAsync();
        return (await db.Findings.AsNoTracking().SingleAsync(f => f.Id == findingId), JsonDocument.Parse(summary).RootElement);
    }

    private WebApplicationFactory<Program> Start(IVulnerabilityFeedClient feed, Func<HttpRequestMessage, HttpResponseMessage>? nvd = null,
        TimeProvider? clock = null) => root.WithWebHostBuilder(builder =>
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
            if (nvd is null) return;
            services.PostConfigure<ScanningOptions>(o => o.NvdEnabled = true);
            services.AddHttpClient(NvdRatings.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new NvdHandler(nvd));
            if (clock is not null)
                services.AddSingleton(sp => ActivatorUtilities.CreateInstance<NvdRatings>(sp, clock));
        });
    });

    private static async Task<Guid> SeedAsync(WebApplicationFactory<Program> app, ScanSource baseline, string externalId, FindingStatus status, string? fixedVersion = null,
        FindingSeverity severity = FindingSeverity.High)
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
            Severity = severity, FixedVersion = fixedVersion, Status = status, FirstSeenAt = now, LastSeenAt = now
        };
        db.AddRange(project, scan, package, finding,
            new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        await db.SaveChangesAsync();
        return finding.Id;
    }

    private sealed class NvdHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class SkippingClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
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
