using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Services.PackageScoring;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.5. The answers have the form that deps.dev, npm and NuGet gave on 2027-01-02.</summary>
public sealed class PackageScoreSyncTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private readonly PublicServers _servers = new();
    private readonly Notifier _notifier = new();

    protected override void ConfigureServices(IServiceCollection services)
    {
        services.AddHttpClient("PackageScoring").ConfigurePrimaryHttpMessageHandler(() => _servers);
        services.RemoveAll<IPackageScoreNotifier>();
        services.AddSingleton<IPackageScoreNotifier>(_notifier);
    }

    private static Package NewPackage(string ecosystem, string name, string version = "1.0.0") => new() { Id = Guid.NewGuid(), Ecosystem = ecosystem, Name = name, Version = version, License = "MIT" };

    private async Task<Project> SeedAsync(string slug, ScanSource source, params Package[] packages)
    {
        var (project, scan) = NewProject(slug);
        scan.Source = source;
        await SeedAsync(project, scan);
        foreach (var package in packages)
            await WithDbAsync(async db =>
            {
                if (!await db.Packages.AnyAsync(p => p.Id == package.Id)) db.Packages.Add(package);
                db.ProjectDependencies.Add(new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
                return await db.SaveChangesAsync();
            });
        return project;
    }

    private async Task<PackageScoreSyncResult> RunAsync()
    {
        using var scope = App.Services.CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<PackageScoreSyncService>().RunOnceAsync(default))!;
    }

    private Task<PackageScore> ScoreAsync(Package package) => WithDbAsync(db => db.PackageScores.AsNoTracking().SingleAsync(s => s.PackageId == package.Id));

    private Task AgeAsync(int hours) => WithDbAsync(db => db.PackageScores.ExecuteUpdateAsync(s => s.SetProperty(x => x.CheckedAt, Now.AddHours(-hours))));

    private async Task<JsonElement> GetAsync(string address)
    {
        using var dev = Client(AuthRoles.Dev);
        return await dev.GetFromJsonAsync<JsonElement>(address);
    }

    [Fact]
    public async Task AllEcosystems_AreScoredTheSame_WhereverThePackageCameFrom()
    {
        Package[] packages =
        [
            NewPackage("nuget", "Acme.Json"), NewPackage("npm", "@acme/core"), NewPackage("pypi", "acme"), NewPackage("maven", "org.acme:core"),
            NewPackage("go", "github.com/acme/core"), NewPackage("cargo", "acme")
        ];
        foreach (var p in packages) _servers.Publish(p.Ecosystem, p.Name, p.Ecosystem == "go" ? "v1.0.0" : "1.0.0");
        _servers.Answers["api.npmjs.org/downloads/point/last-month/%40acme/core"] = """{"downloads":1000,"package":"@acme/core"}""";
        _servers.Answers["azuresearch-usnc.nuget.org/query?q=packageid%3AAcme.Json&prerelease=false&take=1"] = """{"data":[{"id":"Acme.Json","totalDownloads":10000000}]}""";
        var scanned = await SeedAsync("scanned", ScanSource.CI, packages);
        var imported = await SeedAsync("imported", ScanSource.SbomImport, packages);

        Assert.Equal((6, 6, 0, 0), await RunAsync() is var r ? (r.Due, r.Scored, r.NotFound, r.Errors) : default);

        foreach (var package in packages)
        {
            var score = await ScoreAsync(package);
            Assert.True(score.Status == PackageScoreStatus.Ok, $"{package.Ecosystem}: {score.Status} {score.LastError}");
            // No vulnerability (100), and the two security checks of the Scorecard (10 and 0) for 30%. A check with -1 does not count.
            Assert.Equal((85, 92, 75), ((int)score.SecurityScore!, (int)score.ActivityScore!, (int)score.QualityScore!));
            Assert.Equal((6.5m, 800, 100, "https://github.com/acme/core"), (score.ScorecardScore, score.StarsCount, score.ForksCount, score.SourceRepoUrl));
        }
        Assert.Equal(1000, (await ScoreAsync(packages[1])).MonthlyDownloads);
        Assert.InRange((await ScoreAsync(packages[0])).MonthlyDownloads!.Value, 250_000, 300_000); // Ten million in three years.
        // All of them come from one repository.
        Assert.Single(_servers.Requests, u => u.Contains("/projects/", StringComparison.Ordinal));
        Assert.DoesNotContain(_servers.Requests, u => u.Contains("scanned", StringComparison.Ordinal) || u.Contains("imported", StringComparison.Ordinal));

        var (first, second) = (await GetAsync($"/api/v1/projects/{scanned.Id}/score-summary"), await GetAsync($"/api/v1/projects/{imported.Id}/score-summary"));
        Assert.Equal(first.GetRawText(), second.GetRawText());
        Assert.Equal((6, 6, 85), (first.GetProperty("scoredPackages").GetInt32(), first.GetProperty("totalPackages").GetInt32(), first.GetProperty("security").GetInt32()));
        Assert.Equal(5, first.GetProperty("worstPackages").GetArrayLength());

        // Nothing is due again.
        _servers.Requests.Clear();
        Assert.Equal(0, (await RunAsync()).Due);
        Assert.Empty(_servers.Requests);
        using var dev = Client(AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.NotFound, (await dev.GetAsync($"/api/v1/projects/{Guid.NewGuid()}/score-summary")).StatusCode);
    }

    [Fact]
    public async Task APrivatePackage_OnlyHasASecurityScore()
    {
        var secret = NewPackage("npm", "our-own");
        var project = await SeedAsync("private", ScanSource.CI, secret);
        Assert.Equal(1, (await RunAsync()).NotFound);
        var score = await ScoreAsync(secret);
        Assert.Equal((PackageScoreStatus.NotFound, (short?)100, (short?)null, (short?)null, (short?)null, (short?)100),
            (score.Status, score.SecurityScore, score.ActivityScore, score.PopularityScore, score.QualityScore, score.OverallScore));
        Assert.Equal(JsonValueKind.Null, (await GetAsync($"/api/v1/projects/{project.Id}/score-summary")).GetProperty("activity").ValueKind);
    }

    [Fact]
    public async Task NewVulnerabilities_CountAtOnce_AndOneAdvisoryCountsOnce()
    {
        var package = NewPackage("npm", "left");
        _servers.Publish("npm", "left", "1.0.0");
        var (one, two) = (await SeedAsync("one", ScanSource.CI, package), await SeedAsync("two", ScanSource.CI, package));
        await RunAsync();

        Finding Found(Project project, string id, string alias, FindingType type = FindingType.Vulnerability) => new()
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, ExternalId = id, Aliases = [alias], Type = type, Severity = FindingSeverity.Critical,
            Status = FindingStatus.Open, FirstSeenAt = Now, LastSeenAt = Now
        };
        await SeedAsync(Found(one, "GHSA-1", "CVE-2026-1"), Found(two, "CVE-2026-1", "GHSA-1"), Found(one, "GPL-3.0", "", FindingType.License));
        var before = await WithDbAsync(db => db.Findings.AsNoTracking().OrderBy(f => f.Id).Select(f => new { f.Id, f.Status, f.LastSeenAt, f.Severity }).ToListAsync());
        _servers.Requests.Clear();
        await RunAsync();
        Assert.Empty(_servers.Requests);
        Assert.Equal((short)64, (await ScoreAsync(package)).SecurityScore); // (100 - 30) * 70% + 50 * 30%
        Assert.Equal(before, await WithDbAsync(db => db.Findings.AsNoTracking().OrderBy(f => f.Id).Select(f => new { f.Id, f.Status, f.LastSeenAt, f.Severity }).ToListAsync()));

        // Known to be exploited, which only the signal says.
        await SeedAsync(new ExploitationSignal { Id = Guid.NewGuid(), ProjectId = one.Id, AdvisoryId = "CVE-2026-1", Ids = ["CVE-2026-1"], Source = ExploitationSignal.CisaKev, RaisedAt = Now });
        await RunAsync();
        Assert.Equal((short)57, (await ScoreAsync(package)).SecurityScore);
        await SeedAsync(Found(one, "MAL-2026-1", ""));
        await RunAsync();
        Assert.Equal((short)0, (await ScoreAsync(package)).SecurityScore);
        // A project is never shown as safer than its own grade.
        Assert.Equal(0, (await GetAsync($"/api/v1/projects/{two.Id}/score-summary")).GetProperty("security").GetInt32());
    }

    [Fact]
    public async Task AHostThatIsBusy_IsLeftAlone_AndAFailureKeepsTheLastValues()
    {
        var package = NewPackage("npm", "left");
        _servers.Publish("npm", "left", "1.0.0");
        await SeedAsync("busy", ScanSource.CI, package);
        await RunAsync();
        var good = await ScoreAsync(package);

        await AgeAsync(49);
        _servers.Fail["api.deps.dev"] = HttpStatusCode.InternalServerError;
        Assert.Equal(1, (await RunAsync()).Errors);
        var failed = await ScoreAsync(package);
        Assert.Equal((PackageScoreStatus.Error, good.QualityScore, good.OverallScore, "api.deps.dev: HTTP 500"), (failed.Status, failed.QualityScore, failed.OverallScore, failed.LastError));

        // A failed one is tried again sooner.
        await AgeAsync(7);
        await SeedAsync("more", ScanSource.CI, [.. Enumerable.Range(0, 20).Select(i => NewPackage("pypi", "p" + i))]);
        _servers.Fail["api.deps.dev"] = HttpStatusCode.TooManyRequests;
        _servers.Requests.Clear();
        var result = await RunAsync();
        Assert.Equal((21, 0, 0, 1), (result.Due, result.Scored, result.Errors, result.PausedHosts));
        // Four at a time, and each tries twice.
        Assert.InRange(_servers.Requests.Count(u => u.Contains("deps.dev", StringComparison.Ordinal)), 2, 8);
        Assert.Equal(1, await WithDbAsync(db => db.PackageScores.CountAsync()));

        _servers.Fail.Clear();
        _servers.Fail["api.npmjs.org"] = HttpStatusCode.BadGateway;
        await RunAsync();
        Assert.Equal((PackageScoreStatus.Ok, "api.npmjs.org: HTTP 502"), await ScoreAsync(package) is var s ? (s.Status, s.LastError) : default);
    }

    [Fact]
    public async Task Settings_BelongToAdmins_AndSwitchEverythingOff()
    {
        var package = NewPackage("npm", "left");
        _servers.Publish("npm", "left", "1.0.0");
        var project = await SeedAsync("settings", ScanSource.CI, package);
        await RunAsync();
        using var admin = Client(AuthRoles.Admin);
        using var dev = Client(AuthRoles.Dev);
        const string address = "/api/v1/package-scoring/settings";
        Assert.True((await GetAsync(address)).GetProperty("enabled").GetBoolean());
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PutAsJsonAsync(address, new { enabled = false, depsDevEnabled = true, registryDownloadsEnabled = true })).StatusCode);

        var list = $"/api/v1/projects/{project.Id}/dependencies";
        var item = (await GetAsync(list + "?maxScore=100&sort=quality")).GetProperty("items")[0];
        Assert.Equal(85, item.GetProperty("score").GetProperty("security").GetInt32());
        Assert.NotEqual(0, item.GetProperty("score").GetProperty("factors").GetProperty("quality").GetArrayLength());
        Assert.Equal(0, (await GetAsync(list + "?maxScore=10")).GetProperty("totalCount").GetInt32());
        Assert.Equal(1, (await GetAsync("/api/v1/packages/search?sort=score")).GetProperty("totalCount").GetInt32());
        foreach (var bad in new[] { "sort=name", "maxScore=101" })
            Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync($"{list}?{bad}")).StatusCode);

        // Without the public sources, nothing is asked.
        Assert.True((await admin.PutAsJsonAsync(address, new { enabled = true, depsDevEnabled = false, registryDownloadsEnabled = false })).IsSuccessStatusCode);
        await AgeAsync(49);
        _servers.Requests.Clear();
        await RunAsync();
        Assert.Empty(_servers.Requests);
        Assert.Equal((PackageScoreStatus.Partial, (short?)100, (short?)null), await ScoreAsync(package) is var s ? (s.Status, s.SecurityScore, s.QualityScore) : default);

        Assert.True((await admin.PutAsJsonAsync(address, new { enabled = false, depsDevEnabled = true, registryDownloadsEnabled = true })).IsSuccessStatusCode);
        Assert.NotNull((await RunAsync()).SkippedReason);
        Assert.Equal("Skipped", await WithDbAsync(db => db.Database.SqlQuery<string>($"""SELECT "Status" AS "Value" FROM job_runs WHERE "JobName" = 'PackageScoreSync' ORDER BY "StartedAt" DESC LIMIT 1""").SingleAsync()));
        Assert.False((await GetAsync($"/api/v1/projects/{project.Id}/score-summary")).GetProperty("enabled").GetBoolean());
        Assert.Equal(JsonValueKind.Null, (await GetAsync(list)).GetProperty("items")[0].GetProperty("score").ValueKind);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync(list + "?sort=score")).StatusCode);
        Assert.Equal(2, await WithDbAsync(db => db.AuditLogs.CountAsync(a => a.Action == "PackageScoring.SettingsUpdated")));
    }

    [Fact]
    public async Task AnUpload_AsksForScores_OnlyWhenItBringsNewPackages()
    {
        var (project, scan) = NewProject("uploads");
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);
        async Task ImportAsync()
        {
            using var form = new MultipartFormDataContent
            {
                { new ByteArrayContent(Encoding.UTF8.GetBytes("""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"left","version":"1.0.0","purl":"pkg:npm/left@1.0.0"}]}""")), "file", "sbom.json" }
            };
            var response = await admin.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
        }

        await ImportAsync();
        Assert.Equal(["SbomImport"], _notifier.Triggers);
        _servers.Publish("npm", "left", "1.0.0");
        await RunAsync();
        await ImportAsync();
        Assert.Single(_notifier.Triggers);
    }

    private sealed class Notifier : IPackageScoreNotifier
    {
        public ConcurrentQueue<string> Triggers { get; } = [];
        public bool Requested(string trigger)
        {
            Triggers.Enqueue(trigger);
            return true;
        }
    }

    private sealed class PublicServers : HttpMessageHandler
    {
        /// <summary>By host and path. Anything else is not found.</summary>
        public ConcurrentDictionary<string, string> Answers { get; } = new();
        public ConcurrentDictionary<string, HttpStatusCode> Fail { get; } = new();
        public ConcurrentQueue<string> Requests { get; } = new();

        public void Publish(string ecosystem, string name, string version)
        {
            var package = $"api.deps.dev/v3/systems/{ecosystem}/packages/{Uri.EscapeDataString(name)}";
            static string Day(int ago) => Now.AddDays(-ago).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
            Answers[package] = $$"""{"versions":[{"publishedAt":"{{Day(1096)}}"},{"isDeprecated":true,"deprecatedReason":"Unlisted"},{"publishedAt":"{{Day(5)}}"}]}""";
            Answers[$"{package}/versions/{version}"] = """
                {"publishedAt":"2023-11-02T15:23:08Z","isDeprecated":false,"deprecatedReason":"","licenses":["MIT"],
                 "links":[{"label":"SOURCE_REPO","url":"git+https://github.com/acme/core.git"}],
                 "relatedProjects":[{"projectKey":{"id":"github.com/acme/core"},"relationType":"ISSUE_TRACKER"},{"projectKey":{"id":"github.com/acme/core"},"relationType":"SOURCE_REPO"}]}
                """;
            Answers["api.deps.dev/v3/projects/github.com%2Facme%2Fcore"] = """
                {"starsCount":800,"forksCount":100,"scorecard":{"overallScore":6.5,"checks":[
                  {"name":"Security-Policy","score":10},{"name":"Token-Permissions","score":0},{"name":"Signed-Releases","score":-1},
                  {"name":"Maintained","score":8},{"name":"Code-Review","score":7},{"name":"Packaging","score":-1}]}}
                """;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.Host + request.RequestUri.PathAndQuery;
            Requests.Enqueue(url);
            if (Fail.TryGetValue(request.RequestUri.Host, out var status))
            {
                var failure = new HttpResponseMessage(status);
                failure.Headers.RetryAfter = new(TimeSpan.Zero);
                return Task.FromResult(failure);
            }
            return Task.FromResult(Answers.TryGetValue(url, out var json)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("package not found") });
        }

        /// <summary>The factory throws handlers away after a while. This one is for the whole test.</summary>
        protected override void Dispose(bool disposing) { }
    }
}
