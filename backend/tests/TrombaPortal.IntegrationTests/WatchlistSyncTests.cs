using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using TrombaPortal.Modules.Scanning.Services.Watchlist;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Covers acceptance criteria 1–14 of plan/specs/watchlist.md using recorded HTTP answers and a fake clock.</summary>
public sealed class WatchlistSyncTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string _schema = "wl_sync_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-wl-");
    private string _baseConnection = null!;
    private string _connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _baseConnection = scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString()!;
        _connection = new NpgsqlConnectionStringBuilder(_baseConnection)
        {
            SearchPath = _schema,
            Pooling = false
        }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
    }

    public async Task DisposeAsync()
    {
        if (_keys.Exists) _keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA IF EXISTS {_schema} CASCADE");
    }

    private async Task ExecuteAsync(string sqlText)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        await new NpgsqlCommand(sqlText, conn).ExecuteNonQueryAsync();
    }

    private sealed class FakeClock(DateTimeOffset initial) : TimeProvider
    {
        private long _ticks = initial.UtcTicks;

        public DateTimeOffset Now
        {
            get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
            set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
        }

        public void Advance(TimeSpan delta) => Interlocked.Add(ref _ticks, delta.Ticks);

        public override DateTimeOffset GetUtcNow() => Now;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime > TimeSpan.Zero) Advance(dueTime);
            return System.CreateTimer(callback, state, TimeSpan.FromMilliseconds(1), Timeout.InfiniteTimeSpan);
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private WebApplicationFactory<Program> CreateApp(
        FakeClock clock,
        Func<HttpRequestMessage, HttpResponseMessage>? nvdHandler = null,
        Func<HttpRequestMessage, HttpResponseMessage>? euvdHandler = null,
        Func<HttpRequestMessage, HttpResponseMessage>? feedsHandler = null,
        Func<HttpRequestMessage, HttpResponseMessage>? azdoHandler = null,
        bool nvdEnabled = true,
        bool euvdEnabled = true) =>
        root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            foreach (var job in new[]
            {
                "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines",
                "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "WatchlistSync"
            })
            {
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            }

            builder.ConfigureServices(services =>
            {
                services.RemoveAll<TimeProvider>();
                services.AddSingleton<TimeProvider>(clock);
                services.PostConfigure<ScanningOptions>(o =>
                {
                    o.NvdEnabled = nvdEnabled;
                    o.EuvdEnabled = euvdEnabled;
                });

                services.AddHttpClient(NvdRatings.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(nvdHandler ?? (_ => NvdJson())));
                services.AddHttpClient(EuvdClient.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(euvdHandler ?? (req =>
                        req.RequestUri!.AbsolutePath.Contains("kev/dump") ? Json("[]")
                        : req.RequestUri!.AbsolutePath.Contains("enisaid") ? new HttpResponseMessage(HttpStatusCode.NotFound)
                        : EuvdSearchJson())));
                services.AddHttpClient(HttpVulnerabilityFeedClient.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(feedsHandler ?? (_ => CisaKevJson())));
                if (azdoHandler is not null)
                {
                    services.AddHttpClient(AzureDevOpsConnector.HttpClientName)
                        .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(azdoHandler));
                }
            });
        });

    // AC #1
    [Fact]
    public async Task RuleKeycloak_MergesNvdAndEuvdIntoOneAdvisory_SecondRunAddsNothing()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(NvdItem("CVE-2026-1001", "Keycloak authentication bypass in admin console", "HIGH", 8.2m, t0.AddDays(-2))),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(EuvdItem("EUVD-2026-9001", "CVE-2026-1001\n", "Keycloak auth bypass", "Red Hat", "Keycloak", 7.8m, "3.1", t0.AddDays(-2))));

        await SeedRuleAsync(app, "keycloak", t0, createWorkItem: true);

        var run1 = await RunWatchlistAsync(app);
        Assert.True(run1.LockAcquired);
        Assert.Equal(1, run1.AdvisoriesChanged);
        Assert.Empty(run1.FailedSources);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var adv = Assert.Single(await db.SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-1001", adv.ExternalId);
            Assert.Contains("EUVD-2026-9001", adv.Aliases);
            Assert.Contains("Nvd", adv.Sources);
            Assert.Contains("Euvd", adv.Sources);
            Assert.Equal(FindingSeverity.High, adv.Severity);
            Assert.Equal(8.2m, adv.CvssScore); // NVD rating wins over EUVD
        }

        // Second identical run adds no row, event, or work item.
        clock.Advance(TimeSpan.FromHours(6));
        int eventsBefore;
        using (var scope = app.Services.CreateScope())
        {
            eventsBefore = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().OutboxMessages.CountAsync();
        }

        var run2 = await RunWatchlistAsync(app);
        Assert.Equal(0, run2.AdvisoriesChanged);
        Assert.Equal(0, run2.EventsEnqueued);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Single(await db.SystemAdvisories.ToListAsync());
            Assert.Equal(eventsBefore, await db.OutboxMessages.CountAsync());
        }
    }

    // AC #2
    [Fact]
    public async Task AdvisoryWithOnlyGhsa_LaterGetsCve_UpgradesSingleRowToCve()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var hasCveNow = false;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(EuvdItem(
                    "EUVD-2026-2001",
                    hasCveNow ? "GHSA-aaaa-bbbb-cccc\nCVE-2026-2001\n" : "GHSA-aaaa-bbbb-cccc\n",
                    "Keycloak privilege escalation",
                    "Red Hat",
                    "Keycloak",
                    8.5m,
                    "3.1",
                    t0.AddDays(-1))));

        await SeedRuleAsync(app, "keycloak", t0);

        await RunWatchlistAsync(app);
        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("GHSA-aaaa-bbbb-cccc", adv.ExternalId);
            Assert.Contains("EUVD-2026-2001", adv.Aliases);
        }

        hasCveNow = true;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-2001", adv.ExternalId);
            Assert.Contains("GHSA-aaaa-bbbb-cccc", adv.Aliases);
            Assert.Contains("EUVD-2026-2001", adv.Aliases);
        }
    }

    // AC #3
    [Fact]
    public async Task EuOnlyExploitedCve_IsStoredWhateverSeverity_WithoutTouchingFindingsSlaOrCraSignals()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(),
            euvdHandler: req =>
            {
                if (req.RequestUri!.AbsolutePath.Contains("kev/dump"))
                {
                    return Json($$"""[{"cveId":"CVE-2026-3001","euvdId":"EUVD-2026-3001","dateAdded":"{{t0:yyyy-MM-dd}}","sources":["enisa_eu"]}]""");
                }
                if (req.RequestUri!.AbsolutePath.Contains("enisaid"))
                {
                    return Json(EuvdItemJson("EUVD-2026-3001", "CVE-2026-3001\n", "Keycloak exploited flaw", "Red Hat", "Keycloak", 3.1m, "3.1", t0.AddDays(-1)));
                }
                return EuvdSearchJson();
            });

        // Seed an unrelated project + finding with the same CVE ID to prove watchlist never mutates findings, SLA, or CRA signals.
        Guid findingId;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var project = new Project { Id = Guid.NewGuid(), Slug = "demo-proj", Name = "Demo", CreatedAt = t0 };
            var pkg = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "keycloak-js", Version = "1.0.0" };
            var finding = new Finding
            {
                Id = Guid.NewGuid(), Project = project, Package = pkg, Type = FindingType.Vulnerability,
                ExternalId = "CVE-2026-3001", Severity = FindingSeverity.Low, IsKev = false,
                Status = FindingStatus.Open, FirstSeenAt = t0, LastSeenAt = t0
            };
            findingId = finding.Id;
            db.AddRange(project, pkg, finding);
            await db.SaveChangesAsync();
        }

        // Rule requires Critical severity, yet Low EU-only exploited CVE must still match (§3.4.4).
        await SeedRuleAsync(app, "keycloak", t0, minSeverity: FindingSeverity.Critical);

        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var adv = Assert.Single(await db.SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-3001", adv.ExternalId);
            Assert.True(adv.IsKev);
            Assert.Equal(FindingSeverity.Low, adv.Severity);
            Assert.Contains("EnisaKev", adv.Sources);

            var finding = await db.Findings.AsNoTracking().SingleAsync(f => f.Id == findingId);
            Assert.False(finding.IsKev);
            Assert.Empty(await db.ExploitationSignals.AsNoTracking().ToListAsync());
        }
    }

    // AC #4
    [Fact]
    public async Task WholeWordMatching_IisDoesNotMatchThisOrId_MicrosoftIisRequiresBothWords()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(
                    // Contains "this" (not whole-word "iis") and "iis" only inside a fake ID alias -> must NOT match
                    EuvdItem("EUVD-2026-4001", "CVE-2026-4001\n", "This server has a flaw", "Acme", "WebServer", 8.0m, "3.1", t0),
                    // Contains only "Microsoft" -> must NOT match "microsoft iis"
                    EuvdItem("EUVD-2026-4002", "CVE-2026-4002\n", "Microsoft Exchange bug", "Microsoft", "Exchange", 8.0m, "3.1", t0),
                    // Contains only "IIS" (not Microsoft) -> matches "iis" only, not "microsoft iis"
                    EuvdItem("EUVD-2026-4003", "CVE-2026-4003\n", "Standalone IIS module flaw", "OtherVendor", "IIS", 8.0m, "3.1", t0),
                    // Contains both "Microsoft" and "IIS" -> matches "microsoft iis"
                    EuvdItem("EUVD-2026-4004", "CVE-2026-4004\n", "Remote code execution in Microsoft IIS", "Microsoft", "IIS", 9.1m, "3.1", t0)));

        // Rule 1 created first: "microsoft iis"; Rule 2 created second: "iis"
        await SeedRuleAsync(app, "microsoft iis", t0.AddMinutes(-2));
        await SeedRuleAsync(app, "iis", t0.AddMinutes(-1));

        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var advisories = await db.SystemAdvisories.AsNoTracking().OrderBy(a => a.ExternalId).ToListAsync();
            Assert.Equal(["CVE-2026-4003", "CVE-2026-4004"], advisories.Select(a => a.ExternalId));
            Assert.Equal("iis", advisories[0].MatchedKeyword);
            Assert.Equal("microsoft iis", advisories[1].MatchedKeyword);
        }
    }

    // AC #5
    [Fact]
    public async Task EuvdZeroScoreWithoutVersion_CountsAsNoRating_ThenMatchesWhenRatingArrives()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var rated = false;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(EuvdItem(
                    "EUVD-2026-5001",
                    "CVE-2026-5001\n",
                    "PostgreSQL planner flaw",
                    "PostgreSQL",
                    "PostgreSQL",
                    rated ? 8.1m : 0.0m,
                    rated ? "3.1" : null,
                    t0.AddDays(-1))));

        await SeedRuleAsync(app, "postgresql", t0);

        await RunWatchlistAsync(app);
        using (var scope = app.Services.CreateScope())
        {
            Assert.Empty(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.ToListAsync());
        }

        rated = true;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-5001", adv.ExternalId);
            Assert.Equal(FindingSeverity.High, adv.Severity);
            Assert.Equal(8.1m, adv.CvssScore);
        }
    }

    // AC #6
    [Fact]
    public async Task OldCveEditedYesterday_IsIgnored_ButNewlyExploitedOldCve_IsStored()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(
                NvdItem("CVE-2019-6001", "Old PostgreSQL bug edited yesterday", "CRITICAL", 9.8m, t0.AddYears(-7))),
            feedsHandler: _ => CisaKevJson(
                CisaKevItem("CVE-2019-6002", "PostgreSQL", "PostgreSQL", "Old PostgreSQL bug exploited yesterday", "Exploited in wild", t0.AddDays(-1))));

        await SeedRuleAsync(app, "postgresql", t0);

        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2019-6002", adv.ExternalId);
            Assert.True(adv.IsKev);
        }
    }

    // AC #7
    [Fact]
    public async Task WhenNvdFails_EuvdMatchesAreKept_RunIsFailedNamingNvd_NextRunAsksNvdFromLastSuccess()
    {
        var t1 = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t1);
        var failNvd = false;
        var nvdStartDates = new List<DateTimeOffset>();

        await using var app = CreateApp(
            clock,
            nvdHandler: req =>
            {
                var q = HttpUtility.ParseQueryString(req.RequestUri!.Query);
                if (DateTimeOffset.TryParse(q["lastModStartDate"], out var s)) nvdStartDates.Add(s);
                return failNvd ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : NvdJson();
            },
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(failNvd
                    ? [EuvdItem("EUVD-2026-7001", "CVE-2026-7001\n", "Keycloak flaw during NVD outage", "Red Hat", "Keycloak", 8.0m, "3.1", clock.Now)]
                    : []));

        var rule = await SeedRuleAsync(app, "keycloak", t1);

        // Run 1: NVD succeeds -> LastSucceededAt = t1
        var run1 = await RunWatchlistAsync(app);
        Assert.Empty(run1.FailedSources);

        // Run 2 at t2: NVD fails, EUVD succeeds with a match
        clock.Advance(TimeSpan.FromDays(5));
        failNvd = true;
        var run2 = await RunWatchlistAsync(app);
        Assert.Contains("NVD", run2.FailedSources);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var adv = Assert.Single(await db.SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-7001", adv.ExternalId);

            var jobRun = await scope.ServiceProvider.GetRequiredService<JobRunner>().JobRuns
                .Where(r => r.JobName == "WatchlistSync")
                .OrderByDescending(r => r.StartedAt)
                .FirstAsync();
            Assert.Equal("Failed", jobRun.Status);
            Assert.Contains("NVD", jobRun.ErrorMessage, StringComparison.OrdinalIgnoreCase);

            var nvdState = await db.WatchlistSyncStates.AsNoTracking()
                .SingleAsync(s => s.RuleId == rule.Id && s.Source == WatchlistSource.Nvd);
            Assert.Equal(t1, nvdState.LastSucceededAt);
            Assert.False(string.IsNullOrEmpty(nvdState.LastError));
        }

        // Run 3 after 30-min NVD pause: NVD recovers and asks from t1 - 1 day (NOT t2)
        clock.Advance(TimeSpan.FromHours(1));
        failNvd = false;
        nvdStartDates.Clear();
        var run3 = await RunWatchlistAsync(app);
        Assert.Empty(run3.FailedSources);
        var askedSince = Assert.Single(nvdStartDates);
        Assert.Equal(t1.AddDays(-1), askedSince);
    }

    // AC #8
    [Fact]
    public async Task GapOf200Days_SplitsIntoTwoNvdWindows_NoneLongerThan120Days()
    {
        var tNow = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(tNow);
        var windows = new List<(DateTimeOffset Start, DateTimeOffset End)>();

        await using var app = CreateApp(
            clock,
            nvdHandler: req =>
            {
                var q = HttpUtility.ParseQueryString(req.RequestUri!.Query);
                windows.Add((DateTimeOffset.Parse(q["lastModStartDate"]!), DateTimeOffset.Parse(q["lastModEndDate"]!)));
                return NvdJson();
            },
            euvdEnabled: false);

        var rule = await SeedRuleAsync(app, "keycloak", tNow.AddDays(-250));
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            // LastSucceededAt = tNow - 199 days -> with 1-day overlap, since = tNow - 200 days.
            db.WatchlistSyncStates.Add(new WatchlistSyncState
            {
                RuleId = rule.Id,
                Source = WatchlistSource.Nvd,
                LastSucceededAt = tNow.AddDays(-199)
            });
            await db.SaveChangesAsync();
        }

        await RunWatchlistAsync(app);

        Assert.Equal(2, windows.Count);
        Assert.All(windows, w => Assert.True(w.End - w.Start <= TimeSpan.FromDays(120)));
        Assert.Equal(tNow.AddDays(-200), windows[0].Start);
        Assert.Equal(tNow, windows[^1].End);
    }

    // AC #9
    [Fact]
    public async Task WatchlistAndScanConcurrentNvdRequests_AreAtLeast6SecondsApart()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var timestamps = new List<DateTimeOffset>();
        var gate = new object();

        await using var app = CreateApp(
            clock,
            nvdHandler: _ =>
            {
                lock (gate) timestamps.Add(clock.Now);
                return NvdJson();
            },
            euvdEnabled: false);

        await SeedRuleAsync(app, "keycloak", t0);
        await SeedRuleAsync(app, "postgresql", t0.AddSeconds(1));

        var nvd = app.Services.GetRequiredService<NvdRatings>();

        var watchlistTask = Task.Run(() => RunWatchlistAsync(app));
        var scanTask = Task.Run(() => nvd.GetAsync(["CVE-2026-9001", "CVE-2026-9002"], _ => Task.FromResult<string?>(null), CancellationToken.None));

        await Task.WhenAll(watchlistTask, scanTask);

        Assert.Equal(3, timestamps.Count);
        var ordered = timestamps.Order().ToList();
        for (var i = 1; i < ordered.Count; i++)
        {
            Assert.True(ordered[i] - ordered[i - 1] >= TimeSpan.FromSeconds(6));
        }
    }

    // AC #10
    [Fact]
    public async Task FirstRunWith40Matches_RecordsOneEventAndNoWorkItem_LaterMatchCreatesEventAndWorkItemInRuleAreaPath()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var runNumber = 1;
        string? capturedAreaPath = null;
        string? capturedTags = null;
        var azdoCreates = 0;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ =>
            {
                if (runNumber == 1)
                {
                    var items = Enumerable.Range(1, 40)
                        .Select(i => NvdItem($"CVE-2026-{10000 + i}", $"Keycloak issue #{i}", "HIGH", 7.5m, t0.AddDays(-2)))
                        .ToArray();
                    return NvdJson(items);
                }

                return NvdJson(NvdItem("CVE-2026-10999", "Keycloak brand new critical bug", "CRITICAL", 9.8m, clock.Now));
            },
            euvdEnabled: false,
            azdoHandler: req =>
            {
                if (req.RequestUri!.AbsolutePath.Contains("/wiql"))
                {
                    return Json("""{"workItems":[]}""");
                }

                azdoCreates++;
                var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                using var doc = JsonDocument.Parse(body);
                foreach (var op in doc.RootElement.EnumerateArray())
                {
                    var path = op.GetProperty("path").GetString();
                    if (path == "/fields/System.AreaPath") capturedAreaPath = op.GetProperty("value").GetString();
                    if (path == "/fields/System.Tags") capturedTags = op.GetProperty("value").GetString();
                }

                return Json("""{"id":777}""");
            });

        await SeedGlobalAzdoAsync(app, enabled: true);
        await SeedRuleAsync(app, "keycloak", t0, createWorkItem: true, areaPath: @"Platform\IAM", tags: "iam, keycloak-ops");

        // First run: 40 matches -> 1 first-run Portal event, 0 work item events.
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(40, await db.SystemAdvisories.CountAsync());
            var events = await db.OutboxMessages.AsNoTracking().Where(m => m.EventType == DomainEventTypes.SystemAdvisoryMatched).ToListAsync();
            var singleEvent = Assert.Single(events);
            Assert.StartsWith("watchlist-first:", singleEvent.DeduplicationKey);
            Assert.Equal(40, JsonDocument.Parse(singleEvent.PayloadJson).RootElement.GetProperty("count").GetInt32());
        }

        // Dispatch outbox -> still 0 work items created.
        await DispatchOutboxAsync(app);
        Assert.Equal(0, azdoCreates);

        // Second run: 1 new match -> 1 Portal event + 1 AzureDevOps ticket event.
        runNumber = 2;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);
        await DispatchOutboxAsync(app);

        Assert.Equal(1, azdoCreates);
        Assert.Equal(@"Platform\IAM", capturedAreaPath);
        Assert.NotNull(capturedTags);
        Assert.Contains("iam", capturedTags, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("keycloak-ops", capturedTags, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("tromba-advisory-", capturedTags, StringComparison.OrdinalIgnoreCase);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var latest = await db.SystemAdvisories.AsNoTracking().SingleAsync(a => a.ExternalId == "CVE-2026-10999");
            Assert.Equal("777", latest.WorkItemId);
            Assert.Equal(SystemAdvisoryStatus.TicketCreated, latest.Status);
            Assert.True(await db.AuditLogs.AnyAsync(a => a.Action == "SystemAdvisory.WorkItemCreated" && a.EntityId == latest.Id.ToString()));
        }
    }

    // AC #11
    [Fact]
    public async Task WhenNvdFailsInFirstRunAndAnswersInSecond_ItsMatchesGiveOneEventAndNoWorkItems()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var failNvd = true;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => failNvd
                ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : NvdJson(
                    NvdItem("CVE-2026-11001", "Keycloak already from EUVD", "HIGH", 7.5m, t0.AddDays(-1)),
                    NvdItem("CVE-2026-11002", "Keycloak NVD backlog 1", "HIGH", 7.8m, t0.AddDays(-1)),
                    NvdItem("CVE-2026-11003", "Keycloak NVD backlog 2", "HIGH", 8.0m, t0.AddDays(-1))),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(EuvdItem("EUVD-2026-11001", "CVE-2026-11001\n", "Keycloak already from EUVD", "Red Hat", "Keycloak", 7.5m, "3.1", t0.AddDays(-1))));

        await SeedRuleAsync(app, "keycloak", t0, createWorkItem: true);

        // Run 1: NVD fails, EUVD succeeds with 1 advisory.
        await RunWatchlistAsync(app);

        // Run 2 after NVD pause: NVD succeeds for the first time -> 2 new advisories, 1 first-run event for NVD, 0 ticket events.
        clock.Advance(TimeSpan.FromHours(1));
        failNvd = false;
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(3, await db.SystemAdvisories.CountAsync());
            var events = await db.OutboxMessages.AsNoTracking()
                .Where(m => m.EventType == DomainEventTypes.SystemAdvisoryMatched)
                .ToListAsync();
            Assert.Equal(2, events.Count); // 1 for EUVD first run, 1 for NVD first run
            Assert.All(events, e => Assert.StartsWith("watchlist-first:", e.DeduplicationKey));
            var nvdFirst = Assert.Single(events, e => e.DeduplicationKey!.Contains(":Nvd:"));
            Assert.Equal(2, JsonDocument.Parse(nvdFirst.PayloadJson).RootElement.GetProperty("count").GetInt32());
        }
    }

    // AC #12
    [Fact]
    public async Task TwoCvesSharingGhsa_StayTwoAdvisories_AndRestartedRuleAsksFor30DaysNotAYear()
    {
        var tNow = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(tNow);
        var nvdStartDates = new List<DateTimeOffset>();

        await using var app = CreateApp(
            clock,
            nvdHandler: req =>
            {
                var q = HttpUtility.ParseQueryString(req.RequestUri!.Query);
                if (DateTimeOffset.TryParse(q["lastModStartDate"], out var s)) nvdStartDates.Add(s);
                return NvdJson();
            },
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump")
                ? Json("[]")
                : EuvdSearchJson(
                    EuvdItem("EUVD-2026-1201", "CVE-2026-1201\nGHSA-1111-2222-3333\n", "Keycloak flaw A", "Red Hat", "Keycloak", 7.5m, "3.1", tNow.AddDays(-2)),
                    EuvdItem("EUVD-2026-1202", "CVE-2026-1202\nGHSA-1111-2222-3333\n", "Keycloak flaw B", "Red Hat", "Keycloak", 8.0m, "3.1", tNow.AddDays(-2))));

        // Seed rule that started 1 year ago with Critical severity and an old LastSucceededAt.
        var rule = await SeedRuleAsync(app, "keycloak", tNow.AddDays(-365), minSeverity: FindingSeverity.Critical);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.WatchlistSyncStates.Add(new WatchlistSyncState
            {
                RuleId = rule.Id,
                Source = WatchlistSource.Nvd,
                LastSucceededAt = tNow.AddDays(-365)
            });
            await db.SaveChangesAsync();
        }

        // Lower MinSeverity via PUT -> rule starts over, clearing sync states and setting StartedAt = tNow.
        using var admin = Client(app, AuthRoles.Admin);
        var put = await admin.PutAsJsonAsync($"/api/v1/watchlist-rules/{rule.Id}", new
        {
            minSeverity = "High",
            requireKev = false,
            createWorkItem = false,
            targetAreaPath = (string?)null,
            targetTags = (string?)null,
            isEnabled = true
        });
        put.EnsureSuccessStatusCode();

        await RunWatchlistAsync(app);

        // Restarted rule asks for 30 days (1 window), NOT 365 days!
        var askedSince = Assert.Single(nvdStartDates);
        Assert.Equal(tNow.AddDays(-30), askedSince);

        // Both CVEs sharing one GHSA stay two distinct advisories.
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var ids = await db.SystemAdvisories.AsNoTracking().OrderBy(a => a.ExternalId).Select(a => a.ExternalId).ToListAsync();
            Assert.Equal(["CVE-2026-1201", "CVE-2026-1202"], ids);
        }
    }

    // AC #13
    [Fact]
    public async Task DismissedAdvisoryThatBecomesExploited_ReturnsToNewWithEvent()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var nowExploited = false;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => NvdJson(NvdItem("CVE-2026-1301", "PostgreSQL memory corruption", "HIGH", 8.4m, t0.AddDays(-2))),
            feedsHandler: _ => nowExploited
                ? CisaKevJson(CisaKevItem("CVE-2026-1301", "PostgreSQL", "PostgreSQL", "PostgreSQL RCE", "Active exploitation", clock.Now))
                : CisaKevJson(),
            euvdEnabled: false);

        await SeedRuleAsync(app, "postgresql", t0);
        await RunWatchlistAsync(app);

        Guid advisoryId;
        using (var scope = app.Services.CreateScope())
        {
            advisoryId = (await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.SingleAsync()).Id;
        }

        // Auditor dismisses with notes.
        using var auditor = Client(app, AuthRoles.Auditor);
        var dismiss = await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new
        {
            status = "Dismissed",
            notes = "Version not in use at the time"
        });
        dismiss.EnsureSuccessStatusCode();

        // Advisory becomes known exploited on next run -> goes back to New + emits :exploited event.
        nowExploited = true;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var adv = await db.SystemAdvisories.AsNoTracking().SingleAsync(a => a.Id == advisoryId);
            Assert.Equal(SystemAdvisoryStatus.New, adv.Status);
            Assert.True(adv.IsKev);
            Assert.True(await db.OutboxMessages.AnyAsync(m => m.DeduplicationKey == $"watchlist:{advisoryId:D}:exploited"));
        }
    }

    // AC #14
    [Fact]
    public async Task WithoutGlobalAzureDevOpsIntegration_WorkItemMessageGoesToDeadLetterWithReason()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var runNumber = 1;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => runNumber == 1
                ? NvdJson()
                : NvdJson(NvdItem("CVE-2026-1401", "Keycloak unauthenticated RCE", "CRITICAL", 9.8m, clock.Now)),
            euvdEnabled: false);

        using (var setup = app.Services.CreateScope())
            await setup.ServiceProvider.GetRequiredService<TrombaDbContext>().SelectAzureDevOpsAsync();
        await SeedRuleAsync(app, "keycloak", t0, createWorkItem: true);

        // Run 1 finishes first run so Run 2 is a normal match that requests a work item.
        await RunWatchlistAsync(app);

        runNumber = 2;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);

        await DispatchOutboxAsync(app);

        using var scope = app.Services.CreateScope();
        var dispatcher = scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>();
        var dead = Assert.Single(await dispatcher.DeadLetters.ToListAsync());
        Assert.Equal(DomainEventTypes.SystemAdvisoryMatched, dead.EventType);
        Assert.Equal("AzureDevOps", dead.Destination);
        Assert.Contains("Global Azure DevOps", dead.LastError, StringComparison.OrdinalIgnoreCase);
    }

    // WL-01 AC #6, #7, #9
    [Fact]
    public async Task VersionScopeAndNvdCpePrecedence_DropsOutOfScope_StoresConfirmed_AndNeverLeaksRefinements()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var nvdUrls = new List<string>();
        var euvdUrls = new List<string>();

        await using var app = CreateApp(
            clock,
            nvdHandler: req =>
            {
                nvdUrls.Add(req.RequestUri!.ToString());
                return NvdJson(
                    NvdItemWithCpe("CVE-2026-8101", "PostgreSQL old branch flaw", "HIGH", 8.1m, t0.AddDays(-1),
                        "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", null, null, null, "15.8"),
                    NvdItemWithCpe("CVE-2026-8102", "PostgreSQL 16 branch flaw", "HIGH", 8.4m, t0.AddDays(-1),
                        "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", "16.0", null, null, "16.4"));
            },
            euvdHandler: req =>
            {
                if (req.RequestUri!.AbsolutePath.Contains("kev/dump")) return Json("[]");
                euvdUrls.Add(req.RequestUri!.ToString());
                return EuvdSearchJson(
                    EuvdItemWithVersion("EUVD-2026-8101", "CVE-2026-8101\n", "PostgreSQL old branch flaw", "PostgreSQL", "PostgreSQL", "n/a", 8.1m, "3.1", t0.AddDays(-1)));
            },
            feedsHandler: _ => CisaKevJson(
                CisaKevItem("CVE-2026-8101", "PostgreSQL", "PostgreSQL", "PostgreSQL old branch flaw", "Exploited in old PostgreSQL", t0.AddDays(-1))));

        await SeedRuleAsync(app, "postgresql", t0, vendor: "postgresql", product: "postgresql", versionScope: "16.x");

        var result = await RunWatchlistAsync(app);
        Assert.Empty(result.FailedSources);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var adv = Assert.Single(await db.SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal("CVE-2026-8102", adv.ExternalId);
            Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, adv.VersionMatch);
            Assert.Equal(">= 16.0, < 16.4", adv.AffectedVersions);
            Assert.Equal("postgresql", adv.Vendor, ignoreCase: true);
            Assert.Equal("postgresql", adv.Product, ignoreCase: true);
        }

        // AC #9: outbound requests never include vendor=, product=, or versionScope (16.x).
        Assert.NotEmpty(nvdUrls);
        Assert.All(nvdUrls, url =>
        {
            Assert.Contains("keywordSearch=postgresql", url);
            Assert.DoesNotContain("16.x", url);
            Assert.DoesNotContain("vendor=", url);
            Assert.DoesNotContain("product=", url);
        });
        Assert.NotEmpty(euvdUrls);
        Assert.All(euvdUrls, url =>
        {
            Assert.Contains("text=postgresql", url);
            Assert.DoesNotContain("16.x", url);
            Assert.DoesNotContain("vendor=", url);
            Assert.DoesNotContain("product=", url);
        });
    }

    // WL-01 AC #8
    [Fact]
    public async Task UnanalyzedCve_StoredAsUnconfirmed_ThenEnrichedInPlaceWhenCpesArrive()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var cpesAvailable = false;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => cpesAvailable
                ? NvdJson(NvdItemWithCpe("CVE-2026-8201", "PostgreSQL server flaw", "HIGH", 8.0m, t0.AddDays(-1),
                    "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", "16.0", null, null, "16.5"))
                : NvdJson(NvdItem("CVE-2026-8201", "PostgreSQL server flaw", "HIGH", 8.0m, t0.AddDays(-1))),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump") ? Json("[]") : EuvdSearchJson());

        await SeedRuleAsync(app, "postgresql", t0, vendor: "postgresql", product: "postgresql", versionScope: "16.x");

        // Run 1: no CPEs yet -> stored as Unconfirmed.
        await RunWatchlistAsync(app);
        Guid storedId;
        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            storedId = adv.Id;
            Assert.Equal("CVE-2026-8201", adv.ExternalId);
            Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, adv.VersionMatch);
            Assert.Null(adv.AffectedVersions);
        }

        // Run 2: CPEs arrive -> updated in place to Confirmed with Vendor/Product/AffectedVersions.
        cpesAvailable = true;
        clock.Advance(TimeSpan.FromHours(6));
        await RunWatchlistAsync(app);

        using (var scope = app.Services.CreateScope())
        {
            var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
            Assert.Equal(storedId, adv.Id);
            Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, adv.VersionMatch);
            Assert.Equal(">= 16.0, < 16.5", adv.AffectedVersions);
            Assert.Equal("postgresql", adv.Vendor, ignoreCase: true);
            Assert.Equal("postgresql", adv.Product, ignoreCase: true);
        }
    }

    // Spec 3.4 rule 3: EUVD rates an advisory only while NVD has not, and the catalogues of exploited vulnerabilities say nothing about versions.
    [Theory]
    [InlineData("euvd", false)]
    [InlineData("kev", false)]
    [InlineData("kev", true)]
    public async Task LaterRunWithoutNvd_KeepsWhatNvdSaid(string later, bool scopeChanged)
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeClock(t0);
        var second = false;

        await using var app = CreateApp(
            clock,
            nvdHandler: _ => second
                ? NvdJson()
                : NvdJson(NvdItemWithCpe("CVE-2026-8301", "PostgreSQL server flaw", "CRITICAL", 9.8m, t0.AddDays(-1),
                    "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", "16.0", null, null, "16.5")),
            euvdHandler: req => req.RequestUri!.AbsolutePath.Contains("kev/dump") ? Json("[]")
                : second && later == "euvd"
                    ? EuvdSearchJson(EuvdItemWithVersion("EUVD-2026-8301", "CVE-2026-8301\n", "PostgreSQL server flaw", "postgresql", "postgresql", "16.1", 7.1m, "3.1", t0.AddDays(-1)))
                    : EuvdSearchJson(),
            feedsHandler: _ => second && later == "kev"
                ? CisaKevJson(CisaKevItem("CVE-2026-8301", "PostgreSQL", "PostgreSQL", "PostgreSQL server flaw", "PostgreSQL server flaw", t0))
                : CisaKevJson());

        await SeedRuleAsync(app, "postgresql", t0, vendor: "postgresql", product: "postgresql", versionScope: "16.x");
        await RunWatchlistAsync(app);
        second = true;
        clock.Advance(TimeSpan.FromHours(6));
        if (scopeChanged)
        {
            using var change = app.Services.CreateScope();
            var db = change.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var rule = await db.WatchlistRules.SingleAsync();
            (rule.VersionScope, rule.StartedAt) = ("17.x", clock.GetUtcNow());
            await db.SaveChangesAsync();
        }
        await RunWatchlistAsync(app);

        using var scope = app.Services.CreateScope();
        var adv = Assert.Single(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SystemAdvisories.AsNoTracking().ToListAsync());
        Assert.Contains(later == "euvd" ? "Euvd" : "CisaKev", adv.Sources);
        Assert.Equal((FindingSeverity.Critical, 9.8m), (adv.Severity, adv.CvssScore));
        // What was confirmed for the old scope says nothing about the new one.
        Assert.Equal((scopeChanged ? SystemAdvisoryVersionMatch.Unconfirmed : SystemAdvisoryVersionMatch.Confirmed, ">= 16.0, < 16.5"), (adv.VersionMatch, adv.AffectedVersions));
    }

    private static async Task<WatchlistRule> SeedRuleAsync(
        WebApplicationFactory<Program> app,
        string keyword,
        DateTimeOffset startedAt,
        FindingSeverity minSeverity = FindingSeverity.High,
        bool requireKev = false,
        bool createWorkItem = false,
        string? areaPath = null,
        string? tags = null,
        string? vendor = null,
        string? product = null,
        string? versionScope = null)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var rule = new WatchlistRule
        {
            Id = Guid.NewGuid(),
            Keyword = keyword,
            Vendor = vendor,
            Product = product,
            VersionScope = versionScope,
            MinSeverity = minSeverity,
            RequireKev = requireKev,
            CreateWorkItem = createWorkItem,
            TargetAreaPath = areaPath,
            TargetTags = tags,
            IsEnabled = true,
            StartedAt = startedAt,
            CreatedBy = "admin@test.example",
            CreatedAt = startedAt,
            UpdatedBy = "admin@test.example",
            UpdatedAt = startedAt
        };
        db.WatchlistRules.Add(rule);
        await db.SaveChangesAsync();
        return rule;
    }

    private static async Task SeedGlobalAzdoAsync(WebApplicationFactory<Program> app, bool enabled)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await db.SelectAzureDevOpsAsync();
        db.ProjectAzureDevOpsIntegrations.Add(new ProjectAzureDevOpsIntegration
        {
            Id = Guid.NewGuid(),
            ProjectId = null,
            Enabled = enabled,
            OrganizationUrl = "https://dev.azure.com/contoso",
            AzureProject = "Platform",
            WorkItemType = "Bug",
            AreaPath = @"Platform\Default",
            UpdatedBy = "admin@test.example",
            UpdatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
    }

    private static async Task<WatchlistSyncResult> RunWatchlistAsync(WebApplicationFactory<Program> app)
    {
        using var scope = app.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<WatchlistSyncService>().RunOnceAsync(CancellationToken.None);
    }

    private static async Task DispatchOutboxAsync(WebApplicationFactory<Program> app)
    {
        using var scope = app.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(CancellationToken.None);
    }

    private static HttpClient Client(WebApplicationFactory<Program> app, string role)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"wl-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static string NvdItem(string id, string description, string severity, decimal score, DateTimeOffset published) =>
        JsonSerializer.Serialize(new
        {
            cve = new
            {
                id,
                published = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fff"),
                vulnStatus = "Analyzed",
                descriptions = new[] { new { lang = "en", value = description } },
                metrics = new
                {
                    cvssMetricV31 = new[]
                    {
                        new { source = "nvd@nist.gov", cvssData = new { baseSeverity = severity, baseScore = score } }
                    }
                }
            }
        });

    private static string NvdItemWithCpe(
        string id,
        string description,
        string severity,
        decimal score,
        DateTimeOffset published,
        string criteria,
        string? versionStartIncluding,
        string? versionStartExcluding,
        string? versionEndIncluding,
        string? versionEndExcluding) =>
        JsonSerializer.Serialize(new
        {
            cve = new
            {
                id,
                published = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fff"),
                vulnStatus = "Analyzed",
                descriptions = new[] { new { lang = "en", value = description } },
                metrics = new
                {
                    cvssMetricV31 = new[]
                    {
                        new { source = "nvd@nist.gov", cvssData = new { baseSeverity = severity, baseScore = score } }
                    }
                },
                configurations = new[]
                {
                    new
                    {
                        nodes = new[]
                        {
                            new
                            {
                                cpeMatch = new[]
                                {
                                    new
                                    {
                                        vulnerable = true,
                                        criteria,
                                        versionStartIncluding,
                                        versionStartExcluding,
                                        versionEndIncluding,
                                        versionEndExcluding
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

    private static string EuvdItemWithVersion(
        string id,
        string aliases,
        string description,
        string vendor,
        string product,
        string productVersion,
        decimal baseScore,
        string? baseScoreVersion,
        DateTimeOffset published) =>
        JsonSerializer.Serialize(new
        {
            id,
            aliases,
            description,
            datePublished = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            dateUpdated = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            baseScore,
            baseScoreVersion,
            enisaIdVendor = new[] { new { vendor = new { name = vendor } } },
            enisaIdProduct = new[] { new { product = new { name = product, product_version = productVersion, vendor = new { name = vendor } } } }
        });

    private static HttpResponseMessage NvdJson(params string[] items) =>
        Json($$"""{"totalResults":{{items.Length}},"vulnerabilities":[{{string.Join(',', items)}}]}""");

    private static string EuvdItemJson(
        string id,
        string aliases,
        string description,
        string vendor,
        string product,
        decimal baseScore,
        string? baseScoreVersion,
        DateTimeOffset published) =>
        JsonSerializer.Serialize(new
        {
            id,
            aliases,
            description,
            datePublished = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            dateUpdated = published.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            baseScore,
            baseScoreVersion,
            enisaIdVendor = new[] { new { vendor = new { name = vendor } } },
            enisaIdProduct = new[] { new { product = new { name = product, vendor = new { name = vendor } } } }
        });

    private static string EuvdItem(
        string id, string aliases, string description, string vendor, string product,
        decimal baseScore, string? baseScoreVersion, DateTimeOffset published) =>
        EuvdItemJson(id, aliases, description, vendor, product, baseScore, baseScoreVersion, published);

    private static HttpResponseMessage EuvdSearchJson(params string[] items) =>
        Json($$"""{"total":{{items.Length}},"items":[{{string.Join(',', items)}}]}""");

    private static string CisaKevItem(string cveId, string vendor, string product, string name, string desc, DateTimeOffset dateAdded) =>
        JsonSerializer.Serialize(new
        {
            cveID = cveId,
            vendorProject = vendor,
            product,
            vulnerabilityName = name,
            shortDescription = desc,
            dateAdded = dateAdded.UtcDateTime.ToString("yyyy-MM-dd")
        });

    private static HttpResponseMessage CisaKevJson(params string[] items) =>
        Json($$"""{"vulnerabilities":[{{string.Join(',', items)}}]}""");
}
