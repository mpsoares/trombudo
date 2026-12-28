using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.UnitTests;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/cra.md</c>, section 3.4. The period of the tests is the year 2026.</summary>
public sealed class ProductEvidenceTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly DateTimeOffset Checked = At("2026-12-01");

    private readonly string _schema = "evidence_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-evidence-");
    private readonly Guid _product = Guid.NewGuid(), _project = Guid.NewGuid();
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "CraDeadlines" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
        });
        await SeedAsync(
            new Project { Id = _project, Slug = "shop", Name = "Shop code", CreatedAt = At("2020-01-01") },
            new Product
            {
                Id = _product, Name = "Web Shop", Manufacturer = "Example GmbH", Scope = ProductScope.InScope, ScopeReason = "Sold <to> consumers",
                MemberStates = ["DE", "PL"], CreatedAt = At("2020-01-01"), Version = 1, Projects = [new ProductProject { ProjectId = _project }]
            });
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task HasEveryReleaseAndCaseOfThePeriod_AndCountsTheOthers()
    {
        await SeedAsync(
            NewRelease("ended before", "2019-01-01", "2025-12-31"), NewRelease("ends on the first day", "2020-01-01", "2026-01-01"),
            NewRelease("long supported", "2024-01-01", "2030-01-01"), NewRelease("last day", "2026-12-31", "2031-12-31"),
            NewRelease("too late", "2027-01-01", "2032-01-01"),
            NewCase("closed before", opened: "2025-01-01", closed: "2025-12-31"), NewCase("closed on the first day", opened: "2025-01-01", closed: "2026-01-01"),
            NewCase("still open", opened: "2024-01-01"), NewCase("opened later, aware before", opened: "2027-01-02", aware: "2026-12-31"),
            NewCase("too late", opened: "2027-01-01"));

        var report = await JsonAsync();
        Assert.Equal(["last day", "long supported", "ends on the first day"], Names(report, "releases", "version"));
        Assert.Equal(["still open", "closed on the first day", "opened later, aware before"], Names(report, "cases", "title"));
        Assert.Equal((2, 2), (report.GetProperty("otherReleases").GetInt32(), report.GetProperty("otherCases").GetInt32()));
        Assert.Equal("InScope", report.GetProperty("scope").GetString());
        Assert.NotEmpty(report.GetProperty("notContained").EnumerateArray());
    }

    [Fact]
    public async Task SaysWhichLaterReleaseHasAVulnerabilityNoLonger()
    {
        var old = NewRelease("1.0", "2026-01-01");
        // None of these proves anything: not checked, with gaps, withdrawn, and without the project.
        var skipped = new[] { NewRelease("1.1", "2026-02-01"), NewRelease("1.2", "2026-03-01"), NewRelease("1.3", "2026-04-01"), NewRelease("1.4", "2026-05-01") };
        skipped[0].CheckedAt = null;
        skipped[1].Projects[0].IsPartial = true;
        (skipped[2].WithdrawnAt, skipped[2].WithdrawnReason) = (Checked, "Wrong file");
        skipped[3].Projects.Clear();
        var still = NewRelease("1.5", "2026-06-01");
        var clean = NewRelease("2.0", "2026-07-01");
        await SeedAsync([old, .. skipped, still, clean]);
        // The same advisory under another ID in a newer version of the package.
        await SeedVulnerabilityAsync(old, "lib-a", "1.0.0", "GHSA-a", ["GHSA-a", "CVE-2026-1"], isKev: true);
        await SeedVulnerabilityAsync(still, "lib-a", "1.1.0", "CVE-2026-1", ["CVE-2026-1"]);
        await SeedVulnerabilityAsync(clean, "lib-b", "1.0.0", "CVE-2026-2", ["CVE-2026-2"]);
        await SeedVulnerabilityAsync(old, "lib-c", "1.0.0", "CVE-2026-3", ["CVE-2026-3"], isCurrent: false);

        var report = await JsonAsync();
        var found = report.GetProperty("vulnerabilities").EnumerateArray().ToLookup(v => v.GetProperty("advisoryId").GetString());
        Assert.Equal(["2.0", "2.0"], new[] { found["GHSA-a"].Single(), found["CVE-2026-1"].Single() }.Select(v => v.GetProperty("firstReleaseWithout").GetProperty("version").GetString()));
        Assert.Equal(JsonValueKind.Null, found["CVE-2026-2"].Single().GetProperty("firstReleaseWithout").ValueKind);
        Assert.True(found["CVE-2026-1"].Single().GetProperty("isReported").GetBoolean());
        Assert.False(found["CVE-2026-3"].Single().GetProperty("isReported").GetBoolean());

        var text = PdfText.Read(await BytesAsync("pdf"));
        foreach (var part in new[] { "Not in 2.0", "No later release without it", "No longer reported", "Not checked yet", "Withdrawn", "Wrong file", "Has gaps" })
            Assert.Contains(part, text);
    }

    [Fact]
    public async Task EveryFormat_HasTheFullInformationHoweverLongItIs()
    {
        var releases = Enumerable.Range(1, 40).Select(n => NewRelease($"v{n:00}x", $"2026-01-{1 + n % 28:00}")).ToArray();
        await SeedAsync([.. releases]);
        foreach (var (release, i) in releases.Select((r, i) => (r, i)))
            await SeedVulnerabilityAsync(release, "lib-a", $"1.{i}.0", "GHSA-a", ["GHSA-a", "CVE-2026-1"], fixedVersion: i % 2 == 0 ? "1.99.1" : "2.99.2");
        await SeedAsync(Approval("CVE-company", null, "2026-06-01", "2099-01-01"));

        string[] parts = [.. releases.Select(r => r.Version), .. releases.Select((_, i) => $"1.{i}.0"), "CVE-2026-1", "1.99.1", "2.99.2", "npm", "Shop code", "Cve"];
        var texts = new[] { PdfText.Read(await BytesAsync("pdf")), Encoding.UTF8.GetString(await BytesAsync("html")), Encoding.UTF8.GetString(await BytesAsync("json")) }
            // The lists of releases have every version anyway, so look at the vulnerabilities only.
            .Select(t => t[t.LastIndexOf("GHSA-a", StringComparison.Ordinal)..]).ToArray();
        Assert.All(texts.Take(2), text => Assert.All(parts, part => Assert.Contains(part, text)));
        var found = Assert.Single((await JsonAsync()).GetProperty("vulnerabilities").EnumerateArray());
        Assert.Equal(releases.Select((r, i) => (r.Version, $"1.{i}.0", i % 2 == 0 ? "1.99.1" : "2.99.2")).Order(), found.GetProperty("foundIn").EnumerateArray()
            .Select(f => (f.GetProperty("release").GetString()!, f.GetProperty("packageVersion").GetString()!, f.GetProperty("fixedVersion").GetString()!)).Order());
    }

    [Fact]
    public async Task AVulnerabilityInADevelopmentPackage_IsListedAndMarked()
    {
        var release = NewRelease("1.0", "2026-01-01");
        await SeedAsync(release);
        await SeedVulnerabilityAsync(release, "test-runner", "1.0.0", "CVE-2026-1", ["CVE-2026-1"], isDev: true);
        await SeedVulnerabilityAsync(release, "unknown", "1.0.0", "CVE-2026-2", ["CVE-2026-2"]);

        var found = (await JsonAsync()).GetProperty("vulnerabilities").EnumerateArray()
            .ToDictionary(v => v.GetProperty("advisoryId").GetString()!, v => v.GetProperty("foundIn")[0].GetProperty("isDevOnly").GetBoolean());
        Assert.Equal((2, true, false), (found.Count, found["CVE-2026-1"], found["CVE-2026-2"]));
        Assert.Contains("test-runner 1.0.0 in Shop code (only for development or tests): High", Encoding.UTF8.GetString(await BytesAsync("html")));
        Assert.Contains("only for development", PdfText.Read(await BytesAsync("pdf")));
    }

    [Fact]
    public async Task AVulnerability_KeepsWhatWasFoundInEachRelease_AlsoInAWithdrawnOne()
    {
        var (first, second, withdrawn) = (NewRelease("1.0", "2026-01-01"), NewRelease("2.0", "2026-02-01"), NewRelease("3.0", "2026-03-01"));
        (withdrawn.WithdrawnAt, withdrawn.WithdrawnReason) = (Checked, "Broken");
        foreach (var release in new[] { first, second })
            (release.Projects[0].UploadFileName, release.Projects[0].UploadSha256) = ("sbom.json", new(release == first ? 'd' : 'e', 64));
        await SeedAsync(first, second, withdrawn);
        await SeedVulnerabilityAsync(first, "lib-a", "1.0.0", "CVE-2026-1", ["CVE-2026-1"], isKev: true, isCurrent: false);
        await SeedVulnerabilityAsync(second, "lib-a", "2.0.0", "CVE-2026-1", ["CVE-2026-1"]);
        await SeedVulnerabilityAsync(withdrawn, "lib-w", "3.0.0", "CVE-2026-2", ["CVE-2026-2"]);

        var found = (await JsonAsync()).GetProperty("vulnerabilities").EnumerateArray().ToDictionary(v => v.GetProperty("advisoryId").GetString()!);
        Assert.Equal([("1.0", "1.0.0", true, false, false), ("2.0", "2.0.0", false, true, false)], FoundIn(found["CVE-2026-1"]));
        Assert.Equal([("3.0", "3.0.0", false, true, true)], FoundIn(found["CVE-2026-2"]));
        Assert.Equal((true, false), (found["CVE-2026-1"].GetProperty("isReported").GetBoolean(), found["CVE-2026-2"].GetProperty("isReported").GetBoolean()));

        var html = WebUtility.HtmlDecode(Encoding.UTF8.GetString(await BytesAsync("html")));
        Assert.Matches("lib-a 1\\.0\\.0 in Shop code: High, known to be exploited, [^\n]*no longer reported by the last check\\. Release 1\\.0\\n", html);
        Assert.Contains("Release 3.0 (withdrawn)", html);
        Assert.Contains("Only in withdrawn releases", html);
        Assert.Contains($"<td>1.0</td><td>Shop code</td><td>sbom.json</td><td>{new string('d', 64)}</td>", html);
        Assert.Contains($"<td>2.0</td><td>Shop code</td><td>sbom.json</td><td>{new string('e', 64)}</td>", html);
    }

    [Theory]
    [InlineData("Plain", false)]
    [InlineData("Dvo\u010d\u00e1k", true)]
    public async Task ThePdf_SaysWhetherItReplacedLetters(string title, bool replaced)
    {
        var release = NewRelease("1.0", "2026-01-01");
        await SeedAsync(release, NewCase(title, opened: "2026-05-01"), Approval("CVE-company", null, "2026-06-01", "2099-01-01"));
        await SeedVulnerabilityAsync(release, "lib-a", "1.0.0", "GHSA-a", ["GHSA-a", "CVE-2026-1"]);
        Assert.Equal(replaced, PdfText.Read(await BytesAsync("pdf")).Contains("Some letters", StringComparison.Ordinal));
    }

    private static (string, string, bool, bool, bool)[] FoundIn(JsonElement vulnerability) => [.. vulnerability.GetProperty("foundIn").EnumerateArray().Select(f =>
        (f.GetProperty("release").GetString()!, f.GetProperty("packageVersion").GetString()!, f.GetProperty("isKev").GetBoolean(), f.GetProperty("isReported").GetBoolean(), f.GetProperty("isWithdrawn").GetBoolean()))];

    [Fact]
    public async Task ACase_HasItsTimesReferencesTextsAndHistory_AlsoAfterTheDecisionChanged()
    {
        var item = NewCase("Attack on lib-a", opened: "2026-05-01", aware: "2026-05-01");
        (item.Decision, item.DecisionReason, item.DecisionNote, item.Status) = (CraDecision.NotReportable, CraNotReportableReason.Other, "Not <ours>", CraCaseStatus.Decided);
        item.Fields["Summary"] = "Typed summary";
        item.Steps.Add(new CraCaseStep { Step = CraStep.EarlyWarning, DoneAt = At("2026-05-03"), Reference = "REF-77", Text = "Submitted text" });
        await SeedAsync(item, new CraCaseEvent
        {
            Id = Guid.NewGuid(), CaseId = item.Id, At = At("2026-05-04"), By = "auditor@test.example", Action = "Decided",
            DetailsJson = """{"Reason":"New facts","Changes":[{"Field":"Decision","From":"Reportable","To":"NotReportable"}]}"""
        });

        var html = Encoding.UTF8.GetString(await BytesAsync("html"));
        foreach (var part in new[] { "Attack on lib-a", "Not &lt;ours&gt;", "Typed summary", "REF-77", "Submitted text", "New facts", "auditor@test.example", "Sold &lt;to&gt; consumers", "2026-05-03 00:00 UTC" })
            Assert.Contains(part, html);
        Assert.DoesNotContain("Not <ours>", html);
        Assert.Contains("REF-77", PdfText.Read(await BytesAsync("pdf")));
        var step = Assert.Single(Assert.Single((await JsonAsync()).GetProperty("cases").EnumerateArray()).GetProperty("steps").EnumerateArray());
        Assert.Equal("Done", step.GetProperty("state").GetString());

        // The texts describe a hole that may be open, so they stay out of the audit log.
        var audit = (string)(await ScalarAsync("""SELECT string_agg("DetailsJson"::text, ' ') FROM audit_logs WHERE "Action" = 'ProductEvidence.Exported'"""))!;
        Assert.Contains("\"pdf\"", audit);
        foreach (var part in new[] { "Attack", "ours", "Typed", "REF-77", "Submitted" }) Assert.DoesNotContain(part, audit);
    }

    [Fact]
    public async Task HasTheApprovalsThatWereInEffect_AlsoThoseThatEnded()
    {
        var (archived, other) = (Guid.NewGuid(), Guid.NewGuid());
        var released = NewRelease("1.0", "2026-01-01");
        released.Projects.Add(new ReleaseProject { ProjectId = archived, SbomJson = "{}", SbomSha256 = new('b', 64) });
        await SeedAsync(
            new Project { Id = archived, Slug = "old", Name = "Old code", IsArchived = true, CreatedAt = At("2020-01-01") },
            new Project { Id = other, Slug = "other", Name = "Other", CreatedAt = At("2020-01-01") }, released,
            Approval("CVE-ended", _project, "2025-06-01", "2026-02-01"), Approval("CVE-company", null, "2026-06-01", "2099-01-01"), Approval("CVE-archived", archived, "2026-06-01", "2099-01-01"),
            Approval("CVE-before", _project, "2025-01-01", "2025-12-31"), Approval("CVE-after", _project, "2027-01-01", "2099-01-01"),
            Approval("CVE-other", other, "2026-06-01", "2099-01-01"), Approval("CVE-pending", _project, "2026-06-01", "2099-01-01", SuppressionStatus.Pending));

        var approvals = (await JsonAsync()).GetProperty("approvals").EnumerateArray().ToArray();
        Assert.Equal(["CVE-archived", "CVE-company", "CVE-ended"], approvals.Select(a => a.GetProperty("target").GetString()).Order());
        Assert.All(approvals, a => Assert.Equal("Because", a.GetProperty("justification").GetString()));
    }

    [Fact]
    public async Task ThePdf_SaysFirstWhatThePortalDoesNotHave_AndPrintsWholeHashes()
    {
        Assert.Contains("no listed release was checked", PdfText.Read(await BytesAsync("pdf")));
        await SeedAsync(NewRelease("1.0", "2026-01-01"), NewCase("Łódź", opened: "2026-05-01"));
        var pages = PdfText.Pages(await BytesAsync("pdf"));
        var first = string.Join(' ', pages[0]);
        foreach (var part in new[] { "risk assessment", "declaration of conformity", "as of", "Some letters" }) Assert.Contains(part, first);
        Assert.Contains(new string('a', 64), string.Concat(pages.SelectMany(p => p)));
        Assert.Contains("Łódź", WebUtility.HtmlDecode(Encoding.UTF8.GetString(await BytesAsync("html"))));
    }

    [Fact]
    public async Task OnlyAuditorsGetIt_AndAWrongPeriodIsRefused()
    {
        using var dev = Client(AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync(Url("json"))).StatusCode);
        using var auditor = Client(AuthRoles.Auditor);
        foreach (var query in new[] { "from=2026-12-31&to=2026-01-01", "from=2026-01-01", "from=2026-01-01&to=9999-12-31", "from=x&to=2026-01-01", "from=2026-01-01&to=2026-12-31&format=csv" })
        {
            var refused = await auditor.GetAsync($"/api/v1/products/{_product}/evidence?{query}");
            Assert.Equal((HttpStatusCode.BadRequest, "application/problem+json"), (refused.StatusCode, refused.Content.Headers.ContentType?.MediaType));
        }
        Assert.Equal(HttpStatusCode.NotFound, (await auditor.GetAsync($"/api/v1/products/{Guid.NewGuid()}/evidence?from=2026-01-01&to=2026-12-31")).StatusCode);
        var file = await auditor.GetAsync(Url("html"));
        Assert.Equal(("attachment", "web-shop-evidence-2026-01-01-2026-12-31.html"), (file.Content.Headers.ContentDisposition!.DispositionType, file.Content.Headers.ContentDisposition.FileName));
    }

    private static DateTimeOffset At(string date) => new(DateTime.Parse(date), TimeSpan.Zero);

    private Release NewRelease(string version, string releasedOn, string supportEndsOn = "2031-01-01") => new()
    {
        Id = Guid.NewGuid(), ProductId = _product, Version = version, ReleasedOn = DateOnly.Parse(releasedOn), SupportEndsOn = DateOnly.Parse(supportEndsOn),
        CheckedAt = Checked, CreatedBy = "admin", CreatedAt = At(releasedOn),
        Projects = [new ReleaseProject { ProjectId = _project, SbomJson = "{}", SbomSha256 = new('a', 64) }]
    };

    private CraCase NewCase(string title, string opened, string? closed = null, string? aware = null) => new()
    {
        Id = Guid.NewGuid(), ProductId = _product, Title = title, OpenedAt = At(opened), ClosedAt = closed is null ? null : At(closed),
        AwareAt = aware is null ? null : At(aware), Status = closed is null ? CraCaseStatus.Assessing : CraCaseStatus.Closed, Version = 1
    };

    private static Suppression Approval(string target, Guid? project, string reviewed, string expires, SuppressionStatus status = SuppressionStatus.Approved) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project, TargetType = SuppressionTargetType.Cve, TargetValue = target, ReasonType = SuppressionReasonType.NotExploitable,
        Justification = "Because", Status = status, ExpiresAt = At(expires), RequestedBy = "dev", ReviewedBy = "auditor", ReviewedAt = At(reviewed)
    };

    private async Task SeedVulnerabilityAsync(Release release, string package, string version, string advisory, string[] ids, bool isKev = false, bool isCurrent = true, string? fixedVersion = null, bool? isDev = null)
    {
        var id = Guid.NewGuid();
        await SeedAsync(new Package { Id = id, Ecosystem = "npm", Name = package, Version = version },
            new ReleasePackage { ReleaseId = release.Id, ProjectId = _project, PackageId = id, IsDev = isDev },
            new ReleaseFinding
            {
                ReleaseId = release.Id, PackageId = id, AdvisoryId = advisory, Ids = ids, Severity = FindingSeverity.High, IsKev = isKev, FixedVersion = fixedVersion,
                FirstSeenAt = At("2026-08-01"), LastSeenAt = isCurrent ? Checked : At("2026-08-01")
            });
    }

    private async Task SeedAsync(params object[] entities)
    {
        using var scope = _app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.AddRange(entities);
        await db.SaveChangesAsync();
    }

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"{role}@test.example");
        return client;
    }

    private string Url(string format) => $"/api/v1/products/{_product}/evidence?from=2026-01-01&to=2026-12-31&format={format}";

    private async Task<byte[]> BytesAsync(string format)
    {
        using var client = Client(AuthRoles.Auditor);
        var response = await client.GetAsync(Url(format));
        Assert.True(response.IsSuccessStatusCode, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        return await response.Content.ReadAsByteArrayAsync();
    }

    private async Task<JsonElement> JsonAsync() => JsonDocument.Parse(await BytesAsync("json")).RootElement;

    private static string[] Names(JsonElement report, string list, string name) => [.. report.GetProperty(list).EnumerateArray().Select(i => i.GetProperty(name).GetString()!)];

    private Task ExecuteAsync(string text) => ScalarAsync(text);

    private async Task<object?> ScalarAsync(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        return await new NpgsqlCommand(text, sql).ExecuteScalarAsync();
    }
}
