using System.Net;
using System.Text.Json;
using System.Web;
using Tromba.Advisory;
using Tromba.Enrichment;
using Tromba.Model;

namespace Tromba.Tests;

public sealed class EnricherTests
{
    internal const string KevFeed = """
        {"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.01.01","count":2,"vulnerabilities":[
          {"cveID":"CVE-2021-23337","vendorProject":"lodash","product":"lodash","dateAdded":"2025-03-01","dueDate":"2025-03-22","knownRansomwareCampaignUse":"Unknown"},
          {"cveID":"cve-2023-45133","dateAdded":"2025-04-10","dueDate":"2025-05-01","knownRansomwareCampaignUse":"Known"}
        ]}
        """;

    internal static string Epss(params (string Cve, object Score, object Pct)[] items) =>
        JsonSerializer.Serialize(new { status = "OK", total = items.Length, data = items.Select(i => new { cve = i.Cve, epss = i.Score, percentile = i.Pct, date = "2026-01-01" }) });

    private static AdvisoryHttp Http(MockHttpHandler h) =>
        new(new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan }, new HttpPolicy { Delay = (_, _) => Task.CompletedTask, Clock = () => TestSupport.FixedNow });

    private static Finding F(string id, params string[] aliases) => new()
    {
        Package = new FindingPackage { Ecosystem = Ecosystems.Npm, Name = "p-" + id, ResolvedVersion = "1.0.0" },
        DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Direct },
        Advisory = new FindingAdvisory { Id = id, Aliases = [.. aliases] },
        Severity = SeverityInfo.Unknown,
    };

    [Fact]
    public async Task Kev_matches_id_or_alias_case_insensitively_and_attaches_catalog_fields()
    {
        var h = new MockHttpHandler(_ => MockHttpHandler.Json(KevFeed));
        var findings = new[] { F("GHSA-35jh", "cve-2021-23337"), F("CVE-2023-45133"), F("GHSA-none", "CVE-1999-0001"), F("GHSA-nocve") };

        var errors = await new KevEnricher(Http(h)).EnrichAsync(findings, TestContext.Current.CancellationToken);

        Assert.Empty(errors);
        Assert.Single(h.Requests);
        Assert.Equal("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", h.Requests.Single().Uri.ToString());
        var ti = findings[0].ThreatIntel!;
        Assert.True(ti.KnownExploited);
        Assert.Equal(("2025-03-01", "2025-03-22", "Unknown"), (ti.KevDateAdded, ti.KevDueDate, ti.KevRansomware));
        Assert.Equal("Known", findings[1].ThreatIntel!.KevRansomware);
        Assert.Null(findings[2].ThreatIntel);
        Assert.Null(findings[3].ThreatIntel);
    }

    [Fact]
    public async Task Kev_skips_the_download_when_no_finding_has_a_cve()
    {
        var h = new MockHttpHandler(_ => MockHttpHandler.Json(KevFeed));
        Assert.Empty(await new KevEnricher(Http(h)).EnrichAsync([F("GHSA-x")], TestContext.Current.CancellationToken));
        Assert.Empty(h.Requests);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "", "HTTP 404")]
    [InlineData(HttpStatusCode.OK, "<html>", "malformed CISA KEV JSON")]
    [InlineData(HttpStatusCode.OK, "{\"vulnerabilities\":[]}", "catalog is empty")]
    [InlineData(HttpStatusCode.OK, "{\"count\":0}", "missing \"vulnerabilities\"")]
    public async Task Kev_failures_are_operational_errors_and_leave_findings_untouched(HttpStatusCode status, string body, string expected)
    {
        var h = new MockHttpHandler(_ => MockHttpHandler.Json(body, status));
        var f = F("CVE-2021-23337");

        var err = Assert.Single(await new KevEnricher(Http(h)).EnrichAsync([f], TestContext.Current.CancellationToken));

        Assert.Equal("KEV_ENRICH_ERROR", err.Code);
        Assert.Equal("CISA KEV", err.Scope);
        Assert.Contains(expected, err.Message, StringComparison.Ordinal);
        Assert.Null(f.ThreatIntel);
    }

    [Fact]
    public async Task Epss_batches_unique_cves_at_100_and_keeps_the_highest_alias_score()
    {
        var findings = Enumerable.Range(0, 250).Select(i => F($"CVE-2020-{i:D5}")).ToList();
        findings.Add(F("GHSA-multi", "CVE-2020-00001", "CVE-2020-00002", "cve-2020-00001"));
        var h = new MockHttpHandler(r =>
        {
            var cves = HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',');
            return MockHttpHandler.Json(Epss(cves.Select(c => (c.ToLowerInvariant(), (object)(c == "CVE-2020-00002" ? "0.97" : "0.00043"), (object)0.5)).ToArray()));
        });

        var errors = await new EpssEnricher(Http(h)).EnrichAsync(findings, TestContext.Current.CancellationToken);

        Assert.Empty(errors);
        var reqs = h.Requests.ToList();
        Assert.Equal(3, reqs.Count);
        Assert.Equal([100, 100, 50], reqs.Select(r => HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',').Length));
        Assert.All(reqs, r => Assert.Equal("/data/v1/epss", r.Path));
        Assert.Equal(0.00043, findings[0].ThreatIntel!.EpssScore);
        Assert.Equal(0.5, findings[0].ThreatIntel!.EpssPercentile);
        Assert.Equal("2026-01-01", findings[0].ThreatIntel!.EpssDate);
        Assert.Equal(0.97, findings[^1].ThreatIntel!.EpssScore);
    }

    [Fact]
    public async Task Epss_ignores_unparseable_or_out_of_range_values_and_reports_failed_batches()
    {
        var calls = 0;
        var h = new MockHttpHandler(_ => Interlocked.Increment(ref calls) == 1
            ? MockHttpHandler.Json(Epss(("CVE-1", "abc", "0.1"), ("CVE-2", "1.5", "0.1"), ("CVE-3", "0.2", "0.3")))
            : MockHttpHandler.Status(HttpStatusCode.BadGateway));
        var findings = new[] { F("CVE-1"), F("CVE-2"), F("CVE-3"), F("CVE-4") };

        var errors = await new EpssEnricher(Http(h)) { BatchSize = 3 }.EnrichAsync(findings, TestContext.Current.CancellationToken);

        Assert.Null(findings[0].ThreatIntel);
        Assert.Null(findings[1].ThreatIntel);
        Assert.Equal(0.2, findings[2].ThreatIntel!.EpssScore);
        Assert.Null(findings[3].ThreatIntel);
        var err = Assert.Single(errors);
        Assert.Equal(("EPSS_ENRICH_ERROR", "FIRST EPSS"), (err.Code, err.Scope!));
        Assert.Equal("HTTP 502 from https://api.first.org/data/v1/epss", err.Message);
    }

    [Theory]
    [InlineData(null, "-")]
    [InlineData(false, "-")]
    [InlineData(true, "KEV")]
    public void Intel_cell(bool? kev, string expected) =>
        Assert.Equal(expected, Tromba.Render.TableRenderer.Intel(kev is null ? null : new ThreatIntel { KnownExploited = kev.Value }));

    [Fact]
    public void Intel_cell_with_epss() =>
        Assert.Equal("KEV E:97%", Tromba.Render.TableRenderer.Intel(new ThreatIntel { KnownExploited = true, EpssScore = 0.965 }));
}
