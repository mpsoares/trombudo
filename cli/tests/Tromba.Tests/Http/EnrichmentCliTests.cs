using System.Net;
using System.Text.Json;
using System.Web;
using Tromba.Scanning;
using Tromba.Tests.Unit;

namespace Tromba.Tests;

public sealed class EnrichmentCliTests
{
    private static readonly Dictionary<string, string> EpssScores = new(StringComparer.Ordinal)
    {
        ["CVE-2021-26701"] = "0.91", // System.Text.Encodings.Web
        ["CVE-2023-45133"] = "0.60", // @babel/traverse (also KEV)
        ["CVE-2024-21907"] = "0.20", // Newtonsoft.Json
        ["CVE-2021-23337"] = "0.05", // lodash (also KEV)
    };

    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static MockHttpHandler Intel(bool kevDown = false) => new(r => r.Uri.Host switch
    {
        "www.cisa.gov" => kevDown ? MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable) : MockHttpHandler.Json(EnricherTests.KevFeed),
        "api.first.org" => MockHttpHandler.Json(EnricherTests.Epss(HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',')
            .Where(EpssScores.ContainsKey).Select(c => (c, (object)EpssScores[c], (object)"0.99")).ToArray())),
        _ => throw new InvalidOperationException("unexpected host " + r.Uri.Host),
    });

    private static async Task<(TestSupport.CliResult R, MockHttpHandler H)> Run(MockHttpHandler h, params string[] args)
    {
        var deps = new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return (new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString()), h);
    }

    private static List<JsonElement> Findings(string json) => JsonDocument.Parse(json).RootElement.GetProperty("findings").EnumerateArray().ToList();

    private static string Id(JsonElement f) => f.GetProperty("advisory").GetProperty("id").GetString()!;

    [Fact]
    public async Task Enrich_all_attaches_kev_and_epss_and_validates_against_schema()
    {
        var (r, h) = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--format", "json", "--enrich", "all", "--fail-on", "none");

        Assert.Equal(0, r.ExitCode);
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal(["CISA KEV", "FIRST EPSS"], root.GetProperty("metadata").GetProperty("enrichmentSources").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["kev", "epss"], root.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("enrichments").EnumerateArray().Select(e => e.GetString()));
        var babel = Findings(r.Stdout).Single(f => Id(f) == "GHSA-67hx-6x53-jw92").GetProperty("threatIntel");
        Assert.True(babel.GetProperty("knownExploited").GetBoolean());
        Assert.Equal("Known", babel.GetProperty("kevRansomwareUse").GetString());
        Assert.Equal(0.6, babel.GetProperty("epssScore").GetDouble());
        Assert.Equal(0.99, babel.GetProperty("epssPercentile").GetDouble());
        Assert.Equal("2026-01-01", babel.GetProperty("epssDate").GetString());
        Assert.False(Findings(r.Stdout).Single(f => Id(f) == "GHSA-sqlc-0000-0000").TryGetProperty("threatIntel", out _));
        Assert.Equal(2, root.GetProperty("metrics").GetProperty("knownExploitedFindings").GetInt32());
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, root));

        // Only CVE ids go to FIRST; one request for the 4 unique CVEs.
        var epssReq = Assert.Single(h.Requests, q => q.Uri.Host == "api.first.org");
        Assert.Equal(["CVE-2021-23337", "CVE-2021-26701", "CVE-2023-45133", "CVE-2024-21907"], HttpUtility.ParseQueryString(epssReq.Uri.Query)["cve"]!.Split(','));
    }

    [Fact]
    public async Task Kev_only_and_min_epss_auto_enable_their_enrichment_and_filter()
    {
        var (kev, kh) = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--format", "json", "--kev-only", "--fail-on", "none");
        Assert.Equal(["GHSA-35jh-r3h4-6jhm", "GHSA-67hx-6x53-jw92"], Findings(kev.Stdout).Select(Id).Order(StringComparer.Ordinal));
        Assert.All(kh.Requests, q => Assert.Equal("www.cisa.gov", q.Uri.Host));

        var (epss, eh) = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--format", "json", "--min-epss", "0.5", "--fail-on", "none");
        Assert.Equal(["GHSA-67hx-6x53-jw92", "GHSA-ghhp-997w-qr28"], Findings(epss.Stdout).Select(Id).Order(StringComparer.Ordinal));
        Assert.All(eh.Requests, q => Assert.Equal("api.first.org", q.Uri.Host));
        Assert.Equal(["epss"], JsonDocument.Parse(epss.Stdout).RootElement.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("enrichments").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public async Task Sort_epss_puts_kev_first_then_epss_descending()
    {
        var (r, _) = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--format", "json", "--sort", "epss", "--enrich", "kev", "--fail-on", "none");
        var ids = Findings(r.Stdout).Select(Id).Distinct().ToList();
        Assert.Equal(["GHSA-67hx-6x53-jw92", "GHSA-35jh-r3h4-6jhm", "GHSA-ghhp-997w-qr28", "GHSA-5crp-9r3c-p9vr"], ids.Take(4));
    }

    [Fact]
    public async Task Kev_and_epss_policy_gates()
    {
        var repo = CleanRepo();
        Assert.Equal(1, (await Run(Intel(), "scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--fail-on-kev")).R.ExitCode);
        Assert.Equal(1, (await Run(Intel(), "scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--fail-on-epss", "0.9")).R.ExitCode);
        Assert.Equal(0, (await Run(Intel(), "scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--fail-on-epss", "0.95")).R.ExitCode);
        // lodash (prod) is in KEV, so ignoring dev findings still fails the gate.
        Assert.Equal(1, (await Run(Intel(), "scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--fail-on-kev", "--ignore-dev-in-policy")).R.ExitCode);
    }

    [Fact]
    public async Task Enrichment_outage_marks_assessment_partial_and_exits_two()
    {
        var (r, _) = await Run(Intel(kevDown: true), "scan", CleanRepo(), "--source", Src, "--format", "json", "--enrich", "all", "--fail-on", "none");

        Assert.Equal(2, r.ExitCode);
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("partial", root.GetProperty("assessmentStatus").GetString());
        Assert.Contains(root.GetProperty("operationalErrors").EnumerateArray(), e => e.GetProperty("code").GetString() == "KEV_ENRICH_ERROR");
        Assert.True(Findings(r.Stdout).Single(f => Id(f) == "GHSA-ghhp-997w-qr28").GetProperty("threatIntel").TryGetProperty("epssScore", out _));
    }

    [Fact]
    public async Task Table_shows_intel_column_and_kev_count_only_when_enriched()
    {
        var repo = CleanRepo();
        var (plain, _) = await Run(Intel(), "scan", repo, "--source", Src, "--fail-on", "none", "--max-width", "0");
        Assert.DoesNotContain("INTEL", plain.Stdout, StringComparison.Ordinal);

        var (rich, _) = await Run(Intel(), "scan", repo, "--source", Src, "--fail-on", "none", "--max-width", "0", "--enrich", "all", "--view", "detailed");
        Assert.Contains("INTEL", rich.Stdout, StringComparison.Ordinal);
        Assert.Contains("Intel:    CISA KEV + FIRST EPSS", rich.Stdout, StringComparison.Ordinal);
        Assert.Contains("CISA KEV 2", rich.Stdout, StringComparison.Ordinal);
        Assert.Contains("KEV E:60%", rich.Stdout, StringComparison.Ordinal);
        Assert.Contains("CISA KEV: added 2025-04-10, due 2025-05-01, ransomware use Known", rich.Stdout, StringComparison.Ordinal);
        Assert.Contains("EPSS: 0.91 (percentile 0.99) as of 2026-01-01", rich.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--enrich", "bogus")]
    [InlineData("--min-epss", "1.5")]
    [InlineData("--fail-on-epss", "-0.1")]
    [InlineData("--min-epss", "abc")]
    [InlineData("--kev-only=yes")]
    public async Task Invalid_enrichment_flags_are_usage_errors(params string[] flag)
    {
        var (r, h) = await Run(Intel(), ["scan", TestSupport.Mixed, "--source", Src, .. flag]);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.Empty(h.Requests);
    }

    [Fact]
    public async Task Enrich_none_clears_earlier_values_and_no_enrichment_means_no_requests()
    {
        var (r, h) = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--format", "json", "--enrich", "all", "--enrich", "none", "--fail-on", "none");
        Assert.Empty(h.Requests);
        var md = JsonDocument.Parse(r.Stdout).RootElement.GetProperty("metadata");
        Assert.False(md.TryGetProperty("enrichmentSources", out _));
        Assert.False(md.GetProperty("effectiveOptions").TryGetProperty("enrichments", out _));
    }
}
