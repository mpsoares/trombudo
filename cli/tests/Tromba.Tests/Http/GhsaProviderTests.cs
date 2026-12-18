using System.Net;
using System.Text.Json;
using System.Web;
using Tromba.Advisory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Tests;

public sealed class GhsaProviderTests
{
    private const string Token = "ghp_TESTTOKEN_never_logged";

    private static (GhsaProvider Provider, List<string> Log) Create(MockHttpHandler handler, string? token = null, int batchSize = GhsaProvider.DefaultBatchSize)
    {
        var log = new List<string>();
        var http = new AdvisoryHttp(new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan }, new HttpPolicy { Delay = (_, _) => Task.CompletedTask, Clock = () => TestSupport.FixedNow });
        return (new GhsaProvider(http, () => TestSupport.FixedNow, token, log.Add) { BatchSize = batchSize }, log);
    }

    private static object Adv(string id, string eco, string name, string range, string? patched = null, string? withdrawn = null, string? cve = null) => new
    {
        ghsa_id = id,
        cve_id = cve,
        html_url = $"https://github.com/advisories/{id}",
        summary = "sum " + id,
        description = "desc",
        severity = "high",
        published_at = "2024-01-01T00:00:00Z",
        updated_at = "2024-02-01T00:00:00Z",
        withdrawn_at = withdrawn,
        references = new[] { "https://example.test/ref" },
        cvss_severities = new
        {
            cvss_v3 = new { vector_string = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score = 7.5 },
            cvss_v4 = new { vector_string = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", score = 8.7 },
        },
        vulnerabilities = new[] { new { package = new { ecosystem = eco, name }, vulnerable_version_range = range, first_patched_version = patched } },
    };

    private static List<string> Affects(Uri u) => HttpUtility.ParseQueryString(u.Query).GetValues("affects[]")?.ToList() ?? [];

    [Fact]
    public async Task Groups_by_ecosystem_slug_batches_with_array_encoding_and_caps_concurrency_at_four()
    {
        var coords = Enumerable.Range(0, 25).Select(i => new PackageCoordinate(Ecosystems.Npm, $"@s/p{i:D2}", "1.0.0"))
            .Append(new PackageCoordinate(Ecosystems.NuGet, "Newtonsoft.Json", "12.0.1")).ToList();
        var handler = new MockHttpHandler(async _ =>
        {
            await Task.Delay(20);
            return MockHttpHandler.Json("[]");
        });
        var (p, _) = Create(handler, batchSize: 5);

        var res = await p.QueryAsync(coords, TestContext.Current.CancellationToken);

        var reqs = handler.Requests.ToList();
        Assert.Equal(6, reqs.Count); // 5 npm batches + 1 nuget
        Assert.All(reqs, r => Assert.Equal("/advisories", r.Path));
        Assert.All(reqs, r => Assert.Equal("100", HttpUtility.ParseQueryString(r.Uri.Query)["per_page"]));
        Assert.Equal(25, reqs.Where(r => HttpUtility.ParseQueryString(r.Uri.Query)["ecosystem"] == "npm").Sum(r => Affects(r.Uri).Count));
        Assert.Contains(reqs, r => Affects(r.Uri).SequenceEqual(["Newtonsoft.Json@12.0.1"]) && HttpUtility.ParseQueryString(r.Uri.Query)["ecosystem"] == "nuget");
        Assert.Contains("affects%5B%5D=%40s%2Fp00%401.0.0", reqs.Select(r => r.Uri.OriginalString).First(u => u.Contains("p00", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.InRange(handler.PeakConcurrency, 2, 4);
        Assert.All(reqs, r => Assert.Equal("application/vnd.github+json", r.Headers["Accept"]));
        Assert.All(reqs, r => Assert.Equal("2022-11-28", r.Headers["X-GitHub-Api-Version"]));
        Assert.False(res.Partial || res.Failed);
    }

    [Fact]
    public async Task Follows_link_next_verifies_ranges_and_converts_records()
    {
        var c1 = new PackageCoordinate(Ecosystems.NuGet, "Newtonsoft.Json", "12.0.1");
        var c2 = new PackageCoordinate(Ecosystems.NuGet, "Other.Pkg", "3.0.0");
        var page1 = JsonSerializer.Serialize(new[]
        {
            Adv("GHSA-aaaa", "nuget", "newtonsoft.json", ">= 0, < 13.0.1", "13.0.1", cve: "CVE-2024-0001"),
            Adv("GHSA-out", "nuget", "Other.Pkg", "< 2.0.0", "2.0.0"), // returned but version not in range
        });
        var page2 = JsonSerializer.Serialize(new[] { Adv("GHSA-gone", "nuget", "Other.Pkg", "<= 3.0.0", withdrawn: "2024-05-01T00:00:00Z"), Adv("GHSA-bbbb", "NuGet", "Other.Pkg", "= 3.0.0") });
        var handler = new MockHttpHandler(r =>
        {
            if (HttpUtility.ParseQueryString(r.Uri.Query)["page"] == "2")
            {
                return MockHttpHandler.Json(page2);
            }

            var resp = MockHttpHandler.Json(page1);
            resp.Headers.TryAddWithoutValidation("Link", "<https://api.github.com/advisories?page=2>; rel=\"next\", <https://api.github.com/advisories?page=9>; rel=\"last\"");
            return resp;
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([c1, c2], TestContext.Current.CancellationToken);

        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal(["GHSA-aaaa"], res.Matches[c1]);
        Assert.Equal(["GHSA-bbbb"], res.Matches[c2]);
        Assert.False(res.Advisories.ContainsKey("GHSA-out"));
        Assert.Equal(1, res.WithdrawnFiltered);

        var rec = res.Advisories["GHSA-aaaa"];
        Assert.Equal(["CVE-2024-0001"], rec.Aliases);
        Assert.Equal("HIGH", rec.DatabaseSeverity);
        Assert.Equal("https://api.github.com/advisories", rec.DatabaseSource);
        Assert.Equal(["CVSS_V4", "CVSS_V3"], rec.Severity.Select(s => s.Type));
        Assert.Equal([("ADVISORY", "https://github.com/advisories/GHSA-aaaa"), ("WEB", "https://example.test/ref")], rec.References.Select(r => (r.Type!, r.Url)));
        var af = Assert.Single(rec.Affected);
        Assert.Equal(Ecosystems.NuGet, af.Ecosystem);
        var range = Assert.Single(af.Ranges);
        Assert.Equal("13.0.1", range.Events[1].Fixed);
        Assert.Empty(res.Advisories["GHSA-bbbb"].Affected[0].Ranges);
        Assert.Equal("GHSA (https://api.github.com/advisories)", p.Name);
    }

    [Fact]
    public async Task Bearer_token_is_sent_only_when_set_and_never_logged_or_reported()
    {
        var handler = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.Unauthorized));
        var (p, log) = Create(handler, token: "  " + Token + "  ");
        var res = await p.QueryAsync([new PackageCoordinate(Ecosystems.Npm, "lodash", "4.17.20")], TestContext.Current.CancellationToken);

        Assert.Equal("Bearer " + Token, handler.Requests.Single().Headers["Authorization"]);
        Assert.True(res.Failed);
        var err = Assert.Single(res.OperationalErrors);
        Assert.Equal("GHSA_QUERY_ERROR", err.Code);
        Assert.Equal("npm batch 1/1", err.Scope);
        Assert.Equal("HTTP 401 from https://api.github.com/advisories", err.Message); // query string (package list) stripped
        Assert.DoesNotContain(Token, string.Join("\n", log), StringComparison.Ordinal);
        Assert.Contains("authenticated: yes", log[0], StringComparison.Ordinal);

        var anon = new MockHttpHandler(_ => MockHttpHandler.Json("[]"));
        await Create(anon).Provider.QueryAsync([new PackageCoordinate(Ecosystems.Npm, "lodash", "4.17.20")], TestContext.Current.CancellationToken);
        Assert.False(anon.Requests.Single().Headers.ContainsKey("Authorization"));
    }

    [Fact]
    public async Task Cross_origin_pagination_link_is_refused_so_the_token_cannot_leak()
    {
        var handler = new MockHttpHandler(r =>
        {
            var resp = MockHttpHandler.Json("[]");
            resp.Headers.TryAddWithoutValidation("Link", "<https://evil.test/advisories?page=2>; rel=\"next\"");
            return resp;
        });
        var (p, _) = Create(handler, token: Token);

        var res = await p.QueryAsync([new PackageCoordinate(Ecosystems.Npm, "lodash", "4.17.20")], TestContext.Current.CancellationToken);

        Assert.Single(handler.Requests);
        Assert.True(res.Failed);
        Assert.Contains("cross-origin", res.OperationalErrors[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_failed_batch_of_several_is_partial()
    {
        var handler = new MockHttpHandler(r => HttpUtility.ParseQueryString(r.Uri.Query)["ecosystem"] == "nuget" ? MockHttpHandler.Json("{\"message\":\"not an array\"}") : MockHttpHandler.Json("[]"));
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([new PackageCoordinate(Ecosystems.Npm, "a", "1.0.0"), new PackageCoordinate(Ecosystems.NuGet, "B", "1.0.0")], TestContext.Current.CancellationToken);

        Assert.True(res.Partial);
        Assert.False(res.Failed);
        Assert.Equal("nuget batch 2/2", Assert.Single(res.OperationalErrors).Scope);
    }

    [Theory]
    [InlineData("1.2.0", ">= 1.0.0, < 1.2.3", true)]
    [InlineData("1.2.3", ">= 1.0.0, < 1.2.3", false)]
    [InlineData("4.17.20", "<= 4.17.20", true)]
    [InlineData("4.17.21", "<= 4.17.20", false)]
    [InlineData("2.0.0", "= 2.0.0", true)]
    [InlineData("2.0.0", "2.0.0", true)]
    [InlineData("2.0.1", "> 2.0.0", true)]
    [InlineData("2.0.0", "> 2.0.0", false)]
    [InlineData("1.0.0-beta.2", "< 1.0.0", true)]
    [InlineData("4.5.0.1", ">= 4.5.0, < 4.5.1", true)]
    [InlineData("1.0.0", "", true)]
    [InlineData("not-a-version", "< 2.0.0", false)]
    [InlineData("1.0.0", "< banana", false)]
    public void Ghsa_version_range_expressions(string version, string range, bool expected) =>
        Assert.Equal(expected, SemVer.MatchesGhsaRange(version, range));
}
