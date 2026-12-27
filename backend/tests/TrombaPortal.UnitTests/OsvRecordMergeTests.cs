using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>OSV has several records for one vulnerability. Only the ones from GitHub (GHSA) have a rating.</summary>
public sealed class OsvRecordMergeTests
{
    private static readonly Dictionary<string, string> Records = new()
    {
        ["GHSA-rated-cve"] = """{"aliases":["CVE-2024-0001","PYSEC-1"],"database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"lib","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.5.0"}]}]}]}""",
        ["PYSEC-1"] = """{"aliases":["CVE-2024-0001","GHSA-rated-cve"]}""",
        ["GO-1"] = """{"aliases":["CVE-2024-0002","GHSA-elsewhere"]}""",
        ["GHSA-elsewhere"] = """{"aliases":["CVE-2024-0002"],"database_specific":{"severity":"CRITICAL"}}""",
        ["GHSA-no-cve"] = """{"aliases":["RUSTSEC-1"],"database_specific":{"severity":"LOW"}}""",
        ["RUSTSEC-1"] = """{"aliases":["GHSA-no-cve"]}""",
        ["GO-gone"] = """{"aliases":["GHSA-missing"]}""",
        ["GO-related"] = """{"aliases":["CVE-2024-0003"],"related":["GHSA-elsewhere"]}""",
    };

    [Theory]
    [InlineData("PYSEC-1", "GHSA-rated-cve")]
    [InlineData("GHSA-rated-cve", "PYSEC-1")]
    public async Task RecordsWithTheSameCve_AreOneAdvisory(string first, string second)
    {
        var found = Assert.Single((await Query([first, second])).Advisories);

        Assert.Equal(("CVE-2024-0001", FindingSeverity.High, "1.5.0", "GHSA-rated-cve"),
            (found.ExternalId, found.Severity, found.FixedVersion, found.GhsaId));
        Assert.Empty(found.MergedIds);
    }

    [Theory]
    [InlineData("RUSTSEC-1", "GHSA-no-cve")]
    [InlineData("GHSA-no-cve", "RUSTSEC-1")]
    public async Task RecordWithoutCve_JoinsTheGitHubAdvisoryItNames(string first, string second)
    {
        var found = Assert.Single((await Query([first, second])).Advisories);

        Assert.Equal(("GHSA-no-cve", FindingSeverity.Low), (found.ExternalId, found.Severity));
        Assert.Equal(["RUSTSEC-1"], found.MergedIds);
    }

    [Fact]
    public async Task UnratedRecord_TakesTheRatingOfTheGitHubAdvisoryItNames()
    {
        var found = Assert.Single((await Query(["GO-1"])).Advisories);

        Assert.Equal(("CVE-2024-0002", FindingSeverity.Critical), (found.ExternalId, found.Severity));
    }

    [Fact]
    public async Task RecordWithoutCve_KeepsItsIdWhenOsvDoesNotListTheGitHubAdvisory()
    {
        var found = Assert.Single((await Query(["RUSTSEC-1"])).Advisories);

        Assert.Equal(("RUSTSEC-1", FindingSeverity.Low), (found.ExternalId, found.Severity));
        Assert.Empty(found.MergedIds);
    }

    [Fact]
    public async Task RatingStaysUnknown_WhenTheGitHubAdvisoryDoesNotExist() =>
        Assert.Equal(FindingSeverity.Unknown, Assert.Single((await Query(["GO-gone"])).Advisories).Severity);

    [Fact]
    public async Task RelatedAdvisories_AreNotUsed() =>
        Assert.Equal(FindingSeverity.Unknown, Assert.Single((await Query(["GO-related"])).Advisories).Severity);

    [Fact]
    public async Task ServerErrorOnTheRating_FailsTheQuery() =>
        await Assert.ThrowsAsync<HttpRequestException>(() => Query(["GO-1"], failing: "GHSA-elsewhere"));

    [Fact]
    public async Task RatingIsFetchedOnceForAllPackages()
    {
        var (_, requested) = await Query(["GO-1"], packages: 3);

        Assert.Equal(1, requested.Count(id => id == "GHSA-elsewhere"));
    }

    private static async Task<(IReadOnlyList<FeedAdvisory> Advisories, List<string> Requested)> Query(
        string[] ids, int packages = 1, string? failing = null)
    {
        var requested = new List<string>();
        var handler = new StubHandler(request =>
        {
            if (request.Method == HttpMethod.Post)
                return Json(JsonSerializer.Serialize(new { results = Enumerable.Repeat(new { vulns = ids.Select(id => new { id }) }, packages) }));
            var id = request.RequestUri!.Segments[^1];
            requested.Add(id);
            if (id == failing) return new HttpResponseMessage(HttpStatusCode.InternalServerError);
            return Records.TryGetValue(id, out var record) ? Json(record) : new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var queries = Enumerable.Range(0, packages).Select(_ => new FeedPackageQuery(Guid.NewGuid(), "pypi", "lib", "1.0.0")).ToArray();
        var found = await new HttpVulnerabilityFeedClient(new StubFactory(handler), Options.Create(new ScanningOptions()),
            NullLogger<HttpVulnerabilityFeedClient>.Instance).QueryOsvAsync(queries, CancellationToken.None);
        return (found[queries[0].PackageId], requested);
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
