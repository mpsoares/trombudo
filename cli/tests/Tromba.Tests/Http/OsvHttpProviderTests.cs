using System.Net;
using System.Text.Json;
using Tromba.Advisory;
using Tromba.Model;

namespace Tromba.Tests;

public sealed class OsvHttpProviderTests
{
    private static readonly PackageCoordinate Lodash = new(Ecosystems.Npm, "lodash", "4.17.20");
    private static readonly PackageCoordinate Nj = new(Ecosystems.NuGet, "Newtonsoft.Json", "12.0.1");

    internal static (OsvHttpProvider Provider, List<TimeSpan> Delays) Create(MockHttpHandler handler, string? baseUrl = null, int batchSize = OsvHttpProvider.MaxBatchSize, TimeSpan? timeout = null, long maxBytes = HttpPolicy.MaxResponseBytes)
    {
        var delays = new List<TimeSpan>();
        var policy = new HttpPolicy
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(30),
            MaxBytes = maxBytes,
            Clock = () => TestSupport.FixedNow,
            Delay = (d, _) =>
            {
                lock (delays)
                {
                    delays.Add(d);
                }

                return Task.CompletedTask;
            },
        };
        var http = new AdvisoryHttp(new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan }, policy);
        return (new OsvHttpProvider(http, () => TestSupport.FixedNow, null, baseUrl) { BatchSize = batchSize }, delays);
    }

    internal static string Vuln(string id, string? withdrawn = null, string pkg = "lodash", string eco = "npm") => JsonSerializer.Serialize(new Dictionary<string, object?>
    {
        ["id"] = id,
        ["summary"] = "s " + id,
        ["withdrawn"] = withdrawn,
        ["severity"] = new[] { new { type = "CVSS_V3", score = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
        ["affected"] = new[] { new { package = new { ecosystem = eco, name = pkg }, ranges = new[] { new { type = "SEMVER", events = new object[] { new { introduced = "0" }, new { @fixed = "9.9.9" } } } } } },
    });

    private static string Batch(params string[][] idsPerQuery) =>
        JsonSerializer.Serialize(new { results = idsPerQuery.Select(ids => new { vulns = ids.Select(id => new { id }) }) });

    private static int QueryCount(string body) => JsonDocument.Parse(body).RootElement.GetProperty("queries").GetArrayLength();

    [Fact]
    public async Task Chunks_querybatch_at_batch_size_dedupes_and_sends_ecosystem_name_version()
    {
        var coords = Enumerable.Range(0, 5).Select(i => new PackageCoordinate(Ecosystems.Npm, "p" + i, "1.0.0")).ToList();
        var handler = new MockHttpHandler(r => MockHttpHandler.Json(Batch(Enumerable.Repeat(Array.Empty<string>(), QueryCount(r.Body)).ToArray())));
        var (p, _) = Create(handler, batchSize: 2);

        var res = await p.QueryAsync([.. coords, coords[0], new PackageCoordinate(Ecosystems.Npm, "", "1.0.0")], TestContext.Current.CancellationToken);

        var reqs = handler.Requests.ToList();
        Assert.Equal(3, reqs.Count);
        Assert.All(reqs, r => Assert.Equal("/v1/querybatch", r.Path));
        Assert.Equal([2, 2, 1], reqs.Select(r => QueryCount(r.Body)));
        var q0 = JsonDocument.Parse(reqs[0].Body).RootElement.GetProperty("queries")[0];
        Assert.Equal("npm", q0.GetProperty("package").GetProperty("ecosystem").GetString());
        Assert.Equal("p0", q0.GetProperty("package").GetProperty("name").GetString());
        Assert.Equal("1.0.0", q0.GetProperty("version").GetString());
        Assert.StartsWith("tromba/", reqs[0].Headers["User-Agent"], StringComparison.Ordinal);
        Assert.False(res.Failed || res.Partial);
        Assert.Empty(res.Matches);
    }

    [Fact]
    public async Task Follows_next_page_token_and_hydrates_each_unique_id_once()
    {
        var handler = new MockHttpHandler(r => r.Path switch
        {
            "/v1/querybatch" => MockHttpHandler.Json("""{"results":[{"vulns":[{"id":"GHSA-a"}],"next_page_token":"t1"},{"vulns":[{"id":"GHSA-a"}]}]}"""),
            "/v1/query" when r.Body.Contains("\"t1\"", StringComparison.Ordinal) => MockHttpHandler.Json("""{"vulns":[{"id":"GHSA-b"}],"next_page_token":"t2"}"""),
            "/v1/query" when r.Body.Contains("\"t2\"", StringComparison.Ordinal) => MockHttpHandler.Json("""{"vulns":[{"id":"GHSA-c"}]}"""),
            var path when path.StartsWith("/v1/vulns/", StringComparison.Ordinal) => MockHttpHandler.Json(Vuln(path["/v1/vulns/".Length..])),
            _ => MockHttpHandler.Status(HttpStatusCode.NotFound),
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([Lodash, Nj], TestContext.Current.CancellationToken);

        // Coordinates are sorted ordinally (NuGet < npm), so the first batch slot (with the page token) is Newtonsoft.Json.
        Assert.Equal(["GHSA-a", "GHSA-b", "GHSA-c"], res.Matches[Nj]);
        Assert.Equal(["GHSA-a"], res.Matches[Lodash]);
        Assert.Equal(3, handler.Requests.Count(r => r.Path.StartsWith("/v1/vulns/", StringComparison.Ordinal)));
        var page = JsonDocument.Parse(handler.Requests.First(r => r.Path == "/v1/query").Body).RootElement;
        Assert.Equal("t1", page.GetProperty("page_token").GetString());
        Assert.Equal("Newtonsoft.Json", page.GetProperty("package").GetProperty("name").GetString());
        Assert.Equal("NuGet", page.GetProperty("package").GetProperty("ecosystem").GetString());
        Assert.Equal(TestSupport.FixedNow.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture), res.Advisories["GHSA-a"].RetrievedAt);
        Assert.False(res.Partial);
    }

    [Fact]
    public async Task Repeated_page_token_is_a_loop_error_but_keeps_ids_seen_so_far()
    {
        var handler = new MockHttpHandler(r => r.Path switch
        {
            "/v1/querybatch" => MockHttpHandler.Json("""{"results":[{"vulns":[{"id":"GHSA-a"}],"next_page_token":"same"}]}"""),
            "/v1/query" => MockHttpHandler.Json("""{"vulns":[{"id":"GHSA-b"}],"next_page_token":"same"}"""),
            var path => MockHttpHandler.Json(Vuln(path["/v1/vulns/".Length..])),
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.True(res.Partial);
        var err = Assert.Single(res.OperationalErrors);
        Assert.Equal("OSV_PAGINATION_ERROR", err.Code);
        Assert.Equal("npm:lodash@4.17.20", err.Scope);
        Assert.Contains("loop", err.Message, StringComparison.Ordinal);
        Assert.Equal(["GHSA-a", "GHSA-b"], res.Matches[Lodash]);
        Assert.Single(handler.Requests, r => r.Path == "/v1/query");
    }

    [Fact]
    public async Task Hydration_is_bounded_to_eight_concurrent_requests()
    {
        var ids = Enumerable.Range(0, 30).Select(i => $"GHSA-{i:D2}").ToArray();
        var handler = new MockHttpHandler(async r =>
        {
            if (r.Path == "/v1/querybatch")
            {
                return MockHttpHandler.Json(Batch(ids));
            }

            await Task.Delay(15);
            return MockHttpHandler.Json(Vuln(r.Path["/v1/vulns/".Length..]));
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.Equal(30, res.Advisories.Count);
        Assert.InRange(handler.PeakConcurrency, 2, 8);
        Assert.Equal(ids, res.Matches[Lodash]);
    }

    [Fact]
    public async Task Withdrawn_records_are_counted_and_never_matched()
    {
        var handler = new MockHttpHandler(r => r.Path switch
        {
            "/v1/querybatch" => MockHttpHandler.Json(Batch(["GHSA-live", "GHSA-gone"])),
            "/v1/vulns/GHSA-gone" => MockHttpHandler.Json(Vuln("GHSA-gone", withdrawn: "2025-01-01T00:00:00Z")),
            _ => MockHttpHandler.Json(Vuln("GHSA-live")),
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.Equal(1, res.WithdrawnFiltered);
        Assert.Equal(["GHSA-live"], res.Matches[Lodash]);
        Assert.False(res.Advisories.ContainsKey("GHSA-gone"));
        Assert.False(res.Partial);
    }

    [Fact]
    public async Task Retries_429_and_503_honouring_retry_after_seconds_then_succeeds()
    {
        var calls = 0;
        var handler = new MockHttpHandler(r =>
        {
            if (r.Path != "/v1/querybatch")
            {
                return MockHttpHandler.Json(Vuln("GHSA-a"));
            }

            return Interlocked.Increment(ref calls) switch
            {
                1 => MockHttpHandler.Status(HttpStatusCode.TooManyRequests, "2"),
                2 => MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable),
                _ => MockHttpHandler.Json(Batch(["GHSA-a"])),
            };
        });
        var (p, delays) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.Equal(3, calls);
        Assert.Equal([TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(500)], delays);
        Assert.False(res.Partial || res.Failed);
        Assert.Equal(["GHSA-a"], res.Matches[Lodash]);
    }

    [Fact]
    public async Task Retry_after_http_date_is_relative_to_clock_and_exhaustion_fails_after_three_retries()
    {
        var date = TestSupport.FixedNow.AddSeconds(7).ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        var handler = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.TooManyRequests, date));
        var (p, delays) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.Equal(4, handler.Requests.Count);
        Assert.Equal(Enumerable.Repeat(TimeSpan.FromSeconds(7), 3), delays);
        Assert.True(res.Failed);
        var err = Assert.Single(res.OperationalErrors);
        Assert.Equal("OSV_QUERYBATCH_ERROR", err.Code);
        Assert.Equal("chunk 1/1", err.Scope);
        Assert.Equal("HTTP 429 from https://api.osv.dev/v1/querybatch", err.Message);
    }

    [Fact]
    public async Task Transient_network_errors_retry_with_exponential_backoff()
    {
        var handler = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new HttpRequestException("connection reset")));
        var (p, delays) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.Equal(4, handler.Requests.Count);
        Assert.Equal([TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(1000)], delays);
        Assert.True(res.Failed);
        Assert.Contains("connection reset", res.OperationalErrors[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Non_retryable_status_malformed_json_and_result_count_mismatch_are_reported_per_chunk()
    {
        var calls = 0;
        var handler = new MockHttpHandler(r => Interlocked.Increment(ref calls) switch
        {
            1 => MockHttpHandler.Status(HttpStatusCode.BadRequest),
            2 => MockHttpHandler.Json("{not json"),
            3 => MockHttpHandler.Json(Batch([], [])),
            _ => MockHttpHandler.Json(Batch(Array.Empty<string>())),
        });
        var (p, _) = Create(handler, batchSize: 1);
        var coords = Enumerable.Range(0, 4).Select(i => new PackageCoordinate(Ecosystems.Npm, "p" + i, "1.0.0")).ToList();

        var res = await p.QueryAsync(coords, TestContext.Current.CancellationToken);

        Assert.Equal(4, handler.Requests.Count); // 400 is not retried
        Assert.True(res.Partial);
        Assert.False(res.Failed);
        Assert.Equal(
            [("OSV_QUERYBATCH_ERROR", "chunk 1/4"), ("OSV_QUERYBATCH_ERROR", "chunk 2/4"), ("OSV_QUERYBATCH_MISMATCH", "chunk 3/4")],
            res.OperationalErrors.Select(e => (e.Code, e.Scope!)));
        Assert.Contains("malformed JSON", res.OperationalErrors[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hydration_failure_drops_only_that_id_and_marks_partial()
    {
        var handler = new MockHttpHandler(r => r.Path switch
        {
            "/v1/querybatch" => MockHttpHandler.Json(Batch(["GHSA-ok", "GHSA-bad", "GHSA-noid"])),
            "/v1/vulns/GHSA-bad" => MockHttpHandler.Status(HttpStatusCode.InternalServerError),
            "/v1/vulns/GHSA-noid" => MockHttpHandler.Json("""{"summary":"x"}"""),
            _ => MockHttpHandler.Json(Vuln("GHSA-ok")),
        });
        var (p, _) = Create(handler);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.True(res.Partial);
        Assert.Equal(["GHSA-ok"], res.Matches[Lodash]);
        Assert.Equal(["GHSA-bad", "GHSA-noid"], res.OperationalErrors.Select(e => e.Scope));
        Assert.All(res.OperationalErrors, e => Assert.Equal("OSV_HYDRATION_ERROR", e.Code));
        Assert.Contains("missing 'id'", res.OperationalErrors[1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Per_request_timeout_is_enforced_and_not_retried()
    {
        var handler = new MockHttpHandler(async r =>
        {
            await Task.Delay(TimeSpan.FromSeconds(10), r.Ct);
            return MockHttpHandler.Json("{}");
        });
        var (p, _) = Create(handler, timeout: TimeSpan.FromMilliseconds(50));

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.True(res.Failed);
        Assert.Single(handler.Requests);
        Assert.Contains("timed out", res.OperationalErrors[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Response_body_is_capped()
    {
        var handler = new MockHttpHandler(_ => MockHttpHandler.Json(Batch([new string('x', 4096)])));
        var (p, _) = Create(handler, maxBytes: 1024);

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.True(res.Failed);
        Assert.Contains("byte limit", res.OperationalErrors[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Userinfo_and_query_never_reach_names_or_errors()
    {
        var handler = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.Forbidden));
        var (p, _) = Create(handler, baseUrl: "https://user:s3cret@osv.example.test/v1/?key=s3cret");

        var res = await p.QueryAsync([Lodash], TestContext.Current.CancellationToken);

        Assert.DoesNotContain("s3cret", p.Name, StringComparison.Ordinal);
        Assert.All(res.OperationalErrors, e => Assert.DoesNotContain("s3cret", e.Message, StringComparison.Ordinal));
        Assert.Equal("OSV (https://osv.example.test/v1/)", p.Name);
    }

    [Fact]
    public void Url_redaction_helpers()
    {
        Assert.Equal("https://h.test/a/b", UrlRedaction.SanitizeUrl("https://u:p@h.test/a/b?token=x#f"));
        Assert.Equal("failed (https://h.test/x): boom", UrlRedaction.SanitizeErrorText("failed (https://u:p@h.test/x): boom"));
        Assert.Equal("https://api.test/advisories?page=2", LinkHeader.Next("<https://api.test/advisories?page=1>; rel=\"prev\", <https://api.test/advisories?page=2>; rel=\"next\""));
        Assert.Null(LinkHeader.Next("<https://api.test/x>; rel=\"last\""));
        Assert.Null(LinkHeader.Next(null));
    }
}
