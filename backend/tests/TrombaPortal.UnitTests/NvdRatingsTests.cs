using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class NvdRatingsTests
{
    private const string Cve = "CVE-2024-0001";
    private const string Nist = "nvd@nist.gov";
    private readonly Clock _clock = new();
    private readonly List<(DateTimeOffset At, string[] Ids)> _requests = [];

    [Theory]
    [InlineData("NIST wins over a higher rating", FindingSeverity.Medium,
        """{"cvssMetricV31":[{"source":"other","cvssData":{"baseSeverity":"CRITICAL"}},{"source":"nvd@nist.gov","cvssData":{"baseSeverity":"MEDIUM"}}]}""")]
    [InlineData("without NIST the highest wins", FindingSeverity.High,
        """{"cvssMetricV31":[{"source":"a","cvssData":{"baseSeverity":"LOW"}},{"source":"b","cvssData":{"baseSeverity":"HIGH"}}]}""")]
    [InlineData("the newest CVSS version of a source counts", FindingSeverity.Low,
        """{"cvssMetricV30":[{"source":"a","cvssData":{"baseSeverity":"HIGH"}}],"cvssMetricV40":[{"source":"a","cvssData":{"baseSeverity":"LOW"}}]}""")]
    [InlineData("CVSS 2.0 has the severity on the metric", FindingSeverity.Medium,
        """{"cvssMetricV2":[{"source":"nvd@nist.gov","baseSeverity":"MEDIUM","cvssData":{"baseScore":6.8}}]}""")]
    [InlineData("SSVC is not a rating", FindingSeverity.Unknown,
        """{"ssvcV203":[{"source":"a","ssvcData":{"baseSeverity":"HIGH"},"baseSeverity":"HIGH"}]}""")]
    [InlineData("NONE is not a rating", FindingSeverity.Unknown,
        """{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"baseSeverity":"NONE"}}]}""")]
    [InlineData("nobody rated it", FindingSeverity.Unknown, "{}")]
    public async Task PicksTheRating(string why, FindingSeverity expected, string metrics)
    {
        var ratings = await Create(_ => Json($$$"""{"vulnerabilities":[{"cve":{"id":"{{{Cve}}}","metrics":{{{metrics}}}}}]}""")).GetAsync([Cve], default);

        Assert.True(expected == ratings.GetValueOrDefault(Cve), why);
    }

    [Fact]
    public async Task RejectedCve_HasNoRating()
    {
        var ratings = await Create(_ => Json($$$"""{"vulnerabilities":[{"cve":{"id":"{{{Cve}}}","vulnStatus":"Rejected","metrics":{"cvssMetricV31":[{"source":"{{{Nist}}}","cvssData":{"baseSeverity":"HIGH"}}]} } }]}""")).GetAsync([Cve], default);

        Assert.Equal(FindingSeverity.Unknown, ratings.GetValueOrDefault(Cve));
    }

    [Fact]
    public async Task AsksForAtMost100AtATime_SixSecondsApart_AndOnlyOnce()
    {
        var cves = Enumerable.Range(1000, 250).Select(n => $"CVE-2024-{n}").ToArray();
        var nvd = Create(Rated);

        var ratings = await nvd.GetAsync([.. cves, .. cves, "cve-2024-1000", "GHSA-not-a-cve", "CVE-2024-1&x=1"], default);
        await nvd.GetAsync(cves, default);

        Assert.Equal([100, 100, 50], _requests.Select(r => r.Ids.Length));
        Assert.Equal(cves, _requests.SelectMany(r => r.Ids));
        Assert.All(cves, cve => Assert.Equal(FindingSeverity.High, ratings[cve]));
        Assert.All(_requests.Zip(_requests.Skip(1)), pair => Assert.True(pair.Second.At - pair.First.At >= TimeSpan.FromSeconds(6)));
    }

    [Fact]
    public async Task CallersAtTheSameTime_ShareTheLimit()
    {
        var nvd = Create(Rated);

        await Task.WhenAll(Enumerable.Range(1000, 4).Select(n => Task.Run(() => nvd.GetAsync([$"CVE-2024-{n}"], default))));

        Assert.Equal(4, _requests.Count);
        Assert.All(_requests.Zip(_requests.Skip(1)), pair => Assert.True(pair.Second.At - pair.First.At >= TimeSpan.FromSeconds(6)));
    }

    [Fact]
    public async Task CveThatNvdDoesNotKnow_IsAskedForOnce()
    {
        var nvd = Create(_ => Json("""{"vulnerabilities":[]}"""));

        Assert.Equal(FindingSeverity.Unknown, (await nvd.GetAsync([Cve], default)).GetValueOrDefault(Cve));
        await nvd.GetAsync([Cve], default);

        Assert.Single(_requests);
    }

    public static TheoryData<string, Func<HttpResponseMessage>> Failures => new()
    {
        { "404", () => new(HttpStatusCode.NotFound) },
        { "403", () => new(HttpStatusCode.Forbidden) },
        { "503", () => new(HttpStatusCode.ServiceUnavailable) },
        { "redirect", () => new(HttpStatusCode.Redirect) },
        { "timeout", () => throw new TaskCanceledException() },
        { "not JSON", () => Json("<html>") },
        { "no list", () => Json("{}") },
    };

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task Failure_PausesFor30Minutes_AndIsNotCachedAsNoRating(string why, Func<HttpResponseMessage> fail)
    {
        var failing = true;
        var nvd = Create(ids => failing ? fail() : Rated(ids));

        Assert.Empty(await nvd.GetAsync([Cve], default));
        failing = false;
        _clock.Now += TimeSpan.FromMinutes(29);
        Assert.Empty(await nvd.GetAsync([Cve], default));
        Assert.True(_requests.Count == 1, why);

        _clock.Now += TimeSpan.FromMinutes(2);
        Assert.Equal(FindingSeverity.High, (await nvd.GetAsync([Cve], default))[Cve]);
    }

    [Fact]
    public async Task Failure_IsCountedForNvd()
    {
        var counted = 0;
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, self) => { if (instrument.Name == "tromba.feeds.failures") self.EnableMeasurementEvents(instrument); }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
                if (tag is { Key: "feed", Value: "nvd" }) Interlocked.Increment(ref counted);
        });
        listener.Start();

        await Create(_ => new HttpResponseMessage(HttpStatusCode.NotFound)).GetAsync([Cve], default);

        Assert.Equal(1, counted);
    }

    [Fact]
    public async Task Failure_KeepsTheRatingsThatArrivedBefore()
    {
        var cves = Enumerable.Range(1000, 150).Select(n => $"CVE-2024-{n}").ToArray();
        var nvd = Create(ids => ids.Length < 100 ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : Rated(ids));

        Assert.Equal(cves[..100], (await nvd.GetAsync(cves, default)).Keys.Order());
    }

    [Fact]
    public async Task CancelledRun_IsNotAFailure()
    {
        using var stop = new CancellationTokenSource();
        var nvd = Create(ids => { if (!stop.IsCancellationRequested) { stop.Cancel(); throw new TaskCanceledException(); } return Rated(ids); });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => nvd.GetAsync([Cve], stop.Token));

        Assert.Equal(FindingSeverity.High, (await nvd.GetAsync([Cve], default))[Cve]);
    }

    [Fact]
    public async Task Disabled_AsksNothing()
    {
        Assert.Empty(await Create(Rated, enabled: false).GetAsync([Cve], default));

        Assert.Empty(_requests);
    }

    private NvdRatings Create(Func<string[], HttpResponseMessage> respond, bool enabled = true) => new(
        new StubFactory(new StubHandler(request =>
        {
            var ids = Uri.UnescapeDataString(request.RequestUri!.Query)["?cveIds=".Length..].Split(',');
            _requests.Add((_clock.Now, ids));
            return respond(ids);
        })),
        new MemoryCache(new MemoryCacheOptions()), Options.Create(new ScanningOptions { NvdEnabled = enabled }), _clock, NullLogger<NvdRatings>.Instance);

    private static HttpResponseMessage Rated(string[] ids) => Json(
        $$"""{"vulnerabilities":[{{string.Join(',', ids.Select(id => $$$"""{"cve":{"id":"{{{id}}}","metrics":{"cvssMetricV31":[{"source":"{{{Nist}}}","cvssData":{"baseSeverity":"HIGH"}}]} } }"""))}}]}""");

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>A wait moves this clock forward instead of taking time.</summary>
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime > TimeSpan.Zero) Now += dueTime;
            return System.CreateTimer(callback, state, TimeSpan.FromMilliseconds(1), Timeout.InfiniteTimeSpan);
        }
    }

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
