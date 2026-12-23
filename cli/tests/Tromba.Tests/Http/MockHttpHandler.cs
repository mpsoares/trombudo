using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Text;

namespace Tromba.Tests;

/// <summary>In-process HTTP transport: routes each request to a delegate, records requests, tracks peak concurrency.</summary>
internal sealed class MockHttpHandler(Func<MockHttpHandler.Request, Task<HttpResponseMessage>> route) : HttpMessageHandler
{
    private int _inFlight;
    private int _peak;

    public MockHttpHandler(Func<Request, HttpResponseMessage> route) : this(r => Task.FromResult(route(r)))
    {
    }

    public sealed record Request(HttpMethod Method, Uri Uri, string Body, IReadOnlyDictionary<string, string> Headers, CancellationToken Ct)
    {
        public string PathAndQuery => Uri.PathAndQuery;
        public string Path => Uri.AbsolutePath;
    }

    public ConcurrentQueue<Request> Requests { get; } = new();

    public int PeakConcurrency => Volatile.Read(ref _peak);

    public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Status(HttpStatusCode status, string? retryAfter = null)
    {
        var r = new HttpResponseMessage(status) { Content = new StringContent("") };
        if (retryAfter is not null)
        {
            r.Headers.TryAddWithoutValidation("Retry-After", retryAfter);
        }

        return r;
    }

    private static async Task<string> ReadBodyAsync(HttpContent content, CancellationToken ct)
    {
        if (!content.Headers.ContentEncoding.Contains("gzip")) return await content.ReadAsStringAsync(ct);
        await using var gzip = new GZipStream(await content.ReadAsStreamAsync(ct), CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return await reader.ReadToEndAsync(ct);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await ReadBodyAsync(request.Content, cancellationToken);
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
        var rec = new Request(request.Method, request.RequestUri!, body, headers, cancellationToken);
        Requests.Enqueue(rec);
        var now = Interlocked.Increment(ref _inFlight);
        int seen;
        while (now > (seen = Volatile.Read(ref _peak)) && Interlocked.CompareExchange(ref _peak, now, seen) != seen)
        {
        }

        try
        {
            return await route(rec);
        }
        finally
        {
            Interlocked.Decrement(ref _inFlight);
        }
    }
}
