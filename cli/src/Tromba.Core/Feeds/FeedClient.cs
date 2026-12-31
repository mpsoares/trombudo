using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Feeds;

internal sealed class FeedException(string reason) : Exception(reason);

// Each instance is bound to one trusted endpoint and one run. Never share authentication
// or transport state with advisory providers, restore tools or the managed scanner.
internal sealed partial class FeedClient : IDisposable
{
    private readonly ScanDependencies _deps;
    private readonly HttpClient _http;
    private readonly string _root;
    private readonly string _ecosystem;
    private readonly AuthenticationHeaderValue _auth;

    internal static void StripSecrets(ProcessStartInfo psi)
    {
        psi.Environment.Remove("TROMBA_NUGET_TOKEN");
        psi.Environment.Remove("TROMBA_NPM_TOKEN");
        psi.Environment.Remove("TROMBA_USER_TOKEN");
        psi.Environment.Remove("TROMBA_API_KEY");
        psi.Environment.Remove("TROMBA_AI_API_KEY");
    }

    [GeneratedRegex(@"^https://pkgs\.dev\.azure\.com/[a-zA-Z0-9_-]+/(?:[a-zA-Z0-9_.-]+/)?_packaging/[a-zA-Z0-9_.-]+(?:@[a-zA-Z0-9_.-]+)?/\z", RegexOptions.CultureInvariant)]
    private static partial Regex TrustedRoot();

    internal static string[] Endpoints(string ecosystem, ScanDependencies deps)
    {
        var value = deps.GetEnvironmentVariable(ecosystem == Ecosystems.NuGet ? "TROMBA_NUGET_FEED" : "TROMBA_NPM_FEED") ?? "";
        var urls = value.Split(',', StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal).ToArray();
        if (urls.Length > (ecosystem == Ecosystems.NuGet ? 2 : 1)) throw new FeedException("unsupported-feed-count");
        return urls;
    }

    public FeedClient(string ecosystem, ScanDependencies deps, string? endpoint = null)
    {
        _deps = deps;
        _ecosystem = ecosystem;
        var prefix = ecosystem == Ecosystems.NuGet ? "TROMBA_NUGET_" : "TROMBA_NPM_";
        var suffix = ecosystem == Ecosystems.NuGet ? "nuget/v3/index.json" : "npm/registry/";
        var url = (endpoint ?? deps.GetEnvironmentVariable(prefix + "FEED"))?.Replace("%40", "@", StringComparison.Ordinal);
        if (string.IsNullOrEmpty(url)) throw new FeedException("feed-not-configured");
        if (url.Length > 2048 || !url.EndsWith(suffix, StringComparison.Ordinal)
            || !TrustedRoot().IsMatch(url[..^suffix.Length]) || url.Split('/').Any(s => s is "." or ".."))
            throw new FeedException("invalid-feed-url");
        _root = url;
        var token = deps.GetEnvironmentVariable(prefix + "TOKEN");
        if (string.IsNullOrWhiteSpace(token)) throw new FeedException("token-not-configured");
        _auth = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes("tromba:" + token)));
        _http = deps.HttpHandler is { } handler ? new HttpClient(handler, disposeHandler: false)
            : new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
    }

    private async Task<JsonDocument> ReadAsync(string url, CancellationToken ct)
    {
        // Azure serves full npm packuments only (vite is ~40 MB); abbreviated metadata is ignored.
        const int maxBytes = 64 * 1024 * 1024;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Authorization = _auth;
                req.Headers.Add("X-TFS-FedAuthRedirect", "Suppress");
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                using var response = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, limit.Token);
                var status = response.StatusCode;
                if (attempt == 0 && (status == HttpStatusCode.TooManyRequests || (int)status >= 500))
                {
                    await _deps.Delay(TimeSpan.FromSeconds(1), limit.Token);
                    continue;
                }
                if (status != HttpStatusCode.OK)
                    throw new FeedException(status switch
                    {
                        HttpStatusCode.Unauthorized => "authentication-failed",
                        HttpStatusCode.Forbidden => "access-denied",
                        HttpStatusCode.NotFound => "unconfirmed-absence",
                        HttpStatusCode.TooManyRequests => "rate-limited",
                        _ => "feed-unreachable",
                    });
                if (response.Content.Headers.ContentLength > maxBytes) throw new FeedException("metadata-too-large");
                await response.Content.LoadIntoBufferAsync(maxBytes, limit.Token);
                return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(limit.Token));
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new FeedException("timeout"); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException)
        {
            throw new FeedException(ex is JsonException ? "invalid-metadata" : "feed-unreachable");
        }
    }

    public void Dispose() => _http.Dispose();
}
