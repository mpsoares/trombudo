using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;

namespace TrombaPortal.Modules.Scanning.Services.PackageScoring;

/// <summary>
/// Reads deps.dev and the download counts of npm and NuGet, without an account. Only the ecosystem, name and version of a package are
/// sent. Make one for each run: it remembers repositories, and hosts that asked to be left alone.
/// </summary>
internal sealed class PackageFactsClient(IHttpClientFactory http, ScanningOptions options)
{
    public const string HttpClientName = "PackageScoring";
    public const int MaxResponseBytes = 32 * 1024 * 1024;
    private const int MaxUrlLength = 500;
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<string, Lazy<Task<Lookup<Repository>>>> _repositories = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, bool> _paused = new(StringComparer.Ordinal);

    public enum Outcome { Ok, NotFound, Error, RateLimited }

    public sealed record Lookup<T>(Outcome Outcome, T? Value = null, string? Error = null) where T : class;

    public sealed record Releases(DateTimeOffset? First, DateTimeOffset? Latest, int InTwoYears);

    public sealed record Version(bool HasLicense, bool IsDeprecated, bool IsUnlisted, string? SourceRepoUrl, string? RepositoryKey);

    public sealed record Repository(int? Stars, int? Forks, decimal? Scorecard, IReadOnlyDictionary<string, int> Checks);

    public sealed record Downloads(long Count, bool IsTotal);

    public int PausedHosts => _paused.Count;

    public Task<Lookup<Releases>> GetReleasesAsync(string ecosystem, string name, DateTimeOffset now, CancellationToken ct) =>
        GetAsync("deps_dev", PackageUrl(ecosystem, name), root =>
        {
            var dates = Items(root, "versions").Select(v => Date(v, "publishedAt")).OfType<DateTimeOffset>().ToList();
            return new Releases(dates.Count == 0 ? null : dates.Min(), dates.Count == 0 ? null : dates.Max(), dates.Count(d => d >= now.AddYears(-2)));
        }, ct);

    public Task<Lookup<Version>> GetVersionAsync(string ecosystem, string name, string version, CancellationToken ct)
    {
        var known = ecosystem switch
        {
            "go" when !version.StartsWith('v') => "v" + version,
            "nuget" => HttpPackageRegistryClient.NormalizeNuGetVersion(version),
            _ => version
        };
        return GetAsync("deps_dev", $"{PackageUrl(ecosystem, name)}/versions/{Uri.EscapeDataString(known)}", root =>
        {
            // For NuGet, deps.dev calls an unlisted version deprecated.
            var flagged = root.TryGetProperty("isDeprecated", out var value) && value.ValueKind == JsonValueKind.True;
            var unlisted = flagged && string.Equals(Text(root, "deprecatedReason"), "Unlisted", StringComparison.OrdinalIgnoreCase);
            var key = Items(root, "relatedProjects").Where(p => Text(p, "relationType") == "SOURCE_REPO" && p.TryGetProperty("projectKey", out var k) && k.ValueKind == JsonValueKind.Object)
                .Select(p => Text(p.GetProperty("projectKey"), "id")).FirstOrDefault(id => id is not null);
            var link = Items(root, "links").Where(l => Text(l, "label") == "SOURCE_REPO").Select(l => Text(l, "url")).FirstOrDefault();
            return new Version(
                root.TryGetProperty("licenses", out var licenses) && licenses.ValueKind == JsonValueKind.Array
                    && licenses.EnumerateArray().Any(l => l.ValueKind == JsonValueKind.String && l.GetString() is { Length: > 0 } id && id != "non-standard"),
                flagged && !unlisted, unlisted, SafeUrl(key is null ? link : "https://" + key) ?? SafeUrl(link), key);
        }, ct);
    }

    /// <summary>Many packages come from the same repository, so each is read once.</summary>
    public Task<Lookup<Repository>> GetRepositoryAsync(string key, CancellationToken ct) =>
        _repositories.GetOrAdd(key, k => new(() => GetAsync("deps_dev", $"{Base(options.DepsDevBaseUrl)}projects/{Uri.EscapeDataString(k)}", root =>
        {
            var scorecard = root.TryGetProperty("scorecard", out var card) && card.ValueKind == JsonValueKind.Object ? card : default;
            var hasCard = scorecard.ValueKind == JsonValueKind.Object;
            var checks = new Dictionary<string, int>(StringComparer.Ordinal);
            // A check that could not decide has -1.
            if (hasCard)
                foreach (var check in Items(scorecard, "checks"))
                    if (Text(check, "name") is { } name && Number(check, "score") is >= 0 and <= 10 and var score) checks[name] = (int)score;
            return new Repository((int?)Number(root, "starsCount", int.MaxValue), (int?)Number(root, "forksCount", int.MaxValue),
                hasCard && Number(scorecard, "overallScore", 10) is { } overall ? Math.Round(overall, 2) : null, checks);
        }, ct))).Value;

    /// <returns>Not found for an ecosystem without public download counts.</returns>
    public Task<Lookup<Downloads>> GetDownloadsAsync(string ecosystem, string name, CancellationToken ct) => ecosystem switch
    {
        "npm" => GetAsync("npm_downloads", Base(options.NpmDownloadsBaseUrl) + string.Join('/', name.Split('/').Select(Uri.EscapeDataString)),
            root => Number(root, "downloads") is { } count ? new Downloads((long)count, false) : null, ct),
        "nuget" => GetAsync("nuget_search", $"{options.NuGetSearchBaseUrl}?q={Uri.EscapeDataString("packageid:" + name)}&prerelease=false&take=1",
            root => Items(root, "data").Where(p => string.Equals(Text(p, "id"), name, StringComparison.OrdinalIgnoreCase))
                .Select(p => Number(p, "totalDownloads") is { } count ? new Downloads((long)count, true) : null).FirstOrDefault(), ct),
        _ => Task.FromResult(new Lookup<Downloads>(Outcome.NotFound))
    };

    /// <param name="read">Null when the answer does not have what was asked for.</param>
    private async Task<Lookup<T>> GetAsync<T>(string source, string url, Func<JsonElement, T?> read, CancellationToken ct) where T : class
    {
        var host = new Uri(url).Host;
        var result = _paused.ContainsKey(host) ? new Lookup<T>(Outcome.RateLimited, Error: $"{host}: too many requests") : await SendAsync(host, url, read, ct);
        if (result.Outcome == Outcome.RateLimited) _paused.TryAdd(host, true);
        TrombaTelemetry.RecordPackageScoringFetch(source, result.Outcome switch
        {
            Outcome.Ok => "ok",
            Outcome.NotFound => "not_found",
            Outcome.RateLimited => "rate_limited",
            _ => "error"
        });
        return result;
    }

    private async Task<Lookup<T>> SendAsync<T>(string host, string url, Func<JsonElement, T?> read, CancellationToken ct) where T : class
    {
        var client = http.CreateClient(HttpClientName);
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var response = await client.GetAsync(url, ct);
                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone) return new(Outcome.NotFound);
                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    if (attempt > 0) return new(Outcome.RateLimited, Error: $"{host}: too many requests");
                    await Task.Delay(RetryAfter(response), ct);
                    continue;
                }
                if (!response.IsSuccessStatusCode) return new(Outcome.Error, Error: $"{host}: HTTP {(int)response.StatusCode}");

                await using var stream = await response.Content.ReadAsStreamAsync(ct);
                using var json = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
                if (json.RootElement.ValueKind != JsonValueKind.Object) return new(Outcome.Error, Error: $"{host}: unexpected answer");
                return read(json.RootElement) is { } value ? new(Outcome.Ok, value) : new(Outcome.NotFound);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
            {
                return new(Outcome.Error, Error: $"{host}: {(ex is JsonException ? "unexpected answer" : ex is OperationCanceledException ? "no answer in time" : "request failed")}");
            }
        }
    }

    private static TimeSpan RetryAfter(HttpResponseMessage response)
    {
        var header = response.Headers.RetryAfter;
        var delay = header?.Delta ?? (header?.Date is { } date ? date - DateTimeOffset.UtcNow : TimeSpan.FromSeconds(1));
        return delay < TimeSpan.Zero ? TimeSpan.Zero : delay > MaxRetryAfter ? MaxRetryAfter : delay;
    }

    private string PackageUrl(string ecosystem, string name) => $"{Base(options.DepsDevBaseUrl)}systems/{ecosystem}/packages/{Uri.EscapeDataString(name)}";

    private static string Base(string url) => url.EndsWith('/') ? url : url + "/";

    /// <summary>The address is shown as a link, so nothing but plain https is kept.</summary>
    private static string? SafeUrl(string? url)
    {
        if (url is null) return null;
        if (url.StartsWith("git+", StringComparison.Ordinal)) url = url[4..];
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && uri.AbsoluteUri.Length <= MaxUrlLength
            ? uri.AbsoluteUri : null;
    }

    private static IEnumerable<JsonElement> Items(JsonElement element, string property) =>
        element.TryGetProperty(property, out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object) : [];

    private static string? Text(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text ? text : null;

    private static decimal? Number(JsonElement element, string property, long max = long.MaxValue) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetDecimal(out var number) && number >= 0 && number <= max ? number : null;

    private static DateTimeOffset? Date(JsonElement element, string property) =>
        DateTimeOffset.TryParse(Text(element, property), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) ? date : null;
}
