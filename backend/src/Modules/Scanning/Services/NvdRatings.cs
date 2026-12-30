using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Scanning.Services.Watchlist;

namespace TrombaPortal.Modules.Scanning.Services;

public enum NvdTestResult { Reachable, KeyRejected, Failed, Disabled }

public sealed record NvdWatchlistItem(
    string CveId,
    string? Description,
    FindingSeverity Severity,
    decimal? CvssScore,
    DateTimeOffset? PublishedAt,
    string? Vendor = null,
    string? Product = null,
    IReadOnlyList<AffectedVersionEntry>? AffectedVersions = null);

public sealed record NvdCveRating(FindingSeverity Severity, decimal? CvssScore, string? Summary);

/// <summary>
/// Severities and watchlist keyword searches from NVD API 2.0. One instance serves the whole process, because NVD limits
/// the requests of an address, not of a caller. The gate is released after each request so scans and watchlist share it cleanly.
/// </summary>
public sealed partial class NvdRatings(IHttpClientFactory clients, IMemoryCache cache, IOptions<ScanningOptions> options,
    TimeProvider clock, ILogger<NvdRatings> logger)
{
    public const string HttpClientName = "Nvd";
    private const int MaxIdsPerRequest = 100; // NVD answers 404 to more.
    private const int SearchResultsPerPage = 2000;
    private const string TestCve = "CVE-2021-44228";
    private const string Nist = "nvd@nist.gov";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(6);
    private static readonly TimeSpan Spacing = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan PauseAfterFailure = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan MaxSearchWindow = TimeSpan.FromDays(120);
    private static readonly string[] MetricsNewestFirst = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];

    private readonly SemaphoreSlim gate = new(1, 1);
    private DateTimeOffset nextRequestAt;
    private DateTimeOffset pausedUntil;

    /// <summary>The severity of each CVE that NVD answered for. <c>Unknown</c> means NVD has no rating; a missing CVE means there was no answer.</summary>
    /// <param name="readKey">Called before each request. If it throws, the request counts as failed; it is never sent without the key.</param>
    public async Task<Dictionary<string, FindingSeverity>> GetAsync(IEnumerable<string> cves,
        Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        var detailed = await GetDetailsAsync(cves, readKey, ct);
        return detailed.ToDictionary(kv => kv.Key, kv => kv.Value.Severity, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Severity, numeric CVSS score, and short English summary for each CVE NVD answered for.</summary>
    public async Task<Dictionary<string, NvdCveRating>> GetDetailsAsync(IEnumerable<string> cves,
        Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        var ratings = new Dictionary<string, NvdCveRating>(StringComparer.OrdinalIgnoreCase);
        if (!options.Value.NvdEnabled) return ratings;

        var wanted = cves.Where(cve => CvePattern().IsMatch(cve)).Select(cve => cve.ToUpperInvariant()).Distinct().ToArray();
        while (ReadCache(wanted, ratings).Length > 0)
        {
            // Released after each request, so that a connection test or watchlist search does not wait for a whole run.
            await gate.WaitAsync(ct);
            try
            {
                // Another caller may have asked for the same CVEs, or failed, while this one waited.
                var batch = ReadCache(wanted, ratings).Take(MaxIdsPerRequest).ToArray();
                if (batch.Length == 0 || clock.GetUtcNow() < pausedUntil) break;

                var found = await FetchAsync(batch, readKey, ct);
                foreach (var cve in batch)
                    ratings[cve] = cache.Set(CacheKey(cve), found.GetValueOrDefault(cve) ?? new NvdCveRating(FindingSeverity.Unknown, null, null), Lifetime);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                pausedUntil = clock.GetUtcNow() + PauseAfterFailure;
                TrombaTelemetry.RecordFeedFailure("nvd");
                logger.LogWarning(ex, "Could not read severities from NVD. The next attempt is in {Minutes} minutes or later.", PauseAfterFailure.TotalMinutes);
                break;
            }
            finally
            {
                gate.Release();
            }
        }

        return ratings;
    }

    /// <summary>
    /// Searches NVD API 2.0 by keyword across <paramref name="since"/>..<paramref name="until"/>, splitting gaps longer
    /// than 120 days into separate windows and reading all pages. Shares the gate, spacing, key, and pause with <see cref="GetAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<NvdWatchlistItem>> SearchKeywordAsync(
        string keyword,
        DateTimeOffset since,
        DateTimeOffset until,
        Func<CancellationToken, Task<string?>> readKey,
        CancellationToken ct)
    {
        if (!options.Value.NvdEnabled) return [];

        var results = new List<NvdWatchlistItem>();
        foreach (var (winStart, winEnd) in SplitWindows(since, until, MaxSearchWindow))
        {
            var startIndex = 0;
            while (true)
            {
                await gate.WaitAsync(ct);
                try
                {
                    if (clock.GetUtcNow() < pausedUntil)
                    {
                        throw new WatchlistSourceException("NVD", "NVD is paused after a recent failure.");
                    }

                    var url = $"{options.Value.NvdCveUrl}" +
                        $"?keywordSearch={Uri.EscapeDataString(keyword)}" +
                        $"&lastModStartDate={Uri.EscapeDataString(FormatNvdDate(winStart))}" +
                        $"&lastModEndDate={Uri.EscapeDataString(FormatNvdDate(winEnd))}" +
                        $"&noRejected&startIndex={startIndex}&resultsPerPage={SearchResultsPerPage}";

                    using var doc = await SendJsonAsync(url, readKey, ct);
                    var root = doc.RootElement;
                    if (Get(root, "vulnerabilities") is not { ValueKind: JsonValueKind.Array } list)
                    {
                        throw new JsonException("Invalid NVD response.");
                    }

                    var totalResults = Get(root, "totalResults") is { ValueKind: JsonValueKind.Number } tr && tr.TryGetInt32(out var total)
                        ? total
                        : list.GetArrayLength();

                    var pageCount = 0;
                    foreach (var item in list.EnumerateArray())
                    {
                        pageCount++;
                        if (Get(item, "cve") is not { } cve || Text(cve, "id") is not { } id) continue;
                        if (string.Equals(Text(cve, "vulnStatus"), "Rejected", StringComparison.OrdinalIgnoreCase)) continue;

                        var (severity, score) = ReadSeverityAndScore(cve);
                        var description = ReadEnglishDescription(cve);
                        DateTimeOffset? published = Text(cve, "published") is { } pubText
                            && DateTimeOffset.TryParse(pubText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedPub)
                                ? parsedPub
                                : null;
                        var (vendor, product, affected) = ReadConfigurations(cve);

                        results.Add(new NvdWatchlistItem(id.Trim().ToUpperInvariant(), description, severity, score, published, vendor, product, affected));
                    }

                    startIndex += pageCount;
                    if (pageCount == 0 || startIndex >= totalResults)
                    {
                        break;
                    }
                }
                catch (WatchlistSourceException)
                {
                    throw;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    pausedUntil = clock.GetUtcNow() + PauseAfterFailure;
                    TrombaTelemetry.RecordFeedFailure("nvd");
                    logger.LogWarning(ex, "Could not search NVD for watchlist. The next attempt is in {Minutes} minutes or later.", PauseAfterFailure.TotalMinutes);
                    var reason = ex is HttpRequestException { StatusCode: { } status }
                        ? $"HTTP {(int)status}"
                        : ex is CryptographicException
                            ? "API key unavailable"
                            : ex.GetType().Name;
                    throw new WatchlistSourceException("NVD", reason, ex);
                }
                finally
                {
                    gate.Release();
                }
            }
        }

        return results;
    }

    /// <summary>Asks for one CVE, also during the pause after a failure. A success ends that pause. An unreadable key throws.</summary>
    public async Task<NvdTestResult> TestAsync(Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        if (!options.Value.NvdEnabled) return NvdTestResult.Disabled;

        await gate.WaitAsync(ct);
        try
        {
            await FetchAsync([TestCve], readKey, ct);
            pausedUntil = default;
            return NvdTestResult.Reachable;
        }
        catch (Exception ex) when (ex is not CryptographicException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "The NVD connection test failed.");
            return ex is HttpRequestException && ex.Message.Contains("apiKey", StringComparison.OrdinalIgnoreCase)
                ? NvdTestResult.KeyRejected : NvdTestResult.Failed;
        }
        finally
        {
            gate.Release();
        }
    }

    public static IReadOnlyList<(DateTimeOffset Start, DateTimeOffset End)> SplitWindows(
        DateTimeOffset since,
        DateTimeOffset until,
        TimeSpan maxWindow)
    {
        if (since >= until)
        {
            return [(until, until)];
        }

        var windows = new List<(DateTimeOffset, DateTimeOffset)>();
        var cursor = since;
        while (cursor < until)
        {
            var next = cursor + maxWindow;
            if (next > until) next = until;
            windows.Add((cursor, next));
            cursor = next;
        }

        return windows;
    }

    private string[] ReadCache(string[] cves, Dictionary<string, NvdCveRating> ratings)
    {
        foreach (var cve in cves)
            if (cache.TryGetValue(CacheKey(cve), out NvdCveRating? rating) && rating is not null) ratings[cve] = rating;
        return [.. cves.Where(cve => !ratings.ContainsKey(cve))];
    }

    private static string CacheKey(string cve) => "nvd:" + cve;

    private static string FormatNvdDate(DateTimeOffset dt) =>
        dt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>One CVE-lookup request. The caller holds the gate.</summary>
    private async Task<Dictionary<string, NvdCveRating>> FetchAsync(string[] cves, Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        using var doc = await SendJsonAsync($"{options.Value.NvdCveUrl}?cveIds={string.Join(',', cves)}", readKey, ct);
        if (Get(doc.RootElement, "vulnerabilities") is not { ValueKind: JsonValueKind.Array } list)
            throw new JsonException("Invalid NVD response.");

        var ratings = new Dictionary<string, NvdCveRating>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in list.EnumerateArray())
        {
            if (Get(item, "cve") is not { } cve || Text(cve, "id") is not { } id) continue;
            var (sev, score) = ReadSeverityAndScore(cve);
            var desc = ReadEnglishDescription(cve);
            if (desc is { Length: > 500 }) desc = desc[..500].TrimEnd();
            ratings[id] = new NvdCveRating(sev, score, desc);
        }
        return ratings;
    }

    /// <summary>Executes one NVD GET request with spacing, key header, and redacted errors. Caller holds the gate.</summary>
    private async Task<JsonDocument> SendJsonAsync(string url, Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        var key = await readKey(ct);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (!string.IsNullOrEmpty(key)) request.Headers.Add("apiKey", key);

        var wait = nextRequestAt - clock.GetUtcNow();
        if (wait > TimeSpan.Zero) await Task.Delay(wait, clock, ct);
        try
        {
            using var response = await clients.CreateClient(HttpClientName).SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                // NVD explains itself in a header, also when 404 stands for something other than "not found".
                var message = response.Headers.TryGetValues("message", out var values) ? string.Join(' ', values) : "no message";
                if (!string.IsNullOrEmpty(key)) message = message.Replace(key, SecretRedactor.Redacted, StringComparison.OrdinalIgnoreCase);
                throw new HttpRequestException($"NVD answered {(int)response.StatusCode}: {message}", null, response.StatusCode);
            }

            return await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        }
        finally
        {
            nextRequestAt = clock.GetUtcNow() + Spacing;
        }
    }

    private static (string? Vendor, string? Product, IReadOnlyList<AffectedVersionEntry> Affected) ReadConfigurations(JsonElement cve)
    {
        if (Get(cve, "configurations") is not { ValueKind: JsonValueKind.Array } configs)
        {
            return (null, null, []);
        }

        var vendors = new List<string>();
        var products = new List<string>();
        var entries = new List<AffectedVersionEntry>();

        foreach (var config in configs.EnumerateArray())
        {
            if (Get(config, "nodes") is not { ValueKind: JsonValueKind.Array } nodes) continue;
            foreach (var node in nodes.EnumerateArray())
            {
                if (Get(node, "cpeMatch") is not { ValueKind: JsonValueKind.Array } matches) continue;
                foreach (var match in matches.EnumerateArray())
                {
                    if (Get(match, "vulnerable") is { ValueKind: JsonValueKind.False }) continue;
                    var criteria = Text(match, "criteria");
                    var entry = WatchlistMetadata.ParseNvdCpeMatch(
                        criteria,
                        Text(match, "versionStartIncluding"),
                        Text(match, "versionStartExcluding"),
                        Text(match, "versionEndIncluding"),
                        Text(match, "versionEndExcluding"));
                    if (entry is null) continue;

                    entries.Add(entry);
                    if (entry.Vendor is not null) vendors.Add(entry.Vendor);
                    if (entry.Product is not null) products.Add(entry.Product);
                }
            }
        }

        var vendor = vendors.Count > 0 ? string.Join(", ", vendors.Distinct(StringComparer.OrdinalIgnoreCase)) : null;
        var product = products.Count > 0 ? string.Join(", ", products.Distinct(StringComparer.OrdinalIgnoreCase)) : null;
        return (vendor, product, entries);
    }

    private static string? ReadEnglishDescription(JsonElement cve)
    {
        if (Get(cve, "descriptions") is not { ValueKind: JsonValueKind.Array } descriptions) return null;
        string? fallback = null;
        foreach (var d in descriptions.EnumerateArray())
        {
            var value = Text(d, "value")?.Trim();
            if (string.IsNullOrEmpty(value)) continue;
            if (string.Equals(Text(d, "lang"), "en", StringComparison.OrdinalIgnoreCase)) return value;
            fallback ??= value;
        }
        return fallback;
    }

    /// <summary>NIST's own rating if there is one, otherwise the highest of the others. The newest CVSS version of each source counts.</summary>
    private static FindingSeverity ReadSeverity(JsonElement cve) => ReadSeverityAndScore(cve).Severity;

    private static (FindingSeverity Severity, decimal? Score) ReadSeverityAndScore(JsonElement cve)
    {
        if (string.Equals(Text(cve, "vulnStatus"), "Rejected", StringComparison.OrdinalIgnoreCase) || Get(cve, "metrics") is not { } metrics)
            return (FindingSeverity.Unknown, null);

        var bySource = new Dictionary<string, (FindingSeverity Severity, decimal? Score)>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in MetricsNewestFirst)
        {
            if (Get(metrics, name) is not { ValueKind: JsonValueKind.Array } list) continue;
            foreach (var group in list.EnumerateArray()
                .Select(m =>
                {
                    var data = Get(m, "cvssData");
                    var severity = Parse(data is { } d ? Text(d, "baseSeverity") ?? Text(m, "baseSeverity") : null);
                    decimal? score = data is { } d2 && Get(d2, "baseScore") is { ValueKind: JsonValueKind.Number } s && s.TryGetDecimal(out var dec)
                        ? Math.Clamp(Math.Round(dec, 1), 0m, 10m) : null;
                    return (Source: Text(m, "source") ?? "", Severity: severity, Score: score);
                })
                .Where(m => m.Severity != FindingSeverity.Unknown)
                .GroupBy(m => m.Source, StringComparer.OrdinalIgnoreCase))
            {
                var best = group.OrderByDescending(m => m.Severity).ThenByDescending(m => m.Score ?? -1m).First();
                bySource.TryAdd(group.Key, (best.Severity, best.Score));
            }
        }

        if (bySource.TryGetValue(Nist, out var nist)) return nist;
        return bySource.Values
            .OrderByDescending(v => v.Severity)
            .ThenByDescending(v => v.Score ?? -1m)
            .FirstOrDefault((FindingSeverity.Unknown, (decimal?)null));
    }

    private static FindingSeverity Parse(string? raw) => raw?.ToUpperInvariant() switch
    {
        "CRITICAL" => FindingSeverity.Critical,
        "HIGH" => FindingSeverity.High,
        "MEDIUM" => FindingSeverity.Medium,
        "LOW" => FindingSeverity.Low,
        _ => FindingSeverity.Unknown
    };

    private static JsonElement? Get(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) ? value : null;

    private static string? Text(JsonElement parent, string name) =>
        Get(parent, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    [GeneratedRegex(@"\ACVE-[0-9]{4}-[0-9]{4,}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CvePattern();
}
