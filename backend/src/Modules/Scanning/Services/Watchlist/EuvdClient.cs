using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Watchlist;

namespace TrombaPortal.Modules.Scanning.Services.Watchlist;

/// <summary>
/// ENISA EUVD API client (search, KEV dump, and per-ID lookup). One singleton serves the process so requests
/// go out one at a time at least 1 second apart, with a 30-minute pause after failure (plan/specs/watchlist.md §3.3).
/// </summary>
public sealed class EuvdClient(
    IHttpClientFactory clients,
    IOptions<ScanningOptions> options,
    TimeProvider clock,
    ILogger<EuvdClient> logger)
{
    public const string HttpClientName = "Euvd";
    private const int PageSize = 100;
    private static readonly TimeSpan Spacing = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PauseAfterFailure = TimeSpan.FromMinutes(30);
    private static readonly CultureInfo EnUs = CultureInfo.GetCultureInfo("en-US");
    private static readonly string[] DateFormats =
    [
        "MMM d, yyyy, h:mm:ss tt",
        "MMM dd, yyyy, h:mm:ss tt",
        "MMM d, yyyy, hh:mm:ss tt",
        "yyyy-MM-dd",
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.fff'Z'"
    ];

    private readonly SemaphoreSlim gate = new(1, 1);
    private DateTimeOffset nextRequestAt;
    private DateTimeOffset pausedUntil;

    public async Task<IReadOnlyList<WatchlistRawRecord>> SearchAsync(
        string keyword,
        DateTimeOffset since,
        CancellationToken ct)
    {
        if (!options.Value.EuvdEnabled) return [];

        var baseUrl = options.Value.EuvdBaseUrl.TrimEnd('/');
        var fromDay = since.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var results = new List<WatchlistRawRecord>();
        var page = 0;

        while (true)
        {
            var url = $"{baseUrl}/api/search?text={Uri.EscapeDataString(keyword)}&fromUpdatedDate={fromDay}&size={PageSize}&page={page}";
            using var doc = await SendJsonAsync(url, allowNotFound: false, ct);
            if (doc is null) break;

            var root = doc.RootElement;
            if (Get(root, "items") is not { ValueKind: JsonValueKind.Array } items)
            {
                throw new WatchlistSourceException("EUVD", "Invalid EUVD search response.");
            }

            var total = Get(root, "total") is { ValueKind: JsonValueKind.Number } t && t.TryGetInt32(out var totalCount)
                ? totalCount
                : items.GetArrayLength();

            var count = 0;
            foreach (var item in items.EnumerateArray())
            {
                count++;
                if (ParseItem(item, WatchlistSource.Euvd, forceKev: false, kevDate: null) is { } parsed)
                {
                    results.Add(parsed);
                }
            }

            page++;
            if (count == 0 || page * PageSize >= total)
            {
                break;
            }
        }

        return results;
    }

    public async Task<IReadOnlyList<EnisaKevEntry>> FetchKevDumpAsync(CancellationToken ct)
    {
        if (!options.Value.EuvdEnabled) return [];

        var baseUrl = options.Value.EuvdBaseUrl.TrimEnd('/');
        using var doc = await SendJsonAsync($"{baseUrl}/api/kev/dump", allowNotFound: false, ct);
        if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new WatchlistSourceException("ENISA KEV", "Invalid ENISA KEV response.");
        }

        var entries = new List<EnisaKevEntry>();
        foreach (var item in doc.RootElement.EnumerateArray())
        {
            var cveId = SystemAdvisoryIds.Normalize(Text(item, "cveId"));
            var euvdId = SystemAdvisoryIds.Normalize(Text(item, "euvdId"));
            if (cveId is null && euvdId is null) continue;

            var dateAdded = ParseDate(Text(item, "dateAdded"));
            var sources = new List<string>();
            if (Get(item, "sources") is { ValueKind: JsonValueKind.Array } srcArray)
            {
                foreach (var s in srcArray.EnumerateArray())
                {
                    if (s.ValueKind == JsonValueKind.String && s.GetString() is { Length: > 0 } val)
                    {
                        sources.Add(val.Trim());
                    }
                }
            }

            entries.Add(new EnisaKevEntry(cveId, euvdId, dateAdded, sources));
        }

        return entries;
    }

    public async Task<WatchlistRawRecord?> LookupByIdAsync(
        string id,
        DateTimeOffset? exploitedSince,
        CancellationToken ct)
    {
        if (!options.Value.EuvdEnabled) return null;

        var baseUrl = options.Value.EuvdBaseUrl.TrimEnd('/');
        using var doc = await SendJsonAsync($"{baseUrl}/api/enisaid?id={Uri.EscapeDataString(id)}", allowNotFound: true, ct);
        if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        return ParseItem(doc.RootElement, WatchlistSource.EnisaKev, forceKev: true, kevDate: exploitedSince);
    }

    public static FindingSeverity SeverityFromScore(decimal? score, string? version)
    {
        // Spec §3.2 & §3.4 rule 3: baseScore 0.0 without a baseScoreVersion means no rating.
        if (!score.HasValue) return FindingSeverity.Unknown;
        if (score.Value <= 0m) return FindingSeverity.Unknown;
        if (string.IsNullOrWhiteSpace(version) && score.Value == 0m) return FindingSeverity.Unknown;

        return score.Value >= 9.0m ? FindingSeverity.Critical
            : score.Value >= 7.0m ? FindingSeverity.High
            : score.Value >= 4.0m ? FindingSeverity.Medium
            : FindingSeverity.Low;
    }

    private async Task<JsonDocument?> SendJsonAsync(string url, bool allowNotFound, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (clock.GetUtcNow() < pausedUntil)
            {
                throw new WatchlistSourceException("EUVD", "EUVD is paused after a recent failure.");
            }

            var wait = nextRequestAt - clock.GetUtcNow();
            if (wait > TimeSpan.Zero) await Task.Delay(wait, clock, ct);

            try
            {
                using var response = await clients.CreateClient(HttpClientName).GetAsync(url, ct);
                if (allowNotFound && response.StatusCode == HttpStatusCode.NotFound)
                {
                    return null;
                }

                if (!response.IsSuccessStatusCode)
                {
                    throw new HttpRequestException($"EUVD answered {(int)response.StatusCode}.", null, response.StatusCode);
                }

                return await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
            }
            finally
            {
                nextRequestAt = clock.GetUtcNow() + Spacing;
            }
        }
        catch (WatchlistSourceException)
        {
            throw;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            pausedUntil = clock.GetUtcNow() + PauseAfterFailure;
            TrombaTelemetry.RecordFeedFailure("euvd");
            logger.LogWarning(ex, "Could not query ENISA EUVD. The next attempt is in {Minutes} minutes or later.", PauseAfterFailure.TotalMinutes);
            var reason = ex is HttpRequestException { StatusCode: { } status }
                ? $"HTTP {(int)status}"
                : ex.GetType().Name;
            throw new WatchlistSourceException("EUVD", reason, ex);
        }
        finally
        {
            gate.Release();
        }
    }

    private static WatchlistRawRecord? ParseItem(
        JsonElement item,
        WatchlistSource source,
        bool forceKev,
        DateTimeOffset? kevDate)
    {
        var primaryId = SystemAdvisoryIds.Normalize(Text(item, "id"));
        var aliases = new List<string>();
        if (Text(item, "aliases") is { Length: > 0 } rawAliases)
        {
            foreach (var line in rawAliases.Split(['\r', '\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (SystemAdvisoryIds.Normalize(line) is { } norm)
                {
                    aliases.Add(norm);
                }
            }
        }

        if (primaryId is null)
        {
            primaryId = aliases.FirstOrDefault();
            if (primaryId is null) return null;
        }

        var description = Text(item, "description")?.Trim();
        var publishedAt = ParseDate(Text(item, "datePublished"));
        var itemExploited = ParseDate(Text(item, "exploitedSince"));
        var exploitedSince = kevDate ?? itemExploited;

        var baseScoreVersion = Text(item, "baseScoreVersion")?.Trim();
        decimal? rawScore = Get(item, "baseScore") is { ValueKind: JsonValueKind.Number } bs && bs.TryGetDecimal(out var dec)
            ? Math.Clamp(Math.Round(dec, 1), 0m, 10m)
            : null;
        var hasRating = rawScore is > 0m;
        var severity = hasRating ? SeverityFromScore(rawScore, baseScoreVersion) : FindingSeverity.Unknown;
        var score = severity == FindingSeverity.Unknown ? null : rawScore;

        var vendors = new List<string>();
        var products = new List<string>();
        var affectedEntries = new List<AffectedVersionEntry>();

        if (Get(item, "enisaIdVendor") is { ValueKind: JsonValueKind.Array } vendorList)
        {
            foreach (var v in vendorList.EnumerateArray())
            {
                if (Get(v, "vendor") is { } inner && WatchlistMetadata.SanitizeLabel(Text(inner, "name")) is { } name)
                {
                    vendors.Add(name);
                }
            }
        }

        var fallbackVendor = vendors.FirstOrDefault();

        if (Get(item, "enisaIdProduct") is { ValueKind: JsonValueKind.Array } productList)
        {
            foreach (var p in productList.EnumerateArray())
            {
                string? prodName = null;
                string? prodVendor = null;
                string? rawVersion = Text(p, "product_version");

                if (Get(p, "product") is { } inner)
                {
                    prodName = WatchlistMetadata.SanitizeLabel(Text(inner, "name"));
                    rawVersion ??= Text(inner, "product_version");

                    if (Get(inner, "vendor") is { } innerVendor)
                    {
                        prodVendor = WatchlistMetadata.SanitizeLabel(Text(innerVendor, "name"));
                    }
                }

                if (prodName is not null) products.Add(prodName);
                if (prodVendor is not null) vendors.Add(prodVendor);

                if (prodName is not null || !string.IsNullOrWhiteSpace(rawVersion))
                {
                    affectedEntries.Add(WatchlistMetadata.ParseEuvdProductVersion(
                        prodVendor ?? fallbackVendor,
                        prodName,
                        rawVersion));
                }
            }
        }

        var vendor = vendors.Count > 0 ? string.Join(", ", vendors.Distinct(StringComparer.OrdinalIgnoreCase)) : null;
        var product = products.Count > 0 ? string.Join(", ", products.Distinct(StringComparer.OrdinalIgnoreCase)) : null;

        return new WatchlistRawRecord(
            Source: source,
            PrimaryId: primaryId,
            Aliases: aliases,
            Title: null,
            Summary: description,
            Vendor: vendor,
            Product: product,
            Severity: severity,
            CvssScore: score,
            IsKev: forceKev || itemExploited.HasValue,
            PublishedAt: publishedAt,
            ExploitedSince: exploitedSince,
            AffectedEntries: affectedEntries);
    }

    public static DateTimeOffset? ParseDate(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var trimmed = raw.Trim();
        if (DateTimeOffset.TryParseExact(
            trimmed,
            DateFormats,
            EnUs,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var exact))
        {
            return exact;
        }

        if (DateTimeOffset.TryParse(
            trimmed,
            EnUs,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var general))
        {
            return general;
        }

        return null;
    }

    private static JsonElement? Get(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) ? value : null;

    private static string? Text(JsonElement parent, string name) =>
        Get(parent, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;
}
