using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Modules.Scanning.Services;

/// <summary>
/// Severities from NVD, for CVEs that OSV and GitHub do not rate. One instance serves the whole process, because NVD limits
/// the requests of an address, not of a caller. NVD being down never fails the caller; it only gets fewer ratings.
/// </summary>
public sealed partial class NvdRatings(IHttpClientFactory clients, IMemoryCache cache, IOptions<ScanningOptions> options,
    TimeProvider clock, ILogger<NvdRatings> logger)
{
    public const string HttpClientName = "Nvd";
    private const int MaxIdsPerRequest = 100; // NVD answers 404 to more.
    private const string Nist = "nvd@nist.gov";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(6);
    private static readonly TimeSpan Spacing = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan PauseAfterFailure = TimeSpan.FromMinutes(30);
    private static readonly string[] MetricsNewestFirst = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];

    private readonly SemaphoreSlim gate = new(1, 1);
    private DateTimeOffset nextRequestAt;
    private DateTimeOffset pausedUntil;

    /// <summary>The severity of each CVE that NVD answered for. <c>Unknown</c> means NVD has no rating; a missing CVE means there was no answer.</summary>
    public async Task<Dictionary<string, FindingSeverity>> GetAsync(IEnumerable<string> cves, CancellationToken ct)
    {
        var ratings = new Dictionary<string, FindingSeverity>(StringComparer.OrdinalIgnoreCase);
        if (!options.Value.NvdEnabled) return ratings;

        var wanted = cves.Where(cve => CvePattern().IsMatch(cve)).Select(cve => cve.ToUpperInvariant()).Distinct().ToArray();
        if (ReadCache(wanted, ratings).Length == 0) return ratings;

        await gate.WaitAsync(ct);
        try
        {
            // Another caller may have asked for the same CVEs while this one waited.
            foreach (var batch in ReadCache(wanted, ratings).Chunk(MaxIdsPerRequest))
            {
                if (clock.GetUtcNow() < pausedUntil) break;
                var wait = nextRequestAt - clock.GetUtcNow();
                if (wait > TimeSpan.Zero) await Task.Delay(wait, clock, ct);

                try
                {
                    var found = await FetchAsync(batch, ct);
                    foreach (var cve in batch)
                        ratings[cve] = cache.Set(CacheKey(cve), found.GetValueOrDefault(cve), Lifetime);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    pausedUntil = clock.GetUtcNow() + PauseAfterFailure;
                    TrombaTelemetry.RecordFeedFailure("nvd");
                    logger.LogWarning(ex, "Could not read severities from NVD. The next attempt is in {Minutes} minutes or later.", PauseAfterFailure.TotalMinutes);
                }
                finally
                {
                    nextRequestAt = clock.GetUtcNow() + Spacing;
                }
            }
        }
        finally
        {
            gate.Release();
        }

        return ratings;
    }

    private string[] ReadCache(string[] cves, Dictionary<string, FindingSeverity> ratings)
    {
        foreach (var cve in cves)
            if (cache.TryGetValue(CacheKey(cve), out FindingSeverity severity)) ratings[cve] = severity;
        return [.. cves.Where(cve => !ratings.ContainsKey(cve))];
    }

    private static string CacheKey(string cve) => "nvd:" + cve;

    private async Task<Dictionary<string, FindingSeverity>> FetchAsync(string[] cves, CancellationToken ct)
    {
        using var response = await clients.CreateClient(HttpClientName).GetAsync($"{options.Value.NvdCveUrl}?cveIds={string.Join(',', cves)}", ct);
        if (!response.IsSuccessStatusCode)
        {
            // NVD explains itself in a header, also when 404 stands for something other than "not found".
            var message = response.Headers.TryGetValues("message", out var values) ? string.Join(' ', values) : "no message";
            throw new HttpRequestException($"NVD answered {(int)response.StatusCode}: {message}", null, response.StatusCode);
        }

        using var doc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        if (Get(doc.RootElement, "vulnerabilities") is not { ValueKind: JsonValueKind.Array } list)
            throw new JsonException("Invalid NVD response.");

        var ratings = new Dictionary<string, FindingSeverity>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in list.EnumerateArray())
            if (Get(item, "cve") is { } cve && Text(cve, "id") is { } id) ratings[id] = ReadSeverity(cve);
        return ratings;
    }

    /// <summary>NIST's own rating if there is one, otherwise the highest of the others. The newest CVSS version of each source counts.</summary>
    private static FindingSeverity ReadSeverity(JsonElement cve)
    {
        if (string.Equals(Text(cve, "vulnStatus"), "Rejected", StringComparison.OrdinalIgnoreCase) || Get(cve, "metrics") is not { } metrics)
            return FindingSeverity.Unknown;

        var bySource = new Dictionary<string, FindingSeverity>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in MetricsNewestFirst)
        {
            if (Get(metrics, name) is not { ValueKind: JsonValueKind.Array } list) continue;
            foreach (var version in list.EnumerateArray()
                .Select(m => (Source: Text(m, "source") ?? "", Severity: Parse(Get(m, "cvssData") is { } data ? Text(data, "baseSeverity") ?? Text(m, "baseSeverity") : null)))
                .Where(m => m.Severity != FindingSeverity.Unknown).GroupBy(m => m.Source, StringComparer.OrdinalIgnoreCase))
                bySource.TryAdd(version.Key, version.Max(m => m.Severity));
        }

        return bySource.TryGetValue(Nist, out var nist) ? nist : bySource.Values.DefaultIfEmpty().Max();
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
