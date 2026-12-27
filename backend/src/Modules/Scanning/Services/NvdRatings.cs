using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Modules.Scanning.Services;

public enum NvdTestResult { Reachable, KeyRejected, Failed, Disabled }

/// <summary>
/// Severities from NVD, for CVEs that OSV and GitHub do not rate. One instance serves the whole process, because NVD limits
/// the requests of an address, not of a caller. NVD being down never fails the caller; it only gets fewer ratings.
/// </summary>
public sealed partial class NvdRatings(IHttpClientFactory clients, IMemoryCache cache, IOptions<ScanningOptions> options,
    TimeProvider clock, ILogger<NvdRatings> logger)
{
    public const string HttpClientName = "Nvd";
    private const int MaxIdsPerRequest = 100; // NVD answers 404 to more.
    private const string TestCve = "CVE-2021-44228";
    private const string Nist = "nvd@nist.gov";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(6);
    private static readonly TimeSpan Spacing = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan PauseAfterFailure = TimeSpan.FromMinutes(30);
    private static readonly string[] MetricsNewestFirst = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];

    private readonly SemaphoreSlim gate = new(1, 1);
    private DateTimeOffset nextRequestAt;
    private DateTimeOffset pausedUntil;

    /// <summary>The severity of each CVE that NVD answered for. <c>Unknown</c> means NVD has no rating; a missing CVE means there was no answer.</summary>
    /// <param name="readKey">Called before each request. If it throws, the request counts as failed; it is never sent without the key.</param>
    public async Task<Dictionary<string, FindingSeverity>> GetAsync(IEnumerable<string> cves,
        Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        var ratings = new Dictionary<string, FindingSeverity>(StringComparer.OrdinalIgnoreCase);
        if (!options.Value.NvdEnabled) return ratings;

        var wanted = cves.Where(cve => CvePattern().IsMatch(cve)).Select(cve => cve.ToUpperInvariant()).Distinct().ToArray();
        while (ReadCache(wanted, ratings).Length > 0)
        {
            // Released after each request, so that a connection test does not wait for a whole run.
            await gate.WaitAsync(ct);
            try
            {
                // Another caller may have asked for the same CVEs, or failed, while this one waited.
                var batch = ReadCache(wanted, ratings).Take(MaxIdsPerRequest).ToArray();
                if (batch.Length == 0 || clock.GetUtcNow() < pausedUntil) break;

                var found = await FetchAsync(batch, readKey, ct);
                foreach (var cve in batch)
                    ratings[cve] = cache.Set(CacheKey(cve), found.GetValueOrDefault(cve), Lifetime);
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

    private string[] ReadCache(string[] cves, Dictionary<string, FindingSeverity> ratings)
    {
        foreach (var cve in cves)
            if (cache.TryGetValue(CacheKey(cve), out FindingSeverity severity)) ratings[cve] = severity;
        return [.. cves.Where(cve => !ratings.ContainsKey(cve))];
    }

    private static string CacheKey(string cve) => "nvd:" + cve;

    /// <summary>One request. The caller holds the gate.</summary>
    private async Task<Dictionary<string, FindingSeverity>> FetchAsync(string[] cves, Func<CancellationToken, Task<string?>> readKey, CancellationToken ct)
    {
        var key = await readKey(ct);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{options.Value.NvdCveUrl}?cveIds={string.Join(',', cves)}");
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

            return await ReadAsync(response, ct);
        }
        finally
        {
            nextRequestAt = clock.GetUtcNow() + Spacing;
        }
    }

    private static async Task<Dictionary<string, FindingSeverity>> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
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
