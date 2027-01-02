using System.Globalization;
using System.Text.Json;
using Tromba.Advisory;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Enrichment;

/// <summary>Attaches threat intelligence to findings in place. Failures are reported, never thrown.</summary>
public interface IEnricher
{
    string Name { get; }

    Task<IReadOnlyList<OperationalError>> EnrichAsync(IReadOnlyList<Finding> findings, CancellationToken cancellationToken);
}

public static class EnrichmentKinds
{
    public const string Kev = "kev";
    public const string Epss = "epss";

    /// <summary>Upper-cased CVE identifiers from the advisory id and aliases, in declaration order.</summary>
    public static IEnumerable<string> Cves(Finding f) =>
        new[] { f.Advisory.Id }.Concat(f.Advisory.Aliases)
            .Select(a => a.Trim().ToUpperInvariant())
            .Where(a => a.StartsWith("CVE-", StringComparison.Ordinal));

    public static List<string> UniqueCves(IEnumerable<Finding> findings) =>
        findings.SelectMany(Cves).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
}

/// <summary>CISA Known Exploited Vulnerabilities catalog (whole-feed download, matched on CVE id/alias).</summary>
public sealed class KevEnricher(AdvisoryHttp http, Action<string>? verboseLog = null, string? feedUrl = null, Cache.DiskCache? cache = null) : IEnricher
{
    public const string CacheNamespace = "kev-catalog-v1";

    public const string DefaultFeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    private static readonly KeyValuePair<string, string>[] Headers = [new("Accept", "application/json")];

    public string FeedUrl { get; } = string.IsNullOrWhiteSpace(feedUrl) ? DefaultFeedUrl : feedUrl.Trim();

    public string Name => "CISA KEV";
    internal Cache.CacheReads Reads { get; private set; } = new();

    public async Task<IReadOnlyList<OperationalError>> EnrichAsync(IReadOnlyList<Finding> findings, CancellationToken cancellationToken)
    {
        Reads = new();
        if (EnrichmentKinds.UniqueCves(findings).Count == 0)
        {
            return [];
        }

        var byCve = new Dictionary<string, (string Added, string Due, string Ransomware)>(StringComparer.Ordinal);
        var cacheKey = UrlRedaction.SanitizeUrl(FeedUrl);
        if (cache is not null && cache.TryGet(CacheNamespace, cacheKey, Cache.CacheJsonContext.Default.KevCatalog, out var cached, Reads)
            && cached.Vulnerabilities.Count > 0)
        {
            verboseLog?.Invoke($"CISA KEV catalog loaded from local disk cache ({cached.Vulnerabilities.Count} entries)");
            foreach (var v in cached.Vulnerabilities)
            {
                byCve[v.CveId] = (v.DateAdded ?? "", v.DueDate ?? "", v.Ransomware ?? "");
            }
        }
        else
        {
            verboseLog?.Invoke($"fetching CISA KEV catalog from {cacheKey}");
            try
            {
                var payload = await http.SendAsync(HttpMethod.Get, FeedUrl, null, Headers, cancellationToken).ConfigureAwait(false);
                using var doc = Parse(payload.Body, "malformed CISA KEV JSON");
                if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
                {
                    throw new AdvisoryHttpException("malformed CISA KEV JSON: missing \"vulnerabilities\" array");
                }

                foreach (var v in vulns.EnumerateArray())
                {
                    var id = JsonUtil.Str(v, "cveID").Trim().ToUpperInvariant();
                    if (id.Length > 0)
                    {
                        byCve[id] = (JsonUtil.Str(v, "dateAdded").Trim(), JsonUtil.Str(v, "dueDate").Trim(), JsonUtil.Str(v, "knownRansomwareCampaignUse").Trim());
                    }
                }

                // An empty catalog would say that nothing is exploited.
                if (byCve.Count == 0) throw new AdvisoryHttpException("the CISA KEV catalog is empty");
            }
            catch (AdvisoryHttpException ex)
            {
                return [new OperationalError { Code = "KEV_ENRICH_ERROR", Scope = Name, Message = UrlRedaction.SanitizeErrorText(ex.Message) }];
            }

            if (cache is not null)
            {
                var catalog = new Cache.KevCatalog
                {
                    Vulnerabilities = byCve.OrderBy(kv => kv.Key, StringComparer.Ordinal)
                        .Select(kv => new Cache.KevCatalogEntry { CveId = kv.Key, DateAdded = NullIfEmpty(kv.Value.Added), DueDate = NullIfEmpty(kv.Value.Due), Ransomware = NullIfEmpty(kv.Value.Ransomware) })
                        .ToList(),
                };
                if (cache.Set(CacheNamespace, cacheKey, catalog, Cache.CacheJsonContext.Default.KevCatalog) is { } err)
                {
                    verboseLog?.Invoke($"CISA KEV cache write skipped: {err}");
                }
            }
        }

        var matched = 0;
        foreach (var f in findings)
        {
            foreach (var cve in EnrichmentKinds.Cves(f))
            {
                if (byCve.TryGetValue(cve, out var e))
                {
                    var ti = f.ThreatIntel ??= new ThreatIntel();
                    ti.KnownExploited = true;
                    ti.KevDateAdded = NullIfEmpty(e.Added);
                    ti.KevDueDate = NullIfEmpty(e.Due);
                    ti.KevRansomware = NullIfEmpty(e.Ransomware);
                    matched++;
                    break;
                }
            }
        }

        verboseLog?.Invoke($"CISA KEV enrichment matched {matched} findings ({byCve.Count} catalog entries)");
        return [];
    }

    internal static JsonDocument Parse(byte[] body, string what)
    {
        try
        {
            return JsonDocument.Parse(body, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new AdvisoryHttpException($"{what}: {ex.Message}", ex);
        }
    }

    private static string? NullIfEmpty(string s) => s.Length == 0 ? null : s;
}

/// <summary>FIRST EPSS v1 API: unique CVEs in batches of ≤100; a finding keeps its highest-scoring CVE.</summary>
public sealed class EpssEnricher(AdvisoryHttp http, Action<string>? verboseLog = null, string? baseUrl = null) : IEnricher
{
    public const string DefaultBaseUrl = "https://api.first.org/data/v1/epss";
    public const int MaxBatchSize = 100;

    private static readonly KeyValuePair<string, string>[] Headers = [new("Accept", "application/json")];

    public string BaseUrl { get; } = string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl.Trim().TrimEnd('/');
    public int BatchSize { get; init; } = MaxBatchSize;

    public string Name => "FIRST EPSS";

    public async Task<IReadOnlyList<OperationalError>> EnrichAsync(IReadOnlyList<Finding> findings, CancellationToken cancellationToken)
    {
        var cves = EnrichmentKinds.UniqueCves(findings);
        if (cves.Count == 0)
        {
            return [];
        }

        verboseLog?.Invoke($"querying FIRST EPSS for {cves.Count} unique CVEs");
        var size = Math.Clamp(BatchSize, 1, MaxBatchSize);
        var scores = new Dictionary<string, (double Score, double Pct, string Date)>(StringComparer.Ordinal);
        var errors = new List<OperationalError>();
        for (var start = 0; start < cves.Count; start += size)
        {
            var chunk = cves.GetRange(start, Math.Min(size, cves.Count - start));
            var url = BaseUrl + "?cve=" + Uri.EscapeDataString(string.Join(',', chunk));
            try
            {
                var payload = await http.SendAsync(HttpMethod.Get, url, null, Headers, cancellationToken).ConfigureAwait(false);
                using var doc = KevEnricher.Parse(payload.Body, "malformed EPSS JSON");
                if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
                {
                    throw new AdvisoryHttpException("malformed EPSS JSON: missing \"data\" array");
                }

                foreach (var item in data.EnumerateArray())
                {
                    var cve = JsonUtil.Str(item, "cve").Trim().ToUpperInvariant();
                    if (cve.Length > 0 && Probability(item, "epss") is { } sc && Probability(item, "percentile") is { } pct)
                    {
                        scores[cve] = (sc, pct, JsonUtil.Str(item, "date").Trim());
                    }
                }
            }
            catch (AdvisoryHttpException ex)
            {
                errors.Add(new OperationalError { Code = "EPSS_ENRICH_ERROR", Scope = Name, Message = UrlRedaction.SanitizeErrorText(ex.Message) });
            }
        }

        foreach (var f in findings)
        {
            (double Score, double Pct, string Date)? best = null;
            foreach (var cve in EnrichmentKinds.Cves(f))
            {
                if (scores.TryGetValue(cve, out var s) && (best is null || s.Score > best.Value.Score))
                {
                    best = s;
                }
            }

            if (best is { } b)
            {
                var ti = f.ThreatIntel ??= new ThreatIntel();
                ti.EpssScore = b.Score;
                ti.EpssPercentile = b.Pct;
                ti.EpssDate = b.Date.Length == 0 ? null : b.Date;
            }
        }

        return errors;
    }

    /// <summary>FIRST returns probabilities as strings; accept numbers too. Out-of-range or unparseable values are ignored.</summary>
    private static double? Probability(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var v))
        {
            return null;
        }

        double d;
        var ok = v.ValueKind switch
        {
            JsonValueKind.String => double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out d),
            JsonValueKind.Number => v.TryGetDouble(out d),
            _ => (d = 0) != 0,
        };
        return ok && d is >= 0 and <= 1 ? d : null;
    }
}
