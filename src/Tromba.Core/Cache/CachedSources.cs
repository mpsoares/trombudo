using System.Text.Json.Serialization;
using Tromba.Advisory;
using Tromba.Enrichment;
using Tromba.Model;

namespace Tromba.Cache;

public sealed class CachedCoordEntry
{
    public List<string> AdvisoryIds { get; set; } = [];
}

public sealed class KevCatalogEntry
{
    public string CveId { get; set; } = "";
    public string? DateAdded { get; set; }
    public string? DueDate { get; set; }
    public string? Ransomware { get; set; }
}

public sealed class KevCatalog
{
    public List<KevCatalogEntry> Vulnerabilities { get; set; } = [];
}

/// <summary>Threat-intel delta for one CVE set (absent data is cached too, so repeat lookups stay offline).</summary>
public sealed class CachedThreatDelta
{
    public bool HasKev { get; set; }
    public string? KevDateAdded { get; set; }
    public string? KevDueDate { get; set; }
    public string? KevRansomware { get; set; }
    public bool HasEpss { get; set; }
    public double? EpssScore { get; set; }
    public double? EpssPercentile { get; set; }
    public string? EpssDate { get; set; }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(AdvisoryRecord))]
[JsonSerializable(typeof(CachedCoordEntry))]
[JsonSerializable(typeof(KevCatalog))]
[JsonSerializable(typeof(CachedThreatDelta))]
internal sealed partial class CacheJsonContext : JsonSerializerContext;

/// <summary>
/// Disk-cached wrapper for one network advisory provider. Keys are namespaced by provider identity (name includes the
/// sanitized base URL), so osv/ghsa/mirrors never share entries. Match lists are cached only after a clean upstream
/// response; records are cached individually and must all be present for a coordinate hit.
/// </summary>
public sealed class CachedAdvisoryProvider(IAdvisoryProvider inner, DiskCache cache, Action<string>? verbose = null,
    Action<int, int>? advisoryBatch = null) : IAdvisoryProvider
{
    /// <summary>Versioned: bump when a provider query bug could have cached wrong match lists.</summary>
    public const string CoordNamespace = "advisory-coord-v1";
    public const string RecordNamespace = "advisory-record-v2";

    public string Name => inner.Name;

    private string ProviderKey => inner.Name.Trim().ToLowerInvariant();

    internal static string CoordKey(string provider, PackageCoordinate c) => $"{provider}|{c.Ecosystem}|{c.Name}|{c.ResolvedVersion}";

    public async Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken)
    {
        var result = new QueryResult();
        if (coordinates.Count == 0)
        {
            return result;
        }

        var pk = ProviderKey;
        var misses = new List<PackageCoordinate>();
        var hits = 0;
        foreach (var c in coordinates.Distinct().OrderBy(c => c.Ecosystem, StringComparer.Ordinal).ThenBy(c => c.Name, StringComparer.Ordinal).ThenBy(c => c.ResolvedVersion, StringComparer.Ordinal))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!cache.TryGet(CoordNamespace, CoordKey(pk, c), CacheJsonContext.Default.CachedCoordEntry, out var entry, result.CacheReads))
            {
                misses.Add(c);
                continue;
            }

            var records = new Dictionary<string, AdvisoryRecord>(StringComparer.Ordinal);
            var complete = true;
            foreach (var id in entry.AdvisoryIds)
            {
                if (!cache.TryGet(RecordNamespace, pk + ":" + id, CacheJsonContext.Default.AdvisoryRecord, out var rec, result.CacheReads))
                {
                    complete = false;
                    break;
                }

                records[id] = rec;
            }

            if (!complete)
            {
                misses.Add(c);
                continue;
            }

            hits++;
            if (entry.AdvisoryIds.Count > 0)
            {
                result.Matches[c] = [.. entry.AdvisoryIds];
                foreach (var (id, rec) in records)
                {
                    result.Advisories[id] = rec;
                }
            }
        }

        advisoryBatch?.Invoke(hits, result.CacheReads.Hits);
        verbose?.Invoke($"advisory cache ({inner.Name}): {hits} hits, {misses.Count} misses");
        if (misses.Count == 0)
        {
            return result;
        }

        var upstream = await inner.QueryAsync(misses, cancellationToken).ConfigureAwait(false);
        foreach (var (id, rec) in upstream.Advisories)
        {
            result.Advisories[id] = rec;
            if (cache.Set(RecordNamespace, pk + ":" + id, rec, CacheJsonContext.Default.AdvisoryRecord) is { } err)
            {
                verbose?.Invoke($"advisory cache write skipped for {id}: {err}");
            }
        }

        foreach (var (c, ids) in upstream.Matches)
        {
            result.Matches[c] = [.. ids];
        }

        result.WithdrawnFiltered += upstream.WithdrawnFiltered;
        result.OperationalErrors.AddRange(upstream.OperationalErrors);
        if (!upstream.Failed && !upstream.Partial)
        {
            foreach (var c in misses)
            {
                var entry = new CachedCoordEntry { AdvisoryIds = upstream.Matches.TryGetValue(c, out var ids) ? [.. ids] : [] };
                if (cache.Set(CoordNamespace, CoordKey(pk, c), entry, CacheJsonContext.Default.CachedCoordEntry) is { } err)
                {
                    verbose?.Invoke($"advisory cache write skipped for {c.Name}@{c.ResolvedVersion}: {err}");
                }
            }
        }
        else if (upstream.Failed && hits == 0)
        {
            result.Failed = true;
        }
        else
        {
            result.Partial = true;
        }

        return result;
    }
}

/// <summary>
/// Disk-cached wrapper for a per-CVE enricher (EPSS), keyed by enricher name and each finding's sorted CVE set.
/// Results are written only when the upstream lookup reported no errors.
/// </summary>
public sealed class CachedEnricher(IEnricher inner, DiskCache cache, Action<string>? verbose = null) : IEnricher
{
    internal CacheReads Reads { get; private set; } = new();
    public string Name => inner.Name;

    public async Task<IReadOnlyList<OperationalError>> EnrichAsync(IReadOnlyList<Finding> findings, CancellationToken cancellationToken)
    {
        Reads = new();
        var ns = "enrich-v1:" + inner.Name.Trim().ToLowerInvariant();
        var missByKey = new Dictionary<string, List<Finding>>(StringComparer.Ordinal);
        var hits = 0;
        foreach (var f in findings)
        {
            var cves = EnrichmentKinds.Cves(f).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            if (cves.Count == 0)
            {
                continue;
            }

            var key = string.Join(',', cves);
            if (cache.TryGet(ns, key, CacheJsonContext.Default.CachedThreatDelta, out var delta, Reads))
            {
                Apply(f, delta);
                hits++;
                continue;
            }

            if (!missByKey.TryGetValue(key, out var list))
            {
                missByKey[key] = list = [];
            }

            list.Add(f);
        }

        verbose?.Invoke($"enrichment cache ({inner.Name}): {hits} hits, {missByKey.Count} unique misses");
        if (missByKey.Count == 0)
        {
            return [];
        }

        // Snapshot pre-existing intel so only this enricher's contribution is cached.
        var before = new Dictionary<Finding, CachedThreatDelta>(ReferenceEqualityComparer.Instance);
        foreach (var f in missByKey.Values.SelectMany(l => l))
        {
            before[f] = Extract(f.ThreatIntel);
        }

        var errors = await inner.EnrichAsync(missByKey.Values.SelectMany(l => l).ToList(), cancellationToken).ConfigureAwait(false);
        if (errors.Count > 0)
        {
            return errors;
        }

        foreach (var (key, list) in missByKey)
        {
            var after = Extract(list[0].ThreatIntel);
            var prior = before[list[0]];
            var delta = new CachedThreatDelta
            {
                HasKev = after.HasKev && !prior.HasKev,
                HasEpss = after.HasEpss && (!prior.HasEpss || after.EpssScore != prior.EpssScore),
            };
            if (delta.HasKev)
            {
                (delta.KevDateAdded, delta.KevDueDate, delta.KevRansomware) = (after.KevDateAdded, after.KevDueDate, after.KevRansomware);
            }

            if (delta.HasEpss)
            {
                (delta.EpssScore, delta.EpssPercentile, delta.EpssDate) = (after.EpssScore, after.EpssPercentile, after.EpssDate);
            }

            if (cache.Set(ns, key, delta, CacheJsonContext.Default.CachedThreatDelta) is { } err)
            {
                verbose?.Invoke($"enrichment cache write skipped ({inner.Name}): {err}");
            }
        }

        return errors;
    }

    private static CachedThreatDelta Extract(ThreatIntel? ti) => ti is null ? new CachedThreatDelta() : new CachedThreatDelta
    {
        HasKev = ti.KnownExploited,
        KevDateAdded = ti.KevDateAdded,
        KevDueDate = ti.KevDueDate,
        KevRansomware = ti.KevRansomware,
        HasEpss = ti.EpssScore is not null,
        EpssScore = ti.EpssScore,
        EpssPercentile = ti.EpssPercentile,
        EpssDate = ti.EpssDate,
    };

    internal static void Apply(Finding f, CachedThreatDelta d)
    {
        if (!d.HasKev && !d.HasEpss)
        {
            return;
        }

        var ti = f.ThreatIntel ??= new ThreatIntel();
        if (d.HasKev)
        {
            ti.KnownExploited = true;
            ti.KevDateAdded = d.KevDateAdded;
            ti.KevDueDate = d.KevDueDate;
            ti.KevRansomware = d.KevRansomware;
        }

        if (d.HasEpss && d.EpssScore is { } s)
        {
            ti.EpssScore = s;
            ti.EpssPercentile = d.EpssPercentile;
            ti.EpssDate = d.EpssDate;
        }
    }
}
