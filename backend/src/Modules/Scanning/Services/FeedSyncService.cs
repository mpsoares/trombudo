using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Services;

public sealed record FeedSnapshot(Dictionary<Guid, IReadOnlyList<FeedAdvisory>> Advisories,
    HashSet<string> Kev, Dictionary<string, decimal> Epss);

public sealed class FeedSyncService(TrombaDbContext db, IVulnerabilityFeedClient client, IMemoryCache cache,
    AdvisoryService advisories, NvdRatings nvd)
{
    private sealed record CachedPackage(IReadOnlyList<FeedAdvisory> Advisories, Dictionary<string, decimal> Scores);
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(6);
    private const string KevKey = "feeds:kev";

    public async Task<int> RefreshAsync(CancellationToken ct)
    {
        var kev = await client.FetchKevCvesAsync(ct);
        cache.Set(KevKey, kev, Lifetime);
        var count = 0;
        var unrated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Guid? last = null;
        while (true)
        {
            var inventory = db.ProjectDependencies.AsNoTracking().Where(d => !d.Project.IsArchived);
            if (last.HasValue) inventory = inventory.Where(d => d.PackageId.CompareTo(last.Value) > 0);
            var batch = await inventory.Select(d => d.Package).Distinct().OrderBy(p => p.Id).Take(100)
                .Select(p => new FeedPackageQuery(p.Id, p.Ecosystem, p.Name, p.Version)).ToArrayAsync(ct);
            if (batch.Length == 0) break;
            last = batch[^1].PackageId;
            var results = await FetchAsync(batch, ct);
            unrated.UnionWith(UnratedCves(results.Values.SelectMany(p => p.Advisories)));
            foreach (var id in results.Values.SelectMany(p => p.Advisories).Select(a => a.GhsaId ?? a.ExternalId)
                .Where(id => id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) && AdvisoryService.IsSupported(id))
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var details = await advisories.LookupAsync(id, ct);
                if (details.UnavailableSources.Length != 0) throw new HttpRequestException("Advisory refresh incomplete.");
            }
            count += batch.Length;
        }
        // Together, so that few requests cover the whole inventory. The next load finds the ratings in memory.
        await nvd.GetAsync(unrated, advisories.ReadNvdKeyAsync, ct);
        return count;
    }

    public async Task<FeedSnapshot> LoadAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct)
    {
        var missing = new List<FeedPackageQuery>();
        var loaded = new Dictionary<Guid, CachedPackage>();
        foreach (var package in packages)
        {
            if (cache.TryGetValue(package.PackageId, out CachedPackage? hit) && hit is not null)
                loaded.Add(package.PackageId, hit);
            else missing.Add(package);
        }
        if (missing.Count > 0)
            foreach (var pair in await FetchAsync(missing, ct)) loaded.Add(pair.Key, pair.Value);
        if (!cache.TryGetValue(KevKey, out HashSet<string>? kev) || kev is null)
            kev = cache.Set(KevKey, await client.FetchKevCvesAsync(ct), Lifetime);
        var scores = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in loaded.Values)
            foreach (var score in entry.Scores) scores[score.Key] = score.Value;
        // Applied here and not to the cached package, so that a failure of NVD does not last as long as that entry.
        var ratings = await nvd.GetDetailsAsync(UnratedCves(loaded.Values.SelectMany(p => p.Advisories)), advisories.ReadNvdKeyAsync, ct);
        return new FeedSnapshot(loaded.ToDictionary(k => k.Key, k => Rate(k.Value.Advisories, ratings)), kev, scores);
    }

    private static IEnumerable<string> UnratedCves(IEnumerable<FeedAdvisory> advisories) =>
        advisories.Where(a => a.Severity == FindingSeverity.Unknown).Select(a => a.CveId).OfType<string>();

    private static IReadOnlyList<FeedAdvisory> Rate(IReadOnlyList<FeedAdvisory> advisories, Dictionary<string, NvdCveRating> ratings) =>
        [.. advisories.Select(a => a.Severity == FindingSeverity.Unknown && a.CveId is { } cve
            && ratings.TryGetValue(cve, out var nvdRating) && nvdRating.Severity != FindingSeverity.Unknown
                ? a with
                {
                    Severity = nvdRating.Severity,
                    IsRatedByNvd = true,
                    CvssScore = a.CvssScore ?? nvdRating.CvssScore,
                    Summary = a.Summary ?? nvdRating.Summary
                }
                : a)];

    private async Task<Dictionary<Guid, CachedPackage>> FetchAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct)
    {
        var results = await client.QueryOsvAsync(packages, ct);
        var cves = results.Values.SelectMany(list => list).Select(a => a.CveId ?? a.ExternalId)
            .Where(id => id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var scores = await client.FetchEpssScoresAsync(cves, ct);
        var entries = new Dictionary<Guid, CachedPackage>();
        foreach (var package in packages)
        {
            var list = results.GetValueOrDefault(package.PackageId) ?? [];
            var relevant = list.Select(a => a.CveId ?? a.ExternalId).Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(scores.ContainsKey).ToDictionary(id => id, id => scores[id]);
            var entry = new CachedPackage(list, relevant);
            entries.Add(package.PackageId, cache.Set(package.PackageId, entry, Lifetime));
        }
        return entries;
    }
}
