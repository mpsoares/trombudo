using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Services;

public sealed record FeedSnapshot(Dictionary<Guid, IReadOnlyList<FeedAdvisory>> Advisories,
    HashSet<string> Kev, Dictionary<string, decimal> Epss);

public sealed class FeedSyncService(TrombaDbContext db, IVulnerabilityFeedClient client, IMemoryCache cache,
    AdvisoryService advisories)
{
    private sealed record CachedPackage(IReadOnlyList<FeedAdvisory> Advisories, Dictionary<string, decimal> Scores);
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(6);
    private const string KevKey = "feeds:kev";

    public async Task<int> RefreshAsync(CancellationToken ct)
    {
        var kev = await client.FetchKevCvesAsync(ct);
        cache.Set(KevKey, kev, Lifetime);
        var count = 0;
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
            foreach (var id in results.Values.SelectMany(p => p.Advisories).Select(a => a.GhsaId ?? a.ExternalId)
                .Where(id => id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) && AdvisoryService.IsSupported(id))
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var details = await advisories.LookupAsync(id, ct);
                if (details.UnavailableSources.Length != 0) throw new HttpRequestException("Advisory refresh incomplete.");
            }
            count += batch.Length;
        }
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
        return new FeedSnapshot(loaded.ToDictionary(k => k.Key, k => k.Value.Advisories), kev, scores);
    }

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
