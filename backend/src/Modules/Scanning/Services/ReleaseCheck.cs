using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Services;

/// <summary>
/// Looks for vulnerabilities in what was released, also after a project was archived or the support ended. It creates no findings of
/// projects, no deadlines and no tickets. Rules: <c>plan/specs/cra.md</c>, section 3.3.
/// </summary>
internal static class ReleaseCheck
{
    private sealed record Match(Guid PackageId, string AdvisoryId, string Severity, bool IsKev, string? FixedVersion, string[] Ids);

    /// <returns>The number of releases checked and of events added.</returns>
    public static async Task<(int Releases, int Events)> RunAsync(TrombaDbContext db, FeedSyncService feeds, DateTimeOffset now, CancellationToken ct)
    {
        // A withdrawn release was created by mistake, so what it says may be wrong. One that is created from here on waits for the next run.
        var releases = await db.Releases.Where(r => r.WithdrawnAt == null).Select(r => r.Id).ToArrayAsync(ct);
        if (releases.Length == 0) return (0, 0);
        var packages = await db.Packages.AsNoTracking()
            .Where(p => db.ReleasePackages.Any(x => x.PackageId == p.Id && releases.Contains(x.ReleaseId)))
            .OrderBy(p => p.Id).Select(p => new FeedPackageQuery(p.Id, p.Ecosystem, p.Name, p.Version)).ToListAsync(ct);

        var matches = new List<Match>();
        var exploited = new Dictionary<Guid, List<(string AdvisoryId, HashSet<string> Ids)>>();
        // Packages that the projects have too are still in memory, so nobody is asked about them again.
        foreach (var chunk in packages.Chunk(1000))
        {
            var (advisories, catalogue, _) = await feeds.LoadAsync(chunk, ct);
            foreach (var (packageId, found) in advisories)
                foreach (var advisory in found.DistinctBy(a => a.ExternalId))
                {
                    var ids = new[] { advisory.ExternalId, advisory.CveId, advisory.GhsaId }.OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var listed = ids.Where(catalogue.Contains).ToList();
                    matches.Add(new(packageId, advisory.ExternalId, advisory.Severity.ToString(), listed.Count > 0, advisory.FixedVersion, [.. ids]));
                    if (listed.Count == 0) continue;
                    if (!exploited.TryGetValue(packageId, out var known)) exploited[packageId] = known = [];
                    known.AddRange(listed.Select(id => (id, ids)));
                }
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // One statement, because one package can be in every release. A rating or fix that the feeds do not have right now stays.
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO release_findings ("ReleaseId", "PackageId", "AdvisoryId", "Ids", "Severity", "IsKev", "FixedVersion", "FirstSeenAt", "LastSeenAt")
            SELECT x."ReleaseId", m."PackageId", m."AdvisoryId", m."Ids", m."Severity", m."IsKev", m."FixedVersion", {now}, {now}
            FROM jsonb_to_recordset({JsonSerializer.Serialize(matches)}::jsonb)
                AS m("PackageId" uuid, "AdvisoryId" text, "Ids" text[], "Severity" text, "IsKev" boolean, "FixedVersion" text)
            JOIN (SELECT DISTINCT "ReleaseId", "PackageId" FROM release_packages WHERE "ReleaseId" = ANY({releases})) x ON x."PackageId" = m."PackageId"
            ON CONFLICT ("ReleaseId", "PackageId", "AdvisoryId") DO UPDATE SET
                "Ids" = ARRAY(SELECT unnest(release_findings."Ids") UNION SELECT unnest(excluded."Ids")),
                "Severity" = CASE WHEN excluded."Severity" = {nameof(FindingSeverity.Unknown)} THEN release_findings."Severity" ELSE excluded."Severity" END,
                "IsKev" = release_findings."IsKev" OR excluded."IsKev",
                "FixedVersion" = coalesce(excluded."FixedVersion", release_findings."FixedVersion"),
                "LastSeenAt" = excluded."LastSeenAt"
            """, ct);
        await db.Releases.Where(r => releases.Contains(r.Id)).ExecuteUpdateAsync(u => u.SetProperty(r => r.CheckedAt, now), ct);

        var exploitedIds = exploited.Keys.ToArray();
        var places = await db.ReleasePackages.AsNoTracking().Where(x => exploitedIds.Contains(x.PackageId) && releases.Contains(x.ReleaseId))
            .Select(x => new { x.ProjectId, x.PackageId }).Distinct().ToListAsync(ct);
        var events = await ExploitationSignalRecorder.RaiseForReleasesAsync(db,
            places.SelectMany(p => exploited[p.PackageId].Select(e => (p.ProjectId, e.AdvisoryId, e.Ids))), now, ct);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return (releases.Length, events);
    }
}
