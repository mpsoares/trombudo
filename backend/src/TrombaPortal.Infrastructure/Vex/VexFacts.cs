using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Vex;

/// <summary>What <see cref="VexMapper.Analyze"/> needs to know besides the finding. Reports and the War Room share it, so they agree.</summary>
public static class VexFacts
{
    public sealed record CompletedRun(DateTimeOffset StartedAt, DateTimeOffset FinishedAt);

    public static IQueryable<CompletedRun> CompletedActiveScans(TrombaDbContext db) => db.Database.SqlQuery<CompletedRun>(
        $"""SELECT "StartedAt", "FinishedAt" FROM job_runs WHERE "JobName" = 'ActiveScan' AND "Status" = 'Succeeded' AND "FinishedAt" IS NOT NULL""");

    /// <summary>
    /// When the findings of each project were last compared with the KEV catalog. A project that never was is missing. The scan is
    /// saved before the signals, so it only counts when its run came to the end.
    /// </summary>
    public static async Task<Dictionary<Guid, DateTimeOffset>> KevCheckedAtAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var runs = CompletedActiveScans(db);
        return await db.Scans.Where(s => projectIds.Contains(s.ProjectId) && s.Source == ScanSource.ActiveScan
                && runs.Any(r => s.ScannedAt >= r.StartedAt && s.ScannedAt <= r.FinishedAt))
            .GroupBy(s => s.ProjectId).Select(g => new { g.Key, At = g.Max(s => s.ScannedAt) }).ToDictionaryAsync(g => g.Key, g => g.At, ct);
    }

    /// <summary>Every ID of the advisories that are known to be exploited, by project. A match is not always on the finding too.</summary>
    public static async Task<Dictionary<Guid, HashSet<string>>> ExploitedAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var signals = await db.ExploitationSignals.AsNoTracking().Where(s => projectIds.Contains(s.ProjectId)).Select(s => new { s.ProjectId, s.AdvisoryId, s.Ids }).ToListAsync(ct);
        return projectIds.ToDictionary(id => id, id => signals.Where(s => s.ProjectId == id).SelectMany(s => s.Ids.Append(s.AdvisoryId))
            .ToHashSet(StringComparer.OrdinalIgnoreCase));
    }

    public static string? Evidence(Finding f) =>
        f.ReachabilityEvidence is { Length: > 0 } evidence ? string.Join("; ", evidence) : f.ReachabilityReason;

    /// <summary>The scanned commit. Null when it is not known: an SBOM import without a commit has a made-up one.</summary>
    public static string? Commit(Scan? scan)
    {
        var commit = scan?.SourceRevision ?? scan?.CommitSha;
        return string.IsNullOrWhiteSpace(commit) || (scan!.Source == ScanSource.SbomImport && commit.StartsWith("sbom-", StringComparison.Ordinal)) ? null : commit;
    }
}
