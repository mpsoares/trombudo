using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed class ReviewFindings(TrombaDbContext db)
{
    internal static void Clear(AiReviewFinding finding)
    {
        finding.ContentExpiresAt = null;
        finding.Explanation = finding.SuggestedFix = finding.FlaggedSnippet = null;
    }

    public Task<int> PurgeAsync(bool all, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var query = db.Set<AiReviewFinding>().Where(f => f.ContentExpiresAt != null);
        if (!all)
            query = query.Where(f => f.ContentExpiresAt <= now ||
                !db.Set<AiReviewSettings>().Any(g => g.Id == 1 && g.SnippetRetentionMode == "FlaggedSnippets") ||
                !db.Set<ProjectAiReviewSettings>().Any(p => p.ProjectId == f.ProjectId && p.StoreFlaggedSnippets));
        return query.ExecuteUpdateAsync(s => s
            .SetProperty(f => f.ContentExpiresAt, (DateTimeOffset?)null)
            .SetProperty(f => f.Explanation, (string?)null)
            .SetProperty(f => f.SuggestedFix, (string?)null)
            .SetProperty(f => f.FlaggedSnippet, (string?)null), ct);
    }

    // A sighting preserves the historical lines and ratings even after the next push updates the finding.
    internal async Task<List<AiReviewFinding>> ReportedAsync(Guid id, CancellationToken ct)
    {
        var rows = await (from s in db.Set<AiReviewFindingSighting>()
                          join f in db.Set<AiReviewFinding>().AsNoTracking() on s.FindingId equals f.Id
                          join source in db.Set<AiReview>() on s.ReviewId equals source.Id
                          join latest in db.Set<AiReview>() on f.LastReviewId equals latest.Id
                          where s.ReviewId == id
                          orderby f.FilePath, s.StartLine, f.Id
                          select new { s, f, SameInput = source.CacheKey == latest.CacheKey }).AsNoTracking().ToListAsync(ct);
        foreach (var row in rows)
        {
            row.f.StartLine = row.s.StartLine;
            row.f.EndLine = row.s.EndLine;
            row.f.Severity = row.s.Severity;
            row.f.Confidence = row.s.Confidence;
            // Content belongs to the most recent report of this problem. Never expose or copy
            // a later push's code when looking up an older diff, even within the same project.
            if (!row.SameInput) Clear(row.f);
        }
        return rows.Select(r => r.f).ToList();
    }

    public static Dictionary<AiReviewFinding, AiReviewFinding> Match(
        IEnumerable<AiReviewFinding> reported, IEnumerable<AiReviewFinding> known)
    {
        static (string, string, string?) Group(AiReviewFinding f) => (f.FilePath.ToUpperInvariant(), f.Category, f.CweId);
        var existing = known.ToLookup(Group);
        var matches = new Dictionary<AiReviewFinding, AiReviewFinding>();
        foreach (var group in reported.GroupBy(Group))
        {
            var pending = group.ToHashSet();
            var candidates = existing[group.Key].ToHashSet();
            var pairs = (from next in pending
                         from previous in candidates
                         let distance = Math.Abs((long)next.StartLine - previous.StartLine)
                         where distance <= 20
                         orderby distance, previous.Id
                         select (next, previous)).ToList();
            foreach (var pair in pairs)
            {
                if (!pending.Contains(pair.next) || !candidates.Remove(pair.previous)) continue;
                pending.Remove(pair.next);
                matches.Add(pair.next, pair.previous);
            }
            if (pending.Count == 1 && candidates.Count == 1)
                matches.Add(pending.Single(), candidates.Single());
        }
        return matches;
    }

    internal async Task ApplyAsync(AiReview review, List<AiReviewFinding> reported, bool allowContent,
        int retentionDays, CancellationToken ct)
    {
        var now = review.CompletedAt!.Value;
        var cached = review.Status == "CachedHit";
        var stale = await db.Set<AiReview>().AnyAsync(r => r.ProjectId == review.ProjectId &&
            r.PullRequestKey == review.PullRequestKey && r.RequestedAt > review.RequestedAt &&
            (r.Status == "Completed" || r.Status == "CachedHit"), ct);
        var known = await db.Set<AiReviewFinding>().Where(x => x.ProjectId == review.ProjectId &&
            x.PullRequestKey == review.PullRequestKey).ToListAsync(ct);
        var matches = Match(reported, known);
        foreach (var f in reported)
        {
            var matched = matches.TryGetValue(f, out var previous);
            var target = previous ?? new AiReviewFinding
            {
                FirstReviewId = review.Id, CreatedAt = now, ProjectId = review.ProjectId,
                PullRequestKey = review.PullRequestKey, Category = f.Category, CweId = f.CweId, FilePath = f.FilePath
            };
            if (!matched) db.Add(target);
            if (!matched || !stale)
            {
                target.LastReviewId = review.Id;
                target.Severity = f.Severity;
                target.Confidence = f.Confidence;
                target.StartLine = f.StartLine;
                target.EndLine = f.EndLine;
                target.Title = f.Title;
                target.RelatedPackage = f.RelatedPackage;
                target.RelatedAdvisoryId = f.RelatedAdvisoryId;
                if (allowContent && (!cached || f.ContentExpiresAt > now))
                {
                    target.Explanation = f.Explanation;
                    target.SuggestedFix = f.SuggestedFix;
                    target.FlaggedSnippet = f.FlaggedSnippet;
                    target.ContentExpiresAt = cached ? f.ContentExpiresAt : now.AddDays(retentionDays);
                }
                else Clear(target);
            }
            db.Add(new AiReviewFindingSighting
            {
                FindingId = target.Id, ReviewId = review.Id, Severity = f.Severity,
                Confidence = f.Confidence, StartLine = f.StartLine, EndLine = f.EndLine
            });
        }
        review.FindingsCount = reported.Count;
        review.HighOrCriticalCount = reported.Count(x => x.Severity is "High" or "Critical");
    }
}
