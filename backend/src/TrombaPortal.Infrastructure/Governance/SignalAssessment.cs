using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

public static class SignalAssessment
{
    /// <summary>
    /// Signals that nobody assessed yet: a product that is not out of scope has no case for the advisory, or there is no product. The
    /// products are those that have the project, and those with a release that is affected. Only the latter count for a signal that never
    /// concerned the current code, so withdrawing a mistaken release settles it. A closed case counts, because it was an assessment. The
    /// IDs that count are those of <see cref="AdvisoryFindings.MatchingIds"/>, so a case for one CVE does not hide another CVE of the
    /// same advisory.
    /// </summary>
    public static IQueryable<ExploitationSignal> Unassessed(TrombaDbContext db)
    {
        var signals = db.ExploitationSignals;
        var assessed = from s in signals
                       from c in db.CraCases
                       where c.AdvisoryId != null && (c.AdvisoryId == s.AdvisoryId
                           || (s.Ids.Contains(c.AdvisoryId) && !(s.AdvisoryId.StartsWith("CVE-") && c.AdvisoryId.StartsWith("CVE-"))))
                       select new { SignalId = s.Id, c.ProductId };
        var released = from s in signals
                       join x in db.ReleasePackages on s.ProjectId equals x.ProjectId
                       join f in db.ReleaseFindings on new { x.ReleaseId, x.PackageId } equals new { f.ReleaseId, f.PackageId }
                       where f.Release.WithdrawnAt == null && f.Ids.Any(i => i == s.AdvisoryId
                           || (s.Ids.Contains(i) && !(s.AdvisoryId.StartsWith("CVE-") && i.StartsWith("CVE-"))))
                       select new { SignalId = s.Id, f.Release.ProductId, f.Release.Product.Scope };
        return signals.Where(s =>
            (!s.IsReleaseOnly && !db.ProductProjects.Any(p => p.ProjectId == s.ProjectId) && !released.Any(r => r.SignalId == s.Id))
            || (!s.IsReleaseOnly && db.ProductProjects.Any(p => p.ProjectId == s.ProjectId && p.Product.Scope != ProductScope.OutOfScope
                && !assessed.Any(a => a.SignalId == s.Id && a.ProductId == p.ProductId)))
            || released.Any(r => r.SignalId == s.Id && r.Scope != ProductScope.OutOfScope
                && !assessed.Any(a => a.SignalId == s.Id && a.ProductId == r.ProductId)));
    }
}
