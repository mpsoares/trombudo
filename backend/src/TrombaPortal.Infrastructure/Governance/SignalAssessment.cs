using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

public static class SignalAssessment
{
    /// <summary>
    /// Signals that nobody assessed yet: a product that is not out of scope has no case for the advisory, or the project is in no
    /// product. A closed case counts, because it was an assessment. The IDs that count are those of
    /// <see cref="AdvisoryFindings.MatchingIds"/>, so a case for one CVE does not hide another CVE of the same advisory.
    /// </summary>
    public static IQueryable<ExploitationSignal> Unassessed(TrombaDbContext db) => db.ExploitationSignals.Where(s =>
        !db.ProductProjects.Any(p => p.ProjectId == s.ProjectId)
        || db.ProductProjects.Any(p => p.ProjectId == s.ProjectId && p.Product.Scope != ProductScope.OutOfScope
            && !db.CraCases.Any(c => c.ProductId == p.ProductId && c.AdvisoryId != null
                && (c.AdvisoryId == s.AdvisoryId
                    || (s.Ids.Contains(c.AdvisoryId) && !(s.AdvisoryId.StartsWith("CVE-") && c.AdvisoryId.StartsWith("CVE-")))))));
}
