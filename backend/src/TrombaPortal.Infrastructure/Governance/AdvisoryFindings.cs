using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>A finding of an exploited advisory as it is now. The suppression is the approval in effect, if there is one.</summary>
public sealed record ExploitedFinding(Guid FindingId, Guid ProjectId, string ProjectName, string ExternalId, string Ecosystem, string PackageName,
    string PackageVersion, FindingSeverity Severity, FindingStatus Status, ReachabilityStatus? Reachability,
    SuppressionReasonType? SuppressionReason, string? SuppressionJustification);

/// <summary>Finds what an exploited advisory affects, for signals and for the cases about them.</summary>
public sealed class AdvisoryFindings
{
    private readonly ILookup<Guid, Finding> findings;
    private readonly ApprovedSuppressions approvals;

    private AdvisoryFindings(ILookup<Guid, Finding> findings, ApprovedSuppressions approvals) => (this.findings, this.approvals) = (findings, approvals);

    public static async Task<AdvisoryFindings> LoadAsync(TrombaDbContext db, Guid[] projects, string[] ids, CancellationToken ct)
    {
        var found = ids.Length == 0 ? [] : await db.Findings.AsNoTracking().Include(f => f.Package).Include(f => f.Project)
            .Where(f => projects.Contains(f.ProjectId) && f.Type == FindingType.Vulnerability
                && (ids.Contains(f.ExternalId) || f.Aliases.Any(a => ids.Contains(a))))
            .ToListAsync(ct);
        var approvals = await ApprovedSuppressions.LoadAsync(db, projects.Length == 1 ? projects[0] : null, DateTimeOffset.UtcNow, ct);
        return new(found.ToLookup(f => f.ProjectId), approvals);
    }

    public ExploitedFinding[] For(Guid project, IEnumerable<string> ids)
    {
        var known = ids.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return
        [
            .. findings[project].Where(f => known.Contains(f.ExternalId) || f.Aliases.Any(known.Contains))
                .OrderBy(f => f.Status).ThenByDescending(f => f.Severity).ThenBy(f => f.Package.Name, StringComparer.Ordinal).ThenBy(f => f.Id)
                .Select(f =>
                {
                    var approval = f.Status == FindingStatus.Suppressed ? approvals.FindForVulnerability(f.ProjectId, f.ExternalId, f.Aliases, f.Package) : null;
                    return new ExploitedFinding(f.Id, f.ProjectId, f.Project.Name, f.ExternalId, f.Package.Ecosystem, f.Package.Name, f.Package.Version,
                        f.Severity, f.Status, f.Reachability, approval?.ReasonType, approval?.Justification);
                })
        ];
    }

    /// <summary>An advisory can have several CVEs. A finding that only has another one of them does not belong to this signal.</summary>
    public static IEnumerable<string> MatchingIds(ExploitationSignal signal) =>
        IsCve(signal.AdvisoryId) ? signal.Ids.Where(id => !IsCve(id)).Append(signal.AdvisoryId) : signal.Ids;

    public static bool IsCve(string id) => id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase);
}
