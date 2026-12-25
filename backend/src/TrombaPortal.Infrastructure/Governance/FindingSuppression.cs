using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// The suppression rule or request that currently decides a finding. Information only: a finding keeps its own status until
/// the next scan applies an approved rule.
/// </summary>
/// <param name="ProjectId">Null for a rule that applies to every project.</param>
/// <param name="RequestedBy">Not verified when <paramref name="RequestedFromBranch"/> is set: the name comes from a rule file.</param>
/// <param name="RequestedFromBranch">The branch whose rule file asked for this, empty if unknown. Null for a request made in the portal.</param>
/// <param name="IsExpired">The expiry has passed, so an approval is no longer in effect and a request was not answered in time.</param>
public sealed record FindingSuppression(
    Guid Id,
    Guid? ProjectId,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    SuppressionStatus Status,
    DateTimeOffset ExpiresAt,
    bool IsExpired,
    string RequestedBy,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAt,
    string? ReviewComment,
    string? RequestedFromBranch);

/// <summary>Finds the rule to show for a finding, with the matching rules of <see cref="SuppressionRuleEvaluator"/>.</summary>
public sealed class FindingSuppressionLookup
{
    private readonly ILookup<(SuppressionTargetType Type, string Key), Suppression> rules;
    private readonly DateTimeOffset now;

    public FindingSuppressionLookup(IEnumerable<Suppression> rules, DateTimeOffset now)
    {
        this.now = now;
        this.rules = rules.ToLookup(r => (r.TargetType, (r.TargetType == SuppressionTargetType.Package
            ? SuppressionRuleEvaluator.ParsePackageTarget(r.TargetValue).Name
            : r.TargetValue.Trim()).ToUpperInvariant()));
    }

    public static async Task<FindingSuppressionLookup> LoadAsync(
        TrombaDbContext db, IEnumerable<Guid> projectIds, DateTimeOffset now, CancellationToken ct)
    {
        var ids = projectIds.Distinct().ToArray();
        return new(await db.Suppressions.AsNoTracking()
            .Where(s => s.ProjectId == null || ids.Contains(s.ProjectId.Value))
            .ToListAsync(ct), now);
    }

    /// <summary>
    /// An approval in effect wins, the longest one first. Then a request awaiting review, then the latest decision that no
    /// longer covers the finding: a rejection, or an approval or request that ran out.
    /// </summary>
    public FindingSuppression? Get(
        Guid projectId, FindingType type, string externalId, IReadOnlyCollection<string> aliases,
        string ecosystem, string packageName, string packageVersion) =>
        Find(projectId, type, externalId, aliases, ecosystem, packageName, packageVersion) is not { } rule ? null : new FindingSuppression(
            rule.Id, rule.ProjectId, rule.TargetType, rule.TargetValue, rule.ReasonType, rule.Status, rule.ExpiresAt,
            rule.ExpiresAt <= now, rule.RequestedBy, rule.ReviewedBy, rule.ReviewedAt, rule.ReviewComment, rule.RequestedFromBranch);

    /// <summary>The rule behind <see cref="Get"/>, for callers that need all of it.</summary>
    public Suppression? Find(
        Guid projectId, FindingType type, string externalId, IReadOnlyCollection<string> aliases,
        string ecosystem, string packageName, string packageVersion)
    {
        var byId = type == FindingType.License ? SuppressionTargetType.License : SuppressionTargetType.Cve;
        return aliases.Prepend(externalId).SelectMany(id => rules[(byId, id.ToUpperInvariant())])
            .Concat(rules[(SuppressionTargetType.Package, packageName.ToUpperInvariant())]
                .Where(r => SuppressionRuleEvaluator.MatchesPackage(
                    SuppressionRuleEvaluator.ParsePackageTarget(r.TargetValue), ecosystem, packageName, packageVersion)))
            .Where(r => r.ProjectId is null || r.ProjectId == projectId)
            .OrderBy(Rank)
            .ThenByDescending(r => Rank(r) == 2 ? r.ReviewedAt ?? r.ExpiresAt : r.ExpiresAt)
            .ThenBy(r => r.Id)
            .FirstOrDefault();
    }

    private int Rank(Suppression rule) => rule.ExpiresAt <= now ? 2 : rule.Status switch
    {
        SuppressionStatus.Approved => 0,
        SuppressionStatus.Pending => 1,
        _ => 2
    };
}
