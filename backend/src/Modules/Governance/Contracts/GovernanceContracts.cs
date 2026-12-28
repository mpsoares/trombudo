using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Contracts;

public sealed record GovernancePagedResponse<T>(
    IReadOnlyList<T> Items,
    int TotalCount,
    int Page,
    int PageSize);

// License Policies
public sealed record CreateLicensePolicyRequest(
    string SpdxId,
    Guid? ProjectId,
    LicenseDecision? Decision,
    string? Reason = null);

public sealed record UpdateLicensePolicyRequest(
    LicenseDecision? Decision,
    string? Reason = null);

public sealed record DeleteLicensePolicyRequest(
    string? Reason = null);

public sealed record LicensePolicyResponse(
    Guid Id,
    string SpdxId,
    Guid? ProjectId,
    string? ProjectSlug,
    LicenseDecision Decision,
    string? Reason,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public sealed record SimulateLicensePolicyRequest(
    string SpdxId,
    Guid? ProjectId,
    LicenseDecision? Decision,
    Guid? PolicyId = null,
    bool Remove = false);

public sealed record LicensePolicySimulation(
    LicenseDecision? Before,
    LicenseDecision? After,
    int MatchingUses,
    int OverriddenUses,
    int SuppressedUses,
    int AffectedPackageVersions,
    IReadOnlyList<LicenseImpactProject> Projects,
    IReadOnlyList<string> RelatedExpressions);

public sealed record LicenseImpactProject(
    string ProjectSlug,
    ProjectCriticalityTier CriticalityTier,
    IReadOnlyList<LicenseImpactPackage> Packages);

public sealed record LicenseImpactPackage(string Ecosystem, string Name, string Version, bool IsTransitive);

// Suppressions
public sealed record CreateSuppressionRequest(
    Guid? ProjectId,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    string Justification,
    DateTimeOffset? ExpiresAt);

public sealed record UpdateSuppressionRequest(
    SuppressionReasonType ReasonType,
    string Justification,
    DateTimeOffset? ExpiresAt,
    SuppressionStatus? Status = null,
    string? ReviewComment = null);

public sealed record RequestSuppressionRequest(
    Guid? ProjectId,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    string Justification,
    DateTimeOffset? ExpiresAt);

public enum SuppressionReviewDecision
{
    Approve = 0,
    Reject = 1
}

public sealed record ReviewSuppressionRequest(
    SuppressionReviewDecision? Decision,
    string? Comment = null,
    DateTimeOffset? ExpiresAt = null);

public sealed record ReviewSuppressionsRequest(
    IReadOnlyList<Guid> Ids,
    SuppressionReviewDecision? Decision,
    string? Comment = null);

/// <param name="RequestedBy">Not verified when <paramref name="RequestedFromBranch"/> is set: the name comes from a rule file.</param>
/// <param name="RequestedFromBranch">The branch whose rule file asked for this, empty if unknown. Null for a request made in the portal.</param>
public sealed record SuppressionResponse(
    Guid Id,
    Guid? ProjectId,
    string? ProjectSlug,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    string Justification,
    SuppressionStatus Status,
    DateTimeOffset ExpiresAt,
    string RequestedBy,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAt,
    string? ReviewComment,
    SuppressionEvaluation? Evaluation = null,
    string? RequestedFromBranch = null)
{
    /// <summary>The Tromba CLI VEX kind for <see cref="ReasonType"/>: false-positive, not-affected, mitigated or risk-accepted.</summary>
    public string VexKind => SuppressionTaxonomy.ToVexKind(ReasonType);
}

public sealed record SuppressionTaxonomyEntry(SuppressionReasonType ReasonType, string VexKind, string Meaning);

// Effective Policy Sync (P1-04)
public sealed record EffectiveLicenseRule(
    string SpdxId,
    LicenseDecision Decision,
    string Scope,
    DateTimeOffset UpdatedAt);

public sealed record EffectiveSuppressionRule(
    Guid Id,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    string Justification,
    DateTimeOffset ExpiresAt,
    string Scope)
{
    /// <summary>The Tromba CLI VEX kind for <see cref="ReasonType"/>, so the CLI does not have to keep its own mapping.</summary>
    public string VexKind => SuppressionTaxonomy.ToVexKind(ReasonType);
}

public sealed record EffectivePolicyResponse(
    string? ProjectSlug,
    Guid? ProjectId,
    IReadOnlyList<EffectiveLicenseRule> LicenseRules,
    IReadOnlyList<EffectiveSuppressionRule> Suppressions);

// Audit Logs (P1-05)
public sealed record AuditLogResponse(
    Guid Id,
    string Actor,
    string Action,
    string EntityType,
    string EntityId,
    string DetailsJson,
    DateTimeOffset Timestamp);
