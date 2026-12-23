using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Contracts;

public sealed record LicenseIdentificationRuleRequest(
    string? Ecosystem,
    string? NamePattern,
    string? LicenseId,
    LicenseCategory? Category,
    string? Reason,
    string? VersionPattern = null,
    string? Reference = null);

/// <param name="PackageCount">Packages in use that get their license from this rule.</param>
public sealed record LicenseIdentificationRuleResponse(
    Guid Id,
    string Ecosystem,
    string NamePattern,
    string? VersionPattern,
    string LicenseId,
    LicenseCategory Category,
    string Reason,
    string? Reference,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    int PackageCount);

public sealed record PackageSample(string Ecosystem, string Name, string Version, string License);

/// <param name="Matched">Packages in use the pattern matches.</param>
/// <param name="Identified">Those without a license, which would get this one.</param>
/// <param name="Declared">Those left alone because they already declare a license.</param>
/// <param name="Samples">Up to 50 of the packages that would change, with the license they have now.</param>
public sealed record LicenseIdentificationPreview(
    int Matched, int Identified, int Declared, int ProjectCount, LicenseDecision? LicensePolicy, IReadOnlyList<PackageSample> Samples);

/// <param name="ReviewToken">From the preview. The decision is refused when the matching packages changed since.</param>
public sealed record PackageDecisionRequest(
    string? Ecosystem,
    string? NamePattern,
    PackageDecisionKind? Decision,
    string? VersionPattern = null,
    Guid? ProjectId = null,
    string? Notes = null,
    string? EvidenceRef = null,
    string? ReviewToken = null);

public sealed record PackageDecisionResponse(
    Guid Id,
    Guid? ProjectId,
    string? ProjectSlug,
    string Ecosystem,
    string NamePattern,
    string? VersionPattern,
    PackageDecisionKind Decision,
    IReadOnlyList<string> LicensesAtReview,
    string? Notes,
    string? EvidenceRef,
    string ReviewedBy,
    DateTimeOffset ReviewedAt,
    DateTimeOffset? RevokedAt,
    string? RevokedBy);

/// <param name="Licenses">The licenses an approval would cover; a package that changes to another one needs review again.</param>
/// <param name="LicenseDenied">Matches a license policy denies now; approving overrides that.</param>
public sealed record PackageDecisionPreview(int Matched, int ProjectCount, int LicenseDenied, IReadOnlyList<string> Licenses, IReadOnlyList<PackageSample> Samples,
    string ReviewToken);

public enum PackageReviewScope
{
    Version = 1,
    AllVersions = 2
}

public sealed record PackageReviewFilter(
    PackageAuditStatus? Status = null,
    PackagePermissionDecision? Permission = null,
    string? Ecosystem = null,
    string? License = null,
    string? Search = null);

/// <summary>A package as the reviewer saw it, with the <c>reviewToken</c> of its row in the list.</summary>
public sealed record ReviewedPackage(Guid PackageId, string? ReviewToken);

/// <summary>
/// Either <paramref name="Packages"/>, or <paramref name="Filter"/> with the <c>reviewToken</c> of the list. The
/// decision is refused when licenses, permission or decisions changed since.
/// </summary>
public sealed record ReviewPackagesRequest(
    PackageDecisionKind? Decision,
    IReadOnlyList<ReviewedPackage>? Packages = null,
    PackageReviewFilter? Filter = null,
    string? ReviewToken = null,
    PackageReviewScope? Scope = null,
    Guid? ProjectId = null,
    string? Notes = null,
    string? EvidenceRef = null);

public sealed record ReviewPackagesResponse(int Packages, int Decisions);

/// <param name="Licenses">The effective licenses; more than one when projects report different ones.</param>
/// <param name="LicenseIdentified">True when an identification rule supplied the license.</param>
/// <param name="Decision">The package decision in force, or null while the package waits for review.</param>
public sealed record PackageApprovalItem(
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    IReadOnlyList<string> Licenses,
    bool LicenseIdentified,
    int ProjectCount,
    PackagePermissionDecision Permission,
    PackagePermissionSource DecidedBy,
    PackageAuditStatus AuditStatus,
    PackageDecisionResponse? Decision,
    string ReviewToken);

/// <param name="ReviewToken">Identifies everything the filters matched, on all pages, so a review can prove what it was based on.</param>
public sealed record PackageApprovalsResponse(
    IReadOnlyList<PackageApprovalItem> Items, int TotalCount, int Page, int PageSize, int Pending, int Approved, int Denied, string ReviewToken);

// Asked by the CLI, once per scan
public sealed record PackagePermissionQuery(string? Ecosystem, string? Name, string? Version, string? License = null);

public sealed record PackagePermissionsRequest(IReadOnlyList<PackagePermissionQuery>? Packages);

/// <param name="Decision">Only <c>Denied</c> gates the build.</param>
/// <param name="NeedsReview">No auditor has decided on this package yet, whatever its license allows.</param>
public sealed record PackagePermissionAnswer(
    string Ecosystem,
    string Name,
    string Version,
    PackagePermissionDecision Decision,
    bool NeedsReview,
    string? EffectiveLicense,
    PackagePermissionSource DecidedBy,
    string Reason);

public sealed record PackagePermissionsResponse(string? ProjectSlug, IReadOnlyList<PackagePermissionAnswer> Packages);
