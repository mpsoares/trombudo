using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

public sealed record CreateScanRequest(
    string ProjectSlug,
    string? ProjectName,
    string? DefaultBranch,
    string? RepositoryUrl,
    string Branch,
    string CommitSha,
    ScanSource Source = ScanSource.CI,
    DateTimeOffset? ScannedAt = null,
    IReadOnlyList<ScanPackageInput>? Packages = null,
    IReadOnlyList<ScanFindingInput>? Findings = null,
    IReadOnlyList<ScanLocalSuppressionInput>? LocalSuppressions = null);

/// <summary>
/// A package in the scan's SBOM. <see cref="License"/> is the effective license for this project, after curation.
/// The rest is optional license compliance evidence from the Tromba CLI (CLI-02): where the license came from, the canonical
/// <see cref="Obligations"/>, what a curation rule decided, and the package's upstream LICENSE and NOTICE text. Older clients
/// send none of it and nothing changes for them.
/// </summary>
public sealed record ScanPackageInput(
    string Ecosystem,
    string Name,
    string Version,
    bool IsTransitive = false,
    string? License = null,
    string? LicenseSource = null,
    IReadOnlyList<string>? Obligations = null,
    LicenseCurationInput? Curation = null,
    string? LicenseText = null,
    string? NoticeText = null);

/// <summary>
/// What a license curation rule decided for a package. <see cref="Status"/> is curated, preserved, conflict, overdue or expired.
/// <see cref="ReviewBy"/> and <see cref="Expires"/> are YYYY-MM-DD dates. <see cref="Reason"/>, <see cref="Author"/> and
/// <see cref="Reference"/> are reviewer notes and never appear in the third-party notices report.
/// </summary>
public sealed record LicenseCurationInput(
    string Status,
    string? DetectedLicense = null,
    string? DetectedSource = null,
    string? Package = null,
    string? Version = null,
    string? Catalog = null,
    string? Replacement = null,
    string? When = null,
    string? Reason = null,
    string? Author = null,
    string? Reference = null,
    string? ReviewBy = null,
    string? Expires = null);

public sealed record ScanFindingInput(
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    FindingType Type,
    string ExternalId,
    FindingSeverity Severity,
    string? FixedVersion = null,
    decimal? EpssScore = null,
    bool IsKev = false,
    bool IsSuppressed = false,
    ReachabilityInput? Reachability = null);

/// <summary>
/// The CLI's static reachability verdict for a finding (report schema 1.4.0, <c>reachability</c>). The status is
/// reachable, package-reachable, unreachable or unknown. The level is symbol or package. Evidence is the
/// human-readable call chain from first-party code. Leave it out when the scan did not run reachability.
/// </summary>
public sealed record ReachabilityInput(
    string Status,
    string? Level = null,
    IReadOnlyList<string>? Symbols = null,
    IReadOnlyList<string>? Evidence = null,
    string? Reason = null);

/// <summary>A stored verdict. A finding without one was not analysed, which is different from Unknown.</summary>
public sealed record FindingReachability(
    ReachabilityStatus Status,
    ReachabilityLevel? Level,
    IReadOnlyList<string> Symbols,
    IReadOnlyList<string> Evidence,
    string? Reason);

/// <summary>
/// A suppression the CLI found in the repository's own config. State the reason either as the portal's
/// <see cref="ReasonType"/> (FalsePositive, NotExploitable, Mitigated, Temporary) or as the CLI's VEX <see cref="Kind"/>
/// (false-positive, not-affected, mitigated, risk-accepted). When both are sent they must agree. When neither is sent the
/// rule is imported as <c>Temporary</c> (risk-accepted), the weakest claim, and never as a statement that the finding is
/// not a problem. <see cref="ReasonType"/> is text rather than an enum so that "not sent" is distinguishable from a value
/// without making the shared enum nullable in the generated API client.
/// </summary>
public sealed record ScanLocalSuppressionInput(
    SuppressionTargetType TargetType,
    string TargetValue,
    string? ReasonType,
    string Justification,
    DateTimeOffset? ExpiresAt,
    string? Author = null,
    string? Kind = null);

public sealed record ScanSummary(
    int TotalPackages,
    int DirectPackages,
    int TransitivePackages,
    int TotalFindings,
    int CriticalFindings,
    int HighFindings,
    int MediumFindings,
    int LowFindings,
    int UnknownFindings,
    int VulnerabilityFindings,
    int LicenseFindings,
    int NewFindings,
    int ResolvedFindings)
{
    public static readonly ScanSummary Empty = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

public sealed record CreateScanResponse(
    Guid ScanId,
    Guid ProjectId,
    string ProjectSlug,
    string Branch,
    string CommitSha,
    ScanSource Source,
    DateTimeOffset ScannedAt,
    bool DefaultBranchUpdated,
    ScanSummary Summary,
    int LicenseTextsOmitted = 0);

public sealed record PagedResponse<T>(
    IReadOnlyList<T> Items,
    int TotalCount,
    int Page,
    int PageSize);

public sealed record FindingSeverityCounts(
    int Total,
    int Critical,
    int High,
    int Medium,
    int Low,
    int Unknown)
{
    public static readonly FindingSeverityCounts Empty = new(0, 0, 0, 0, 0, 0);
}

public sealed record ScanListItem(
    Guid Id,
    Guid ProjectId,
    string Branch,
    string CommitSha,
    ScanSource Source,
    DateTimeOffset ScannedAt,
    ScanSummary Summary);

public sealed record ProjectGroupResponse(
    Guid Id,
    string Slug,
    string Name,
    string? Description,
    int ProjectCount,
    DateTimeOffset CreatedAt);

public sealed record CreateProjectGroupRequest(
    string Slug,
    string Name,
    string? Description = null);

public sealed record UpdateProjectGroupRequest(
    string Name,
    string? Description = null);

public sealed record CreateProjectRequest(
    string Slug,
    string Name,
    string DefaultBranch = "main",
    string? RepositoryUrl = null,
    Guid? GroupId = null,
    string? OwnerTeam = null,
    string? OwnerEmail = null,
    ProjectCriticalityTier CriticalityTier = ProjectCriticalityTier.Tier2,
    IReadOnlyList<string>? Tags = null);

public sealed record UpdateProjectRequest(
    string Name,
    string DefaultBranch,
    string? RepositoryUrl = null,
    Guid? GroupId = null,
    string? OwnerTeam = null,
    string? OwnerEmail = null,
    ProjectCriticalityTier CriticalityTier = ProjectCriticalityTier.Tier2,
    IReadOnlyList<string>? Tags = null);

public sealed record ArchiveProjectRequest(bool Archived);

public sealed record ProjectListItem(
    Guid Id,
    string Slug,
    string Name,
    string DefaultBranch,
    string? RepositoryUrl,
    Guid? GroupId,
    string? GroupName,
    string? OwnerTeam,
    string? OwnerEmail,
    ProjectCriticalityTier CriticalityTier,
    IReadOnlyList<string> Tags,
    bool IsArchived,
    DateTimeOffset? ArchivedAt,
    DateTimeOffset? LastScanAt,
    DateTimeOffset CreatedAt,
    int DependencyCount,
    FindingSeverityCounts OpenFindings,
    ScanListItem? LatestScan);

public sealed record LicenseBreakdownItem(
    string SpdxId,
    int PackageCount,
    int OpenCount,
    int SuppressedCount,
    int TotalCount);

public sealed record ProjectDetailResponse(
    Guid Id,
    string Slug,
    string Name,
    string DefaultBranch,
    string? RepositoryUrl,
    Guid? GroupId,
    string? GroupName,
    string? OwnerTeam,
    string? OwnerEmail,
    ProjectCriticalityTier CriticalityTier,
    IReadOnlyList<string> Tags,
    bool IsArchived,
    DateTimeOffset? ArchivedAt,
    DateTimeOffset? LastScanAt,
    DateTimeOffset CreatedAt,
    int DependencyCount,
    FindingSeverityCounts OpenFindings,
    ScanListItem? LatestScan,
    IReadOnlyList<LicenseBreakdownItem> LicenseBreakdown);

public sealed record ProjectDependencyItem(
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    string? License,
    bool IsTransitive,
    Guid LastSeenScanId,
    int OpenVulnerabilityCount,
    FindingSeverity? MaxSeverity);

public sealed record ScanDiffDelta(
    int TotalPackagesDelta,
    int DirectPackagesDelta,
    int TransitivePackagesDelta,
    int TotalFindingsDelta,
    int CriticalDelta,
    int HighDelta,
    int MediumDelta,
    int LowDelta);

public sealed record ScanDiffResponse(
    ScanListItem CurrentScan,
    ScanListItem? BaselineScan,
    ScanDiffDelta Delta,
    IReadOnlyList<FindingListItem> IntroducedFindings);

public sealed record FindingListItem(
    Guid Id,
    Guid ProjectId,
    Guid PackageId,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    FindingType Type,
    string ExternalId,
    FindingSeverity Severity,
    string? FixedVersion,
    decimal? EpssScore,
    bool IsKev,
    FindingStatus Status,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    string? WorkItemId,
    FindingReachability? Reachability = null)
{
    public DateTimeOffset? SlaDueAt => Services.PostureCalculator.GetSlaDueAt(Severity, IsKev, FirstSeenAt);
}

public sealed record PackageUsageProject(
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    string DefaultBranch,
    bool IsTransitive,
    DateTimeOffset? LastScanAt);

public sealed record PackageSearchResultItem(
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    IReadOnlyList<PackageUsageProject> Projects);
