using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

/// <summary>
/// A project has no data when the portal holds no package and no unresolved finding for it. Such a project has no health score:
/// it is counted in <c>NoDataProjectsCount</c> and left out of every score. A score over no scored project is null.
/// </summary>
public sealed record DashboardOverviewResponse(
    DateTimeOffset GeneratedAt,
    int WindowDays,
    int StaleDaysThreshold,
    int? HealthScore,
    string? HealthGrade,
    int ActiveProjectsCount,
    int TotalDependenciesCount,
    FindingSeverityCounts OpenFindings,
    int KevOpenCount,
    int FixableOpenCount,
    int OverdueSlaCount,
    int PendingSuppressionsCount,
    int ExpiringSuppressionsCount,
    SlaMetricsSummary SlaMetrics,
    IReadOnlyList<BurnDownTrendPoint> Trend,
    IReadOnlyList<QuickWinRemediationItem> QuickWins,
    IReadOnlyList<BlastRadiusHotspotItem> BlastRadiusHotspots,
    IReadOnlyList<StaleProjectItem> StaleProjects,
    IReadOnlyList<PostureBreakdownItem> ByGroup,
    IReadOnlyList<PostureBreakdownItem> ByTeam,
    IReadOnlyList<AtRiskProjectItem> AtRiskProjects,
    IReadOnlyList<OrgLicenseSummaryItem> TopLicenses,
    AssessmentHealth? AssessmentHealth = null,
    ScopeBreakdown? Scope = null,
    int NoDataProjectsCount = 0);

/// <summary>
/// How trustworthy the inventory behind the numbers is. A project whose latest assessment was partial, failed or a filtered view
/// can look clean only because something was not looked at.
/// </summary>
public sealed record AssessmentHealth(
    int Complete,
    int Partial,
    int Failed,
    int FilteredView,
    int NotReported,
    int IncompleteProjects,
    int UnconfirmedFindings,
    IReadOnlyList<IncompleteAssessmentItem> Incomplete);

public sealed record IncompleteAssessmentItem(
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    AssessmentStatus? Status,
    string? ReportView,
    DateTimeOffset? AssessedAt,
    int UnconfirmedFindings);

/// <summary>Open findings and dependencies by where they are used. Information only: the health score counts all of them.</summary>
public sealed record ScopeBreakdown(
    DependencyScopeCounts Dependencies,
    DependencyScopeCounts OpenFindings);

public sealed record SlaMetricsSummary(
    int OverdueTotal,
    int OverdueKev,
    int OverdueCritical,
    int OverdueHigh,
    int OverdueMedium,
    int ResolvedInWindowCount,
    double? OverallMttrHours,
    double? CriticalMttrHours,
    double? HighMttrHours,
    double? MediumMttrHours,
    double? LowMttrHours);

public sealed record BurnDownTrendPoint(
    string Date,
    int OpenTotal,
    int OpenCritical,
    int OpenHigh,
    int OpenMedium,
    int OpenLow,
    int NewFindings,
    int ResolvedFindings);

public sealed record QuickWinRemediationItem(
    string Ecosystem,
    string PackageName,
    string RecommendedVersion,
    int AffectedProjectsCount,
    int TotalFindingsResolved,
    int CriticalResolved,
    int HighResolved,
    int KevResolved,
    IReadOnlyList<string> SampleProjectSlugs);

public sealed record BlastRadiusHotspotItem(
    string ExternalId,
    FindingType Type,
    FindingSeverity Severity,
    bool IsKev,
    decimal? MaxEpssScore,
    int AffectedProjectsCount,
    int OpenFindingCount,
    IReadOnlyList<string> PackageNames,
    IReadOnlyList<string> SampleProjectSlugs);

public sealed record StaleProjectItem(
    Guid ProjectId,
    string Slug,
    string Name,
    ProjectCriticalityTier CriticalityTier,
    string? GroupName,
    string? OwnerTeam,
    DateTimeOffset? LastScanAt,
    int? DaysSinceLastScan);

public sealed record PostureBreakdownItem(
    Guid? Id,
    string Name,
    int ProjectCount,
    int? HealthScore,
    string? HealthGrade,
    FindingSeverityCounts OpenFindings,
    int OverdueSlaCount);

public sealed record AtRiskProjectItem(
    Guid ProjectId,
    string Slug,
    string Name,
    ProjectCriticalityTier CriticalityTier,
    string? GroupName,
    string? OwnerTeam,
    int HealthScore,
    string HealthGrade,
    FindingSeverityCounts OpenFindings,
    int KevCount,
    int OverdueSlaCount,
    DateTimeOffset? LastScanAt);

public sealed record OrgLicenseSummaryItem(
    string SpdxId,
    int PackageCount,
    int ProjectCount,
    int OpenViolations,
    LicenseDecision? GlobalPolicyDecision);

public sealed record GlobalFindingListItem(
    Guid Id,
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    ProjectCriticalityTier ProjectCriticalityTier,
    string? ProjectGroupName,
    string? ProjectOwnerTeam,
    Guid PackageId,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string? PackageLicense,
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
    DateTimeOffset? SlaDueAt,
    bool IsOverdueSla,
    int AgeDays,
    FindingReachability? Reachability = null,
    DependencyScope Scope = DependencyScope.Production,
    bool IsExcluded = false,
    bool IsUnconfirmed = false,
    FindingSla? Sla = null,
    bool IsNonProduction = false,
    IReadOnlyList<FindingComponentRef>? Components = null,
    int ComponentCount = 0,
    FindingSuppression? Suppression = null,
    FindingSeveritySource? SeveritySource = null,
    string? WorkItemProvider = null,
    string? WorkItemUrl = null);
