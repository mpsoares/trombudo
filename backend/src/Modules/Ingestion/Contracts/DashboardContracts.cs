using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

public sealed record DashboardOverviewResponse(
    DateTimeOffset GeneratedAt,
    int WindowDays,
    int StaleDaysThreshold,
    int HealthScore,
    string HealthGrade,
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
    IReadOnlyList<OrgLicenseSummaryItem> TopLicenses);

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
    int HealthScore,
    string HealthGrade,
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
    FindingReachability? Reachability = null);
