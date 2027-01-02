using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.PackageScoring;

namespace TrombaPortal.Modules.Ingestion.Contracts;

/// <summary>
/// One uploaded scan. <see cref="UncheckedComponents"/> are the repository-relative manifest paths the client found but did not
/// check: no lockfile, unsupported, unreadable or excluded. The portal keeps what it knows about them.
/// </summary>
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
    IReadOnlyList<ScanLocalSuppressionInput>? LocalSuppressions = null,
    AssessmentInput? Assessment = null,
    bool? CreateProject = null,
    string? ScanRoot = null,
    IReadOnlyList<ScanComponentInput>? Components = null,
    IReadOnlyList<string>? UncheckedComponents = null);

public sealed record ScanComponentInput(
    string Path,
    string? Kind = null,
    string? Ecosystem = null,
    string? Name = null,
    IReadOnlyList<string>? Solutions = null,
    string? WorkspaceRoot = null,
    string? Classification = null,
    string? ClassificationReason = null);

public sealed record ScanPackageComponentInput(
    string Path,
    bool IsTransitive = false,
    bool? IsDev = null,
    IReadOnlyList<string>? DependencyPath = null);

public sealed record ComponentOutcome(
    string ScanRoot,
    int Reported,
    int Created,
    int Reactivated,
    int Removed,
    int OutOfCoverage,
    bool BaselineMoved);

/// <summary>
/// What the Tromba CLI report says about the assessment itself (report metadata <c>assessmentId</c>, <c>sourceRevision</c> and
/// <c>reportView</c>, plus the top-level <c>assessmentStatus</c>). <see cref="Status"/> is complete, partial or failed.
/// Optional: a scan without it is stored as before and is never treated as incomplete.
/// </summary>
public sealed record AssessmentInput(
    string? Id = null,
    string? SourceRevision = null,
    string? Status = null,
    ReportViewInput? ReportView = null);

/// <summary>
/// Which view of the assessment was uploaded. <see cref="Kind"/> is full, filtered or split. A filtered or split view left
/// findings out on purpose, so the portal never reads a missing finding in it as fixed.
/// </summary>
public sealed record ReportViewInput(
    string Kind,
    int? Total = null,
    int? Visible = null,
    IReadOnlyList<string>? Filters = null,
    string? SplitKey = null);

/// <summary>A package integrity digest from a lockfile. <see cref="Algorithm"/> is SHA-512, SHA-384, SHA-256 or SHA-1.</summary>
public sealed record PackageHashInput(string Algorithm, string Content);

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
    string? NoticeText = null,
    bool? IsDev = null,
    bool IsTestProject = false,
    bool Excluded = false,
    string? ExcludedBy = null,
    IReadOnlyList<PackageHashInput>? Hashes = null,
    IReadOnlyList<ScanPackageComponentInput>? Components = null,
    IReadOnlyList<string>? DependencyPath = null);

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

/// <summary>
/// One finding. <see cref="Aliases"/> are the other IDs of the same advisory, so that an approved suppression written for any of
/// them applies. <see cref="IsSuppressed"/> says what the client did; the portal decides the status from its own approved rules.
/// </summary>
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
    ReachabilityInput? Reachability = null,
    IReadOnlyList<string>? Aliases = null,
    string? Summary = null,
    decimal? CvssScore = null);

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
    string? Reason,
    DateTimeOffset? AnalyzedAt = null,
    string? SourceRevision = null);

/// <summary>
/// One verdict from the asynchronous reachability job (<c>POST /api/v1/projects/{slug}/reachability</c>). It names a finding the
/// way a scan does (<see cref="ExternalId"/> plus the package) and carries the same verdict a scan's <see cref="ReachabilityInput"/>
/// does, with <see cref="CallChain"/> as the evidence. <see cref="SourceRevision"/> is the commit the analysis ran on: the
/// verdict is kept until a scan of another commit arrives, and is refused outright if it is not the project's current baseline.
/// </summary>
public sealed record ReachabilityUploadItem(
    string ExternalId,
    string Ecosystem,
    string PackageName,
    string Version,
    string Status,
    string SourceRevision,
    string? Level = null,
    IReadOnlyList<string>? Symbols = null,
    string? Reason = null,
    IReadOnlyList<string>? CallChain = null);

/// <summary>
/// What the portal did with an upload. <see cref="Unmatched"/> verdicts named no finding of the project. <see cref="Stale"/> ones
/// were reached on a commit that is not the project's current baseline. Neither is stored; both are explained in
/// <see cref="Warnings"/>.
/// </summary>
public sealed record ReachabilityUploadResponse(
    int Received,
    int Updated,
    int Unmatched,
    int Stale,
    IReadOnlyList<string> Warnings);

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
    int ResolvedFindings,
    int UnconfirmedFindings = 0,
    int ProductionPackages = 0,
    int DevPackages = 0,
    int TestPackages = 0,
    int ExcludedPackages = 0)
{
    public static readonly ScanSummary Empty = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

/// <summary>
/// What the portal did with a scan's assessment. <see cref="Incomplete"/> scans never resolve findings: any open finding the
/// scan did not list is kept and counted in <see cref="UnconfirmedFindings"/>. <see cref="InventoryKept"/> is true when a failed
/// assessment left the previous dependency list in place.
/// </summary>
public sealed record AssessmentOutcome(
    AssessmentStatus? Status,
    string? ReportView,
    bool Incomplete,
    bool InventoryKept,
    int UnconfirmedFindings);

/// <summary>The assessment metadata stored with a scan.</summary>
public sealed record ScanAssessmentInfo(
    string? AssessmentId,
    string? SourceRevision,
    AssessmentStatus? Status,
    string? ReportView,
    int? ReportViewTotal,
    int? ReportViewVisible,
    IReadOnlyList<string> ReportViewFilters,
    string? ReportViewSplitKey,
    bool Incomplete);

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
    int LicenseTextsOmitted = 0,
    AssessmentOutcome? Assessment = null,
    IReadOnlyList<string>? Warnings = null,
    bool ProjectCreated = false,
    ComponentOutcome? Components = null);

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

public sealed record ScanImportInfo(
    string Format,
    string SpecVersion,
    string Sha256,
    string? FileName,
    string? Generator);

public sealed record SbomImportFormatInfo(
    string Format,
    string SpecVersion,
    string Sha256,
    string? FileName,
    string? Generator);

public sealed record SbomImportCounts(
    int Components,
    int Imported,
    int Direct,
    int Transitive,
    int Duplicates,
    IReadOnlyDictionary<string, int> Skipped);

public sealed record SbomImportResponse(
    Guid ScanId,
    Guid ProjectId,
    string ProjectSlug,
    bool ProjectCreated,
    string Branch,
    string CommitSha,
    DateTimeOffset ScannedAt,
    bool BaselineMoved,
    SbomImportFormatInfo Format,
    SbomImportCounts Counts,
    int ResolvedFindings,
    bool VulnerabilityMatchQueued,
    IReadOnlyList<string> Warnings);

public sealed record ScanListItem(
    Guid Id,
    Guid ProjectId,
    string Branch,
    string CommitSha,
    ScanSource Source,
    DateTimeOffset ScannedAt,
    ScanSummary Summary,
    ScanAssessmentInfo? Assessment = null,
    ScanImportInfo? Import = null);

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
    IReadOnlyList<string>? Tags = null,
    IReadOnlyList<string>? ProtectedBranches = null,
    ProjectOrigin Origin = ProjectOrigin.FirstParty,
    string? VendorName = null,
    string? VendorContactEmail = null,
    string? VendorProductVersion = null);

/// <param name="Origin">Not sent keeps the current origin and vendor data. A first-party project has no vendor data.</param>
public sealed record UpdateProjectRequest(
    string Name,
    string DefaultBranch,
    string? RepositoryUrl = null,
    Guid? GroupId = null,
    string? OwnerTeam = null,
    string? OwnerEmail = null,
    ProjectCriticalityTier CriticalityTier = ProjectCriticalityTier.Tier2,
    IReadOnlyList<string>? Tags = null,
    IReadOnlyList<string>? ProtectedBranches = null,
    bool? SlaIncludesNonProduction = null,
    ProjectOrigin? Origin = null,
    string? VendorName = null,
    string? VendorContactEmail = null,
    string? VendorProductVersion = null);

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
    ScanListItem? LatestScan,
    AssessmentStatus? AssessmentStatus = null,
    string? AssessmentReportView = null,
    bool AssessmentIncomplete = false,
    int UnconfirmedFindings = 0,
    IReadOnlyList<string>? ProtectedBranches = null,
    bool SlaIncludesNonProduction = false,
    ProjectOrigin Origin = ProjectOrigin.FirstParty,
    string? VendorName = null,
    string? VendorContactEmail = null,
    string? VendorProductVersion = null);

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
    IReadOnlyList<LicenseBreakdownItem> LicenseBreakdown,
    ProjectAssessment? Assessment = null,
    IReadOnlyList<string>? ProtectedBranches = null,
    bool SlaIncludesNonProduction = false,
    ProjectOrigin Origin = ProjectOrigin.FirstParty,
    string? VendorName = null,
    string? VendorContactEmail = null,
    string? VendorProductVersion = null);

/// <summary>Packages in a project's current dependency list by where they are used. Excluded is counted on top, not instead.</summary>
public sealed record DependencyScopeCounts(int Production, int Dev, int Test, int Excluded)
{
    public int Total => Production + Dev + Test;
}

/// <summary>
/// The assessment behind a project's current baseline (its latest default-branch scan). <see cref="Status"/> is null when the
/// CLI never reported one, which is not the same as complete. While <see cref="Incomplete"/>, findings that scan did not list are
/// held open and counted in <see cref="UnconfirmedFindings"/>.
/// </summary>
public sealed record ProjectAssessment(
    AssessmentStatus? Status,
    string? ReportView,
    bool Incomplete,
    Guid? ScanId,
    DateTimeOffset? AssessedAt,
    string? AssessmentId,
    string? SourceRevision,
    int? ReportViewTotal,
    int? ReportViewVisible,
    IReadOnlyList<string> ReportViewFilters,
    string? ReportViewSplitKey,
    int UnconfirmedFindings,
    DependencyScopeCounts Dependencies);

public sealed record PackageHealthInfo(
    IReadOnlyList<PackageHealthSignal> Signals,
    PackageRegistryStatus RegistryStatus,
    bool IsDeprecated,
    string? DeprecationMessage,
    IReadOnlyList<string>? DeprecationReasons,
    string? AlternativePackage,
    bool IsUnlisted,
    bool IsAbandoned,
    string? LatestVersion,
    DateTimeOffset? LatestPublishedAt,
    string? TyposquatOf,
    DateTimeOffset CheckedAt);

public sealed record ProjectPackageHealthSummary(
    bool Enabled,
    int Deprecated,
    int Unlisted,
    int Abandoned,
    int Typosquat,
    int AnySignal,
    int NotChecked,
    int NotOnPublicRegistry,
    DateTimeOffset? OldestCheckedAt);

/// <summary>Four scores from 0 to 100. Null means that nothing public is known. Information only.</summary>
/// <param name="ScorecardScore">OpenSSF Scorecard of the source repository, 0 to 10.</param>
/// <param name="Factors">The reasons for each score.</param>
public sealed record PackageScoreInfo(
    PackageScoreStatus Status,
    int? Overall,
    int? Security,
    int? Activity,
    int? Popularity,
    int? Quality,
    decimal? ScorecardScore,
    long? MonthlyDownloads,
    int? StarsCount,
    int? ForksCount,
    DateTimeOffset? LatestPublishedAt,
    string? SourceRepoUrl,
    IReadOnlyList<string> Sources,
    PackageScoreFactors Factors,
    DateTimeOffset CheckedAt);

public sealed record ScoredPackage(Guid PackageId, string Ecosystem, string Name, string Version, int Overall);

/// <param name="Enabled">False when an admin turned scoring off. Nothing else is set then.</param>
/// <param name="Security">The average of the packages, but never more than the security grade of the project.</param>
/// <param name="WorstPackages">The lowest overall scores of the direct production packages.</param>
public sealed record ProjectScoreSummary(
    bool Enabled,
    int? Overall,
    int? Security,
    int? Activity,
    int? Popularity,
    int? Quality,
    int ScoredPackages,
    int TotalPackages,
    DateTimeOffset? OldestCheckedAt,
    IReadOnlyList<ScoredPackage> WorstPackages);

public sealed record ProjectDependencyItem(
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    string? License,
    bool IsTransitive,
    Guid LastSeenScanId,
    int OpenVulnerabilityCount,
    FindingSeverity? MaxSeverity,
    DependencyScope Scope = DependencyScope.Production,
    bool IsExcluded = false,
    string? ExcludedBy = null,
    IReadOnlyList<PackageHash>? Hashes = null,
    PackageHealthInfo? Health = null,
    string? EffectiveLicense = null,
    string? EffectiveLicenseSource = null,
    int ComponentCount = 0,
    PackageScoreInfo? Score = null);

/// <summary>A lockfile integrity digest: <see cref="Algorithm"/> is SHA-512, SHA-384, SHA-256 or SHA-1, <see cref="Content"/> lowercase hex.</summary>
public sealed record PackageHash(string Algorithm, string Content);

public sealed record ScanDiffDelta(
    int TotalPackagesDelta,
    int DirectPackagesDelta,
    int TransitivePackagesDelta,
    int TotalFindingsDelta,
    int CriticalDelta,
    int HighDelta,
    int MediumDelta,
    int LowDelta);

/// <summary>A finding as one scan reported it. The live finding may have changed since, or may not exist (feature branches).</summary>
public sealed record ScanDiffFinding(
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    FindingType Type,
    string ExternalId,
    FindingSeverity Severity,
    string? FixedVersion,
    decimal? EpssScore,
    bool IsKev,
    bool IsSuppressed,
    FindingReachability? Reachability = null);

public enum ScanDiffFindingLists
{
    /// <summary>Both scans have a finding list.</summary>
    Compared = 0,
    /// <summary>There is no scan to compare with, so every finding of this scan is listed as introduced.</summary>
    NoBaseline = 1,
    /// <summary>No finding list is stored for this scan; nothing is listed.</summary>
    CurrentNotStored = 2,
    /// <summary>No finding list is stored for the baseline scan; nothing is listed.</summary>
    BaselineNotStored = 3
}

/// <summary>
/// <c>ResolvedFindings</c> are the baseline's findings this scan did not list. When <c>CurrentScan.Assessment.Incomplete</c> is
/// true they are not shown to be fixed.
/// </summary>
public sealed record ScanDiffResponse(
    ScanListItem CurrentScan,
    ScanListItem? BaselineScan,
    ScanDiffDelta Delta,
    ScanDiffFindingLists FindingLists,
    IReadOnlyList<ScanDiffFinding> IntroducedFindings,
    IReadOnlyList<ScanDiffFinding> ResolvedFindings);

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
    string? WorkItemUrl = null)
{
    public DateTimeOffset? SlaDueAt => Sla?.DueAt;
}

public sealed record ComponentFindingCounts(
    int Critical,
    int High,
    int Medium,
    int Low,
    int Unknown,
    int Kev,
    int License)
{
    public static readonly ComponentFindingCounts Empty = new(0, 0, 0, 0, 0, 0, 0);
}

public sealed record ProjectComponentSolutionSummary(
    string Path,
    int ComponentCount);

/// <summary>
/// Components shown together: a solution, or an npm workspace root for components in no solution. The path is empty for components
/// in neither. A component in two solutions is in both groups. <c>OpenFindingCount</c> counts a finding shared by several components
/// of the group once, unlike the sum of the components' own counts.
/// </summary>
public sealed record ProjectComponentGroupSummary(
    string Path,
    int ComponentCount,
    int OpenFindingCount);

public sealed record ProjectComponentItem(
    Guid Id,
    string Path,
    ComponentKind Kind,
    string? Ecosystem,
    string Name,
    IReadOnlyList<string> SolutionPaths,
    string? WorkspaceRoot,
    ComponentClassification Suggested,
    string? SuggestedReason,
    ComponentClassification? Override,
    string? OverrideReason,
    string? OverriddenBy,
    DateTimeOffset? OverriddenAt,
    ComponentClassification Effective,
    ComponentStatus Status,
    DateTimeOffset LastSeenAt,
    DateTimeOffset? LastBaselineScanAt,
    int PackageCount,
    ComponentFindingCounts OpenFindings);

public sealed record ProjectComponentListResponse(
    IReadOnlyList<ProjectComponentItem> Items,
    IReadOnlyList<ProjectComponentSolutionSummary> Solutions,
    IReadOnlyList<ProjectComponentGroupSummary> Groups);

public sealed record SetComponentClassificationRequest(
    IReadOnlyList<Guid> ComponentIds,
    ComponentClassification? Classification,
    string? Reason);

public sealed record FindingComponentRef(
    Guid Id,
    string Path,
    string Name,
    ComponentClassification Effective,
    bool IsDirect);

public sealed record FindingComponentDetailRef(
    Guid Id,
    string Path,
    string Name,
    ComponentClassification Effective,
    bool IsDirect,
    IReadOnlyList<string> SolutionPaths);

public sealed record PackageUsageProject(
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    string DefaultBranch,
    bool IsTransitive,
    DateTimeOffset? LastScanAt,
    ProjectOrigin Origin = ProjectOrigin.FirstParty,
    string? VendorName = null);

public sealed record PackageSearchResultItem(
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    IReadOnlyList<PackageUsageProject> Projects,
    PackageHealthInfo? Health = null,
    PackageScoreInfo? Score = null);
