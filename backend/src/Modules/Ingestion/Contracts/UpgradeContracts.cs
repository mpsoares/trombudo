using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

// ---- Dependency fragmentation ----

public sealed record FragmentedPackageItem(
    string Ecosystem,
    string Name,
    int VersionCount,
    int ProjectCount,
    string? LatestVersion,
    Guid? ActiveCampaignId,
    string? ActiveCampaignTarget);

/// <param name="Total">Fragmented packages matching the filters.</param>
/// <param name="ExtraVersions">Versions beyond the first for each matching package.</param>
public sealed record FragmentationResponse(
    int Total,
    int ExtraVersions,
    int Page,
    int PageSize,
    IReadOnlyList<FragmentedPackageItem> Items);

public sealed record PackageVersionBreakdown(
    string Ecosystem,
    string Name,
    string? LatestVersion,
    int ProjectCount,
    IReadOnlyList<PackageVersionUsage> Versions);

public sealed record PackageVersionUsage(
    string Version,
    bool IsLatest,
    int ProjectCount,
    IReadOnlyList<PackageVersionProject> Projects);

public sealed record PackageVersionProject(
    Guid ProjectId,
    string ProjectSlug,
    string? OwnerTeam,
    ProjectCriticalityTier Tier,
    bool IsTransitive);

// ---- Upgrade campaigns ----

public enum CampaignProjectStatus
{
    Done = 0,
    Behind = 1,
    Overdue = 2
}

public sealed record CreateUpgradeCampaignRequest(
    string Ecosystem,
    string PackageName,
    string TargetVersion,
    DateOnly DueDate,
    string? Notes);

public sealed record UpdateUpgradeCampaignRequest(
    string TargetVersion,
    DateOnly DueDate,
    string? Notes);

public sealed record CampaignTeamProgress(
    string Team,
    int Total,
    int Done,
    int CompletionPercent);

/// <param name="Versions">Every version of the package the project uses now, newest first.</param>
/// <param name="BehindVersions">The subset below the target, or not comparable with it.</param>
public sealed record CampaignProjectProgress(
    Guid ProjectId,
    string ProjectSlug,
    string? OwnerTeam,
    ProjectCriticalityTier Tier,
    CampaignProjectStatus Status,
    IReadOnlyList<string> Versions,
    IReadOnlyList<string> BehindVersions,
    int DirectBehind,
    int TransitiveBehind);

/// <param name="CompletionPercent">Null when no active project uses the package.</param>
public sealed record UpgradeCampaignSummary(
    Guid Id,
    string Ecosystem,
    string PackageName,
    string TargetVersion,
    DateOnly DueDate,
    string? Notes,
    UpgradeCampaignStatus Status,
    int ProjectCount,
    int DoneCount,
    int OverdueCount,
    int? CompletionPercent,
    bool IsOverdue,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? ClosedAt,
    IReadOnlyList<CampaignTeamProgress> Teams);

public sealed record UpgradeCampaignDetail(
    UpgradeCampaignSummary Campaign,
    IReadOnlyList<CampaignProjectProgress> Projects);
