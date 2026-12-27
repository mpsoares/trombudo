using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Contracts;

public sealed record WatchlistRuleSyncStateResponse(
    WatchlistSource Source,
    DateTimeOffset? LastSucceededAt,
    string? LastError,
    DateTimeOffset? LastErrorAt);

public sealed record WatchlistRuleResponse(
    Guid Id,
    string Keyword,
    FindingSeverity MinSeverity,
    bool RequireKev,
    bool CreateWorkItem,
    string? TargetAreaPath,
    string? TargetTags,
    bool IsEnabled,
    DateTimeOffset StartedAt,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    string UpdatedBy,
    DateTimeOffset UpdatedAt,
    int AdvisoryCount,
    IReadOnlyList<WatchlistRuleSyncStateResponse> SyncStates);

public sealed record CreateWatchlistRuleRequest(
    string Keyword,
    FindingSeverity MinSeverity = FindingSeverity.High,
    bool RequireKev = false,
    bool CreateWorkItem = false,
    string? TargetAreaPath = null,
    string? TargetTags = null,
    bool IsEnabled = true);

public sealed record UpdateWatchlistRuleRequest(
    FindingSeverity MinSeverity,
    bool RequireKev,
    bool CreateWorkItem,
    string? TargetAreaPath,
    string? TargetTags,
    bool IsEnabled);

public sealed record SystemAdvisoryLink(string Source, string Url);

public sealed record SystemAdvisoryResponse(
    Guid Id,
    string ExternalId,
    IReadOnlyList<string> Aliases,
    string Title,
    string? Summary,
    string? Vendor,
    string? Product,
    FindingSeverity Severity,
    decimal? CvssScore,
    bool IsKev,
    DateTimeOffset? ExploitedSince,
    IReadOnlyList<string> Sources,
    DateTimeOffset? PublishedAt,
    SystemAdvisoryStatus Status,
    string? Notes,
    string? WorkItemId,
    string? WorkItemUrl,
    Guid? MatchedRuleId,
    string MatchedKeyword,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    string UpdatedBy,
    DateTimeOffset UpdatedAt,
    IReadOnlyList<SystemAdvisoryLink> Links);

public sealed record SystemAdvisoryPageResponse(
    IReadOnlyList<SystemAdvisoryResponse> Items,
    int Page,
    int PageSize,
    int TotalCount);

public sealed record UpdateSystemAdvisoryRequest(
    SystemAdvisoryStatus? Status = null,
    string? Notes = null);
