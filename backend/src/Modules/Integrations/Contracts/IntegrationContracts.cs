using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

public sealed record TeamsIntegrationResponse(
    Guid Id,
    Guid? ProjectId,
    string? ProjectSlug,
    bool Enabled,
    string WebhookUrl,
    FindingSeverity MinimumSeverity,
    decimal EpssThreshold,
    bool NotifyOnSuppressionRequested,
    bool NotifyOnSuppressionExpiringSoon,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public sealed record UpsertTeamsIntegrationRequest(
    Guid? ProjectId,
    bool Enabled,
    string WebhookUrl,
    FindingSeverity MinimumSeverity = FindingSeverity.High,
    decimal EpssThreshold = 0.5m,
    bool NotifyOnSuppressionRequested = true,
    bool NotifyOnSuppressionExpiringSoon = true);

public sealed record TestTeamsWebhookRequest(
    Guid? ProjectId,
    string? WebhookUrl = null);

public sealed record TestTeamsWebhookResponse(
    bool Delivered,
    string Message);

public sealed record AzureDevOpsIntegrationResponse(
    Guid Id,
    Guid? ProjectId,
    string? ProjectSlug,
    bool Enabled,
    string OrganizationUrl,
    string AzureProject,
    string WorkItemType,
    string? AreaPath,
    string? IterationPath,
    bool HasPersonalAccessToken,
    bool AutoCreateEnabled,
    FindingSeverity AutoCreateMinSeverity,
    bool AutoCreateOnKev,
    decimal AutoCreateEpssThreshold,
    string UpdatedBy,
    DateTimeOffset UpdatedAt,
    bool HasPrCommentPat = false);

public sealed record UpsertAzureDevOpsIntegrationRequest(
    Guid? ProjectId,
    bool Enabled,
    string OrganizationUrl,
    string AzureProject,
    string WorkItemType = "Bug",
    string? AreaPath = null,
    string? IterationPath = null,
    string? PersonalAccessToken = null,
    bool AutoCreateEnabled = false,
    FindingSeverity AutoCreateMinSeverity = FindingSeverity.Critical,
    bool AutoCreateOnKev = true,
    decimal AutoCreateEpssThreshold = 0.7m,
    string? PrCommentPersonalAccessToken = null,
    bool ClearPrCommentPersonalAccessToken = false);

public sealed record CreateWorkItemResponse(
    Guid FindingId,
    string WorkItemId,
    string? WorkItemUrl,
    bool AlreadyExisted,
    string? WorkItemProvider = null);

public sealed record CreateAdvisoryWorkItemResponse(
    Guid AdvisoryId,
    string WorkItemId,
    string? WorkItemUrl,
    bool AlreadyExisted,
    string? WorkItemProvider = null);

public sealed record WorkItemPreviewRequest(IReadOnlyList<Guid> FindingIds);

/// <summary>The findings of one project that share a new work item. Findings that already have one are left out.</summary>
public sealed record CreateSharedWorkItemRequest(IReadOnlyList<Guid> FindingIds);

/// <summary><c>FindingIds</c> are the findings that were linked to the new work item.</summary>
public sealed record CreateSharedWorkItemResponse(string WorkItemId, string WorkItemUrl, IReadOnlyList<Guid> FindingIds,
    string? WorkItemProvider = null);

/// <summary>One new work item: all <c>FindingIds</c>, which belong to one project, would share it.</summary>
/// <remarks>The Azure DevOps fields are null for GitHub, and <c>Repository</c> (owner/name) is null for Azure DevOps.</remarks>
public sealed record WorkItemDestination(
    string? OrganizationUrl,
    string? AzureProject,
    string? WorkItemType,
    string? AreaPath,
    string? IterationPath,
    string ProjectName,
    IReadOnlyList<Guid> FindingIds,
    string Provider,
    string? Repository = null);

/// <summary>Why the findings of a project cannot get a work item now.</summary>
public sealed record WorkItemBlockedProject(string ProjectName, string Reason);

/// <summary>
/// What creating work items for a set of findings would do. Findings that no longer exist are left out.
/// <c>ProjectsWithoutDestination</c> have nowhere to go, so their findings would fail. <c>Blocked</c> says why.
/// </summary>
public sealed record WorkItemPreviewResponse(
    IReadOnlyList<WorkItemDestination> Destinations,
    IReadOnlyList<string> ProjectsWithoutDestination,
    int WithoutDestinationCount,
    int AlreadyLinkedCount,
    string Provider,
    IReadOnlyList<WorkItemBlockedProject> Blocked);

/// <summary>
/// Azure DevOps addresses that a work item number is appended to. <c>Projects</c> holds only projects with an entry of
/// their own; the others use <c>Default</c>, which is null when there is no global entry.
/// </summary>
/// <remarks>
/// The remaining fields say where new tickets go now: by project, or <c>DefaultDestination</c> for a project without an entry.
/// Company watchlist advisories use <c>AdvisoryDestination</c>.
/// </remarks>
public sealed record WorkItemLinkBases(string? Default, IReadOnlyDictionary<Guid, string> Projects)
{
    public string Provider { get; init; } = "None";
    public WorkItemDestinationSummary DefaultDestination { get; init; } = new(null, null);
    public WorkItemDestinationSummary AdvisoryDestination { get; init; } = new(null, null);
    public IReadOnlyDictionary<Guid, WorkItemDestinationSummary> ProjectDestinations { get; init; } = new Dictionary<Guid, WorkItemDestinationSummary>();
}

/// <summary>The name of an Azure DevOps project or a GitHub repository, or the reason why no ticket can be created.</summary>
public sealed record WorkItemDestinationSummary(string? Name, string? BlockedReason);

public sealed record DeadLetterPage(DeadLetter[] Items, int Page, int PageSize, int Total);

public sealed record DeadLetter(Guid Id, string EventType, Guid? ProjectId, string Destination,
    DateTimeOffset CreatedAt, int AttemptCount, string? LastError, string Status, int MaxAttempts, string IdempotencyKey, DateTimeOffset NextAttemptAt);

public sealed record OutboxDispatchResponse(
    int Claimed,
    int Dispatched,
    int Failed);

public sealed record ExecutiveDigestSettingsResponse(
    bool Enabled,
    DayOfWeek DayOfWeek,
    int HourUtc,
    int StaleDaysThreshold,
    DateTimeOffset? LastSentAt,
    string? UpdatedBy,
    DateTimeOffset? UpdatedAt);

public sealed record UpdateExecutiveDigestSettingsRequest(
    bool Enabled,
    DayOfWeek DayOfWeek = DayOfWeek.Monday,
    int HourUtc = 8,
    int StaleDaysThreshold = 14);

public sealed record ExecutiveDigestSnapshot(
    DateTimeOffset GeneratedAt,
    int? HealthScore,
    string? HealthGrade,
    int ActiveProjectsCount,
    int OpenTotal,
    int OpenCritical,
    int OpenHigh,
    int KevOpenCount,
    int OverdueSlaCount,
    int ResolvedLast7Days,
    int PendingSuppressionsCount,
    int ExpiringSuppressionsCount,
    int StaleProjectsCount,
    string? TopQuickWin);

public sealed record SendExecutiveDigestResponse(
    Guid OutboxMessageId,
    bool Dispatched,
    string Message,
    ExecutiveDigestSnapshot Snapshot);

/// <summary>The outbox event types that people are told about.</summary>
public enum NotificationKind
{
    SlaAtRisk,
    SlaBreached,
    NewCriticalFinding,
    EpssSpike,
    KnownExploited,
    SuppressionRequested,
    SuppressionExpiringSoon,
    WeeklyExecutiveDigest,
    CraDeadlineNear,
    CraDeadlinePassed,
    SystemAdvisoryMatched,
    NewAdvisoryAlert
}

/// <summary>
/// Events of one kind, project and UTC day. <c>Subject</c> is the advisory or suppression target, and is only set when
/// <c>Count</c> is 1. <c>FindingId</c> likewise, for a finding.
/// The first check for exploited vulnerabilities is one entry for all projects, without either.
/// A deadline names its case by number in <c>Subject</c>, and nothing else about it.
/// </summary>
public sealed record NotificationItem(
    string Id,
    NotificationKind Kind,
    DateTimeOffset OccurredAt,
    Guid? ProjectId,
    string? ProjectName,
    int Count,
    Guid? FindingId,
    string? Subject,
    ExecutiveDigestSnapshot? Digest,
    Guid? CaseId = null,
    ProjectOrigin? ProjectOrigin = null,
    string? VendorName = null);

public sealed record AdvisoryFeedStatus(bool HasSavedToken, bool HasEnvironmentToken, bool HasSavedNvdKey, bool HasEnvironmentNvdKey);
public sealed record UpdateAdvisoryFeed(string? GitHubToken = null, bool ClearSavedToken = false);
public sealed record UpdateNvdApiKey(string? ApiKey = null, bool ClearSavedKey = false);
public sealed record AdvisoryDetails(
    string ExternalId, string? Summary, string? Description, decimal? CvssScore, string? CvssVector,
    string[] Cwes, string[] Aliases, DateTimeOffset? PublishedAt, DateTimeOffset? ModifiedAt,
    string[] References, string[] Sources, string[] UnavailableSources);
