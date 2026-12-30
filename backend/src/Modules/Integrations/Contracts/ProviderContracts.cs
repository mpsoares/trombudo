using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

/// <summary>The one provider that receives tickets and pull request comments. <c>Revision</c> changes with every switch.</summary>
public sealed record IntegrationProviderResponse(string Provider, long Revision, bool GitHubConnected, bool AzureDevOpsConfigured, string UpdatedBy, DateTimeOffset UpdatedAt);

public sealed record ProviderSwitchPreviewRequest(string Provider);

/// <summary>What a switch would do. <c>BlockedReason</c> is null when it can go ahead now.</summary>
public sealed record ProviderSwitchPreview(
    string CurrentProvider,
    string Provider,
    long Revision,
    int Projects,
    IReadOnlyList<ProjectWithoutDestination> ProjectsWithoutDestination,
    int PendingDeliveries,
    int UnresolvedDeliveries,
    int ExistingTickets,
    string? BlockedReason);

public sealed record ProjectWithoutDestination(Guid ProjectId, string Name, string Reason);

/// <summary><c>Revision</c> and <c>Provider</c> are those of the preview that the Admin confirmed.</summary>
public sealed record UpdateIntegrationProviderRequest(string Provider, long Revision, bool Confirmed);

public sealed record GitHubDestination(long? RepositoryId, string? Repository, string? BlockedReason);

/// <summary>The private key is never returned. <c>UnresolvedDeliveries</c> are writes whose result nobody knows.</summary>
public sealed record GitHubSettingsResponse(
    long Revision,
    long? AppId,
    long? InstallationId,
    bool HasPrivateKey,
    bool Connected,
    GitHubDestination Central,
    bool PublicCentralIssuesAllowed,
    bool AutoCreateAdvisoryIssues,
    IReadOnlyList<GitHubProjectSummary> Projects,
    IReadOnlyList<UnresolvedGitHubDelivery> UnresolvedDeliveries,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public sealed record GitHubProjectSummary(
    Guid ProjectId, string Name, string? Repository, string IssueTarget, GitHubDestination Issues, bool PostPrComments, bool AutoCreateEnabled);

public sealed record UnresolvedGitHubDelivery(string DeliveryKey, string Operation, long RepositoryId, string? Repository, DateTimeOffset UpdatedAt);

/// <summary>
/// Replaces the connection. Without <c>PrivateKey</c> the saved one stays. <c>RemoveCredentials</c> forgets the app, installation and key.
/// </summary>
public sealed record UpdateGitHubSettingsRequest(
    long Revision,
    long? AppId = null,
    long? InstallationId = null,
    string? PrivateKey = null,
    bool RemoveCredentials = false,
    long? CentralRepositoryId = null,
    bool AllowPublicCentralIssues = false,
    bool AutoCreateAdvisoryIssues = false);

/// <summary>What the app may do according to GitHub. No write was tried, so <c>WriteAccessVerified</c> is always false.</summary>
public sealed record GitHubConnectionTest(
    string App,
    string Account,
    bool Suspended,
    bool CanReadMetadata,
    bool CanWriteIssues,
    bool CanWritePullRequests,
    bool WriteAccessVerified,
    IReadOnlyList<GitHubRepositoryOption> Repositories,
    bool RepositoriesComplete);

/// <summary><c>BlockedReason</c> says why the repository cannot be used at all.</summary>
public sealed record GitHubRepositoryOption(long Id, string Name, string Visibility, bool HasIssues, string? BlockedReason);

/// <summary><c>Revision</c> is 0 for a project without saved settings.</summary>
public sealed record GitHubProjectResponse(
    Guid ProjectId,
    long Revision,
    GitHubDestination Source,
    string IssueTarget,
    GitHubDestination Issues,
    bool PostPrComments,
    bool AutoCreateEnabled,
    FindingSeverity AutoCreateMinSeverity,
    bool AutoCreateOnKev,
    decimal AutoCreateEpssThreshold,
    bool PublicIssuesAllowed,
    bool PublicPrCommentsAllowed,
    string? UpdatedBy,
    DateTimeOffset? UpdatedAt);

/// <summary>The two public switches apply to the source repository, and so to every project that uses it.</summary>
public sealed record UpdateGitHubProjectRequest(
    long Revision,
    long? RepositoryId = null,
    string IssueTarget = GitHubIssueTargets.Source,
    bool PostPrComments = false,
    bool AutoCreateEnabled = false,
    FindingSeverity AutoCreateMinSeverity = FindingSeverity.Critical,
    bool AutoCreateOnKev = true,
    decimal AutoCreateEpssThreshold = 0.7m,
    bool AllowPublicIssues = false,
    bool AllowPublicPrComments = false);

public sealed record ReleaseGitHubDeliveryRequest(string DeliveryKey);
