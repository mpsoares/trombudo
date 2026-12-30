namespace TrombaPortal.Infrastructure.Entities;

public static class IntegrationProviders
{
    public const string None = "None";
    public const string AzureDevOps = "AzureDevOps";
    public const string GitHub = "GitHub";

    public static bool IsValid(string? value) => value is None or AzureDevOps or GitHub;
}

public static class GitHubIssueTargets
{
    public const string Source = "Source";
    public const string Central = "Central";
    public const string Disabled = "Disabled";

    public static bool IsValid(string? value) => value is Source or Central or Disabled;
}

public static class GitHubOperations
{
    public const string Issues = "Issues";
    public const string PrComments = "PrComments";

    public static bool IsValid(string? value) => value is Issues or PrComments;
}

/// <summary>The one provider this company sends tickets and pull request comments to, and its GitHub App connection.</summary>
public sealed class IntegrationProviderSettings
{
    public short Id { get; set; } = 1;
    public string Provider { get; set; } = IntegrationProviders.None;
    /// <summary>Routing revision. Only a provider change raises it; queued work from an older revision is never sent.</summary>
    public long Revision { get; set; } = 1;
    /// <summary>Raised by every change to the GitHub connection, so two Admins cannot overwrite each other.</summary>
    public long SettingsRevision { get; set; } = 1;
    /// <summary>Identifies this installation in issue markers.</summary>
    public Guid CompanyId { get; set; } = Guid.NewGuid();
    public long? CentralRepositoryId { get; set; }
    public long? CentralOwnerId { get; set; }
    public string? CentralRepositoryName { get; set; }
    /// <summary>Whether watchlist rules that create tickets may open central issues on their own. Off until an Admin allows it.</summary>
    public bool AutoCreateAdvisoryIssues { get; set; }
    public long? AppId { get; set; }
    public long? InstallationId { get; set; }
    public string? ProtectedPrivateKey { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class GitHubProjectBinding
{
    public Guid ProjectId { get; set; }
    public long Revision { get; set; } = 1;
    public long? RepositoryId { get; set; }
    /// <summary>The owner seen when an Admin bound the repository. A transfer changes it and blocks writes until it is bound again.</summary>
    public long? OwnerId { get; set; }
    public string? RepositoryName { get; set; }
    public string IssueTarget { get; set; } = GitHubIssueTargets.Source;
    public bool PostPrComments { get; set; }
    public bool AutoCreateEnabled { get; set; }
    public FindingSeverity AutoCreateMinSeverity { get; set; } = FindingSeverity.Critical;
    public bool AutoCreateOnKev { get; set; } = true;
    public decimal AutoCreateEpssThreshold { get; set; } = 0.7m;
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public Project? Project { get; set; }
}

public static class GitHubDeliveryStates
{
    /// <summary>Claimed before the POST. Without a result it may or may not have reached GitHub.</summary>
    public const string Claimed = "Claimed";
    public const string Sent = "Sent";
}

/// <summary>A claim taken before a GitHub write. It never holds the text that was sent.</summary>
public sealed class GitHubDelivery
{
    public string DeliveryKey { get; set; } = string.Empty;
    public long RepositoryId { get; set; }
    public string State { get; set; } = GitHubDeliveryStates.Claimed;
    public long? RemoteId { get; set; }
    /// <summary>The findings or advisories covered, so an unresolved claim also blocks a request for only some of them.</summary>
    public Guid[] SubjectIds { get; set; } = [];
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class GitHubPublicConsent
{
    public long RepositoryId { get; set; }
    public string Operation { get; set; } = string.Empty;
    public long OwnerId { get; set; }
    public string Actor { get; set; } = string.Empty;
    public DateTimeOffset GrantedAt { get; set; }
}
