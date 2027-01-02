namespace TrombaPortal.Infrastructure.Entities;

public sealed class LicensePolicy
{
    public Guid Id { get; set; }
    public string SpdxId { get; set; } = string.Empty;
    public Guid? ProjectId { get; set; }
    public LicenseDecision Decision { get; set; }
    public string? Reason { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public Project? Project { get; set; }
}

public sealed class Suppression
{
    public Guid Id { get; set; }
    public Guid? ProjectId { get; set; }
    public SuppressionTargetType TargetType { get; set; }
    public string TargetValue { get; set; } = string.Empty;
    public SuppressionReasonType ReasonType { get; set; }
    public string Justification { get; set; } = string.Empty;
    public SuppressionStatus Status { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public string RequestedBy { get; set; } = string.Empty;
    /// <summary>The account that asked in the portal. Null for a rule file, whose name for the requester is only a claim.</summary>
    public Guid? RequestedByUserId { get; set; }
    /// <summary>The e-mail to the reviewers that covers this request. Null while none was queued.</summary>
    public Guid? ReviewMailId { get; set; }
    /// <summary>The e-mail to the requester that covers the decision on this request. Null while none was queued.</summary>
    public Guid? DecisionMailId { get; set; }
    /// <summary>
    /// The branch whose rule file asked for this, empty when it was not recorded. Its <see cref="RequestedBy"/> is then only what the
    /// file says. Null when a signed-in user asked in the portal.
    /// </summary>
    public string? RequestedFromBranch { get; set; }
    /// <summary>Who asked, for text a person reads. Says so when the name is not verified.</summary>
    public string Requester => RequestedFromBranch switch
    {
        null => RequestedBy,
        "" => $"{RequestedBy} (unverified, from a rule file)",
        var branch => $"{RequestedBy} (unverified, from branch {branch})"
    };
    public string? ReviewedBy { get; set; }
    public DateTimeOffset? ReviewedAt { get; set; }
    public string? ReviewComment { get; set; }

    public Project? Project { get; set; }
}

public sealed class AuditLog
{
    public Guid Id { get; set; }
    public string Actor { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string EntityType { get; set; } = string.Empty;
    public string EntityId { get; set; } = string.Empty;
    public string DetailsJson { get; set; } = "{}";
    public DateTimeOffset Timestamp { get; set; }
}

public enum ApiKeyScope
{
    /// <summary>Everything a pipeline may do.</summary>
    Full,
    /// <summary>Only to send SBOMs to its one vendor project. It reads nothing.</summary>
    VendorIngest
}

public sealed class ApiKey
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string KeyPrefix { get; set; } = string.Empty;
    public string KeyHash { get; set; } = string.Empty;
    public ApiKeyScope Scope { get; set; }
    public Guid? ProjectId { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }

    public Project? Project { get; set; }
}
