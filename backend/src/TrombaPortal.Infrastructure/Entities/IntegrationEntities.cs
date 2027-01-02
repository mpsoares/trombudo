namespace TrombaPortal.Infrastructure.Entities;

public static class DomainEventTypes
{
    public const string IncidentTicket = "IncidentTicket";
    public const string IncidentAlert = "IncidentAlert";
    public const string NewCriticalFinding = "NewCriticalFinding";
    /// <summary>A vulnerability in a stored inventory that meets the limit in <see cref="AdvisoryAlertSettings"/>. Portal only.</summary>
    public const string NewAdvisoryAlert = "NewAdvisoryAlert";
    public const string EpssSpike = "EpssSpike";
    public const string KnownExploited = "KnownExploited";
    public const string EmailReminder = "EmailReminder";
    /// <summary>An e-mail to the owner of an account, about its password.</summary>
    public const string AccountEmail = "AccountEmail";
    /// <summary>An e-mail to a user about work or a result in the portal. Each user can switch these off.</summary>
    public const string UserEmail = "UserEmail";
    public const string CraDeadline = "CraDeadline";
    public const string SuppressionRequested = "SuppressionRequested";
    public const string SuppressionExpiringSoon = "SuppressionExpiringSoon";
    public const string WeeklyExecutiveDigest = "WeeklyExecutiveDigest";
    public const string SlaAtRisk = "SlaAtRisk";
    public const string SlaBreached = "SlaBreached";
    public const string SystemAdvisoryMatched = "SystemAdvisoryMatched";
    public const string AiPrReviewCompleted = "AiPrReviewCompleted";
    public const string AiReviewFindingTicket = "AiReviewFindingTicket";
}

public sealed class OutboxMessage
{
    public Guid Id { get; set; }
    public string EventType { get; set; } = string.Empty;
    public Guid? ProjectId { get; set; }
    public string? DeduplicationKey { get; set; }
    public string PayloadJson { get; set; } = "{}";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ProcessedAt { get; set; }
    public int AttemptCount { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public string? LastError { get; set; }
    /// <summary>W3C traceparent captured from the originating request/span when this outbox row was enqueued.</summary>
    public string? TraceParent { get; set; }

    public Project? Project { get; set; }
}

public sealed class ProjectTeamsIntegration
{
    public Guid Id { get; set; }
    public Guid? ProjectId { get; set; }
    public bool Enabled { get; set; }
    public string WebhookUrl { get; set; } = string.Empty;
    public FindingSeverity MinimumSeverity { get; set; } = FindingSeverity.High;
    public decimal EpssThreshold { get; set; } = 0.5m;
    public bool NotifyOnSuppressionRequested { get; set; } = true;
    public bool NotifyOnSuppressionExpiringSoon { get; set; } = true;
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public Project? Project { get; set; }
}

public sealed class ProjectAzureDevOpsIntegration
{
    public Guid Id { get; set; }
    public Guid? ProjectId { get; set; }
    public bool Enabled { get; set; }
    public string OrganizationUrl { get; set; } = string.Empty;
    public string AzureProject { get; set; } = string.Empty;
    public string WorkItemType { get; set; } = "Bug";
    public string? AreaPath { get; set; }
    public string? IterationPath { get; set; }
    public string? PersonalAccessToken { get; set; }
    public string? PrCommentPersonalAccessToken { get; set; }
    public bool AutoCreateEnabled { get; set; }
    public FindingSeverity AutoCreateMinSeverity { get; set; } = FindingSeverity.Critical;
    public bool AutoCreateOnKev { get; set; } = true;
    public decimal AutoCreateEpssThreshold { get; set; } = 0.7m;
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public Project? Project { get; set; }
}

public sealed class ExecutiveDigestSettings
{
    public Guid Id { get; set; }
    public bool Enabled { get; set; }
    public DayOfWeek DayOfWeek { get; set; } = DayOfWeek.Monday;
    public int HourUtc { get; set; } = 8;
    public int StaleDaysThreshold { get; set; } = 14;
    public DateTimeOffset? LastSentAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class AdvisoryFeedSettings
{
    public int Id { get; set; }
    public string? ProtectedGitHubToken { get; set; }
    public string? ProtectedNvdApiKey { get; set; }
}
