namespace TrombaPortal.Infrastructure.Entities;

public static class ReportArtifactStatuses
{
    public const string Pending = "Pending";
    public const string Running = "Running";
    public const string Completed = "Completed";
    public const string Failed = "Failed";
    public const string Expired = "Expired";
}

public sealed class ReportArtifact
{
    public Guid Id { get; set; }
    public string ReportType { get; set; } = string.Empty;
    public string Format { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public Guid? ProjectId { get; set; }
    public string ScopeJson { get; set; } = "{}";
    public string? SourceRevision { get; set; }
    public string? AssessmentId { get; set; }
    public string Status { get; set; } = ReportArtifactStatuses.Pending;
    public string? StoragePath { get; set; }
    public string? ContentType { get; set; }
    public string? FileName { get; set; }
    public long? FileSizeBytes { get; set; }
    public string? ErrorMessage { get; set; }
    public Guid? RequestedByUserId { get; set; }
    public string RequestedBy { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    /// <summary>The e-mail to the requester that covers this report's result. Null while none was queued.</summary>
    public Guid? MailId { get; set; }
}

public sealed class ReportSettings
{
    public Guid Id { get; set; }
    public int RetentionDays { get; set; } = 30;
    public string? UpdatedBy { get; set; }
    public DateTimeOffset? UpdatedAtUtc { get; set; }
}
