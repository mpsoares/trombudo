using System.ComponentModel.DataAnnotations.Schema;
using System.Text.Json.Serialization;

namespace TrombaPortal.Infrastructure.Entities;

public sealed class AiReviewSettings
{
    public int Id { get; set; } = 1;
    public bool Enabled { get; set; } = false;
    public string? BaseUrl { get; set; }
    public string? ApiKeyProtected { get; set; }
    public string AuthHeaderName { get; set; } = "Authorization";
    public string? ApiVersionQuery { get; set; }
    public string? Model { get; set; }
    public string SnippetRetentionMode { get; set; } = "MetadataOnly";
    public int SnippetRetentionDays { get; set; } = 30;
    public long MonthlyTokenLimit { get; set; } = 2000000;
    public decimal? InputCostPerMillionUsd { get; set; }
    public decimal? OutputCostPerMillionUsd { get; set; }
    public int MaxDiffBytes { get; set; } = 40960;
    public int MaxFilesPerReview { get; set; } = 15;
    public int MaxOutputTokens { get; set; } = 4000;
    public bool AllowCodeContext { get; set; } = false;
    public int MaxContextBytes { get; set; } = 16384;
    public int MaxContextEntries { get; set; } = 10;
    public string OutputTokenParameter { get; set; } = "max_tokens";
    public decimal? Temperature { get; set; } = 0;
    public string? CustomOrgGuidance { get; set; }
    public int OrgGuidanceVersion { get; set; }
    public long AiFixMonthlyTokenLimit { get; set; }
    public string? AiFixModel { get; set; }
    public int AiFixMaxOutputTokens { get; set; } = 4000;
    public int AiFixMaxPatchFiles { get; set; } = 8;
    public int AiFixMaxPayloadBytes { get; set; } = 65536;
    public string UpdatedBy { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class ProjectAiReviewSettings
{
    public Guid ProjectId { get; set; }
    public bool Enabled { get; set; } = false;
    public string ScopeMode { get; set; } = "AllProdChanges";
    public bool StoreFlaggedSnippets { get; set; } = false;
    public bool IncludeCodeContext { get; set; } = false;
    public int DailyReviewLimit { get; set; } = 20;
    public long? MonthlyTokenLimit { get; set; }
    public bool PostPrComments { get; set; } = false;
    public string? AzureRepositoryProject { get; set; }
    public string? AzureRepositoryId { get; set; }
    public string MinInlineCommentSeverity { get; set; } = "High";
    public int MaxInlineComments { get; set; } = 5;
    public string UpdatedBy { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed record ReviewComponentRule(Guid ComponentId, string Path, string? ProfileId, string? Instructions);

public sealed class ProjectAiReviewGuidance
{
    public Guid ProjectId { get; set; }
    public int Version { get; set; }
    public string Status { get; set; } = "Pending";
    public string? Purpose { get; set; }
    public string? TechnologyStack { get; set; }
    public string? Architecture { get; set; }
    public string? Authentication { get; set; }
    public string? DataSensitivity { get; set; }
    public string? Exposure { get; set; }
    public string? Instructions { get; set; }
    public string? ProfileId { get; set; }
    public ReviewComponentRule[]? ComponentRules { get; set; }
    public string ProposedBy { get; set; } = "";
    public DateTimeOffset ProposedAt { get; set; }
    public string? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
}

public sealed class AiReview
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectId { get; set; }
    public string Provider { get; set; } = "Unknown";
    public string? PullRequestId { get; set; }
    public string? RepositoryId { get; set; }
    public string? RepositoryName { get; set; }
    public string PullRequestKey { get; set; } = "";
    public string SourceBranch { get; set; } = "";
    public string TargetBranch { get; set; } = "";
    public string CommitSha { get; set; } = "";
    public string DiffSha256 { get; set; } = "";
    public string CacheKey { get; set; } = "";
    public string Model { get; set; } = "";
    public string PromptVersion { get; set; } = "";
    public int? GuidanceVersion { get; set; }
    public int? OrgGuidanceVersion { get; set; }
    // Index zero is the project default. Remaining entries follow the immutable revision's rule order.
    [JsonIgnore]
    public int[]? GuidanceCounts { get; set; }
    public string Status { get; set; } = "";
    public string? SkipOrErrorReason { get; set; }
    public int FilesSubmitted { get; set; } = 0;
    public int FilesSkippedByBudget { get; set; } = 0;
    public int? FilesChanged { get; set; }
    public int? FilesUnavailable { get; set; }
    public int? FilesFiltered { get; set; }
    public int? FilesNonProduction { get; set; }
    public int? FilesOutOfScope { get; set; }
    public int? FilesEligible { get; set; }
    public int? FilesIncluded { get; set; }
    public int? AddedPackagesOmitted { get; set; }
    public int? ContextEntriesIncluded { get; set; }
    public int? ContextEntriesOmitted { get; set; }
    public int? CodeContextEntriesIncluded { get; set; }
    public int? CodeContextEntriesOmitted { get; set; }
    public int? CodeContextBytes { get; set; }

    [NotMapped]
    public int? FilesExcluded => FilesChanged - FilesEligible;

    [NotMapped]
    public int? FilesReviewed => Status switch
    {
        "Completed" or "CachedHit" => FilesIncluded,
        "Skipped" or "Failed" => 0,
        _ => null
    };

    [NotMapped]
    public string CoverageStatus => Status switch
    {
        "Queued" or "Running" => "Pending",
        "Skipped" or "Failed" => "NotReviewed",
        _ when FilesSkippedByBudget > 0 || FilesIncluded < FilesSubmitted ||
            AddedPackagesOmitted > 0 || ContextEntriesOmitted > 0 ||
            CodeContextEntriesOmitted > 0 => "Partial",
        _ when FilesEligible == null || FilesReviewed == null => "Unknown",
        _ when FilesExcluded > 0 => "Scoped",
        _ => "Complete"
    };
    public int DiffBytes { get; set; } = 0;
    public int InputTokens { get; set; } = 0;
    public int OutputTokens { get; set; } = 0;
    public decimal? EstimatedCostUsd { get; set; }
    public long? DurationMs { get; set; }
    public int FindingsCount { get; set; } = 0;
    public int HighOrCriticalCount { get; set; } = 0;
    public DateTimeOffset RequestedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }

    [NotMapped]
    public string PrCommentStatus { get; set; } = "NotRequested";

    /// <summary>Why the comments were skipped or failed.</summary>
    [NotMapped]
    public string? PrCommentReason { get; set; }
}

public sealed class AiReviewFinding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid FirstReviewId { get; set; }
    public Guid LastReviewId { get; set; }
    public string PullRequestKey { get; set; } = "";
    public Guid ProjectId { get; set; }
    public string Category { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Confidence { get; set; } = "";
    public string? CweId { get; set; }
    public string? RelatedAdvisoryId { get; set; }
    public string? RelatedPackage { get; set; }
    public string FilePath { get; set; } = "";
    public int StartLine { get; set; }
    public int EndLine { get; set; }
    public string Title { get; set; } = "";
    public string? Explanation { get; set; }
    public string? SuggestedFix { get; set; }
    public string? FlaggedSnippet { get; set; }
    public DateTimeOffset? ContentExpiresAt { get; set; }
    public string TriageStatus { get; set; } = "Open";
    public string ValidationOutcome { get; set; } = "Unknown";
    public string? TriageNote { get; set; }
    public string? TriagedBy { get; set; }
    public DateTimeOffset? TriagedAt { get; set; }
    public string? WorkItemId { get; set; }
    public string? WorkItemUrl { get; set; }
    public string? WorkItemProvider { get; set; }
    public long? WorkItemRepositoryId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public sealed class AiReviewFindingSighting
{
    public Guid ReviewId { get; set; }
    public Guid FindingId { get; set; }
    public string Severity { get; set; } = "";
    public string Confidence { get; set; } = "";
    public int StartLine { get; set; }
    public int EndLine { get; set; }
}

public sealed class AiUsageLog
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid? ProjectId { get; set; }
    public Guid? ReviewId { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
    public string Model { get; set; } = "";
    public int InputTokens { get; set; } = 0;
    public int OutputTokens { get; set; } = 0;
    public decimal? EstimatedCostUsd { get; set; }
    public bool WasCacheHit { get; set; } = false;
    public string Outcome { get; set; } = "";
}

/// <summary>Metadata-only usage ledger for developer Portal AI Fix requests. Never stores code, diagnostics, prompts or patches.</summary>
public sealed class AiFixUsageLog
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public Guid? ProjectId { get; set; }
    public string Scope { get; set; } = "";
    public string Model { get; set; } = "";
    public int InputTokens { get; set; }
    public int OutputTokens { get; set; }
    public decimal? EstimatedCostUsd { get; set; }
    public string Outcome { get; set; } = "";
    public string? Reason { get; set; }
    public long? DurationMs { get; set; }
    public DateTimeOffset OccurredAtUtc { get; set; }
}

public sealed class AiBenchmarkSet
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string NameKey { get; set; } = "";
    public int Version { get; set; }
    public string? Description { get; set; }
    public string Status { get; set; } = "Pending";
    public string CasesJson { get; set; } = "[]";
    public string CasesSha256 { get; set; } = "";
    public string ProposedBy { get; set; } = "";
    public DateTimeOffset ProposedAt { get; set; }
    public string? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
}

public sealed class AiBenchmarkRun
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid BenchmarkSetId { get; set; }
    public string SetName { get; set; } = "";
    public int SetVersion { get; set; }
    public string CasesSha256 { get; set; } = "";
    public string PromptVersion { get; set; } = "";
    public string Status { get; set; } = "Queued";
    public string ModelsJson { get; set; } = "[]";
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }
    public string? ErrorMessage { get; set; }
}

public sealed class AiBenchmarkResult
{
    public string? PredictionsJson { get; set; }
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid RunId { get; set; }
    public string Model { get; set; } = "";
    public string CaseId { get; set; } = "";
    public string Outcome { get; set; } = "Succeeded";
    public string? ErrorReason { get; set; }
    public int ExpectedCount { get; set; }
    public int PredictedCount { get; set; }
    public int TruePositives { get; set; }
    public int FalsePositives { get; set; }
    public int FalseNegatives { get; set; }
    public long LatencyMs { get; set; }
    public int InputTokens { get; set; }
    public int OutputTokens { get; set; }
    public decimal? EstimatedCostUsd { get; set; }
}
