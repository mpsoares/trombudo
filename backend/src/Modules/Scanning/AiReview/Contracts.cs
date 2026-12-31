using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record ReviewPackage(string Ecosystem, string Name, string Version);
public sealed record VulnerablePackage(string Ecosystem, string Name);
public sealed record ReviewOverride(string Path, string Classification);
public sealed record ReviewConfig(bool Enabled, string ScopeMode, int MaxDiffBytes, int MaxFilesPerReview,
    ReviewOverride[] ComponentOverrides, VulnerablePackage[] VulnerablePackages, bool SupportsReviewCoverage = true,
    bool CodeContextEnabled = false, int MaxContextBytes = 16384, int MaxContextEntries = 10);

public sealed record ReviewCoverageInput(int? FilesChanged, int? FilesUnavailable, int? FilesFiltered,
    int? FilesNonProduction, int? FilesOutOfScope, int? FilesEligible, int? AddedPackagesOmitted,
    int? CodeContextOmitted = null)
{
    public bool IsValid(int submitted, int skipped) =>
        FilesChanged is >= 0 && FilesUnavailable is >= 0 && FilesFiltered is >= 0 && FilesNonProduction is >= 0 &&
        FilesOutOfScope is >= 0 && FilesEligible is >= 0 && AddedPackagesOmitted is >= 0 &&
        CodeContextOmitted is null or >= 0 &&
        FilesEligible == (long)submitted + skipped &&
        FilesChanged == (long)FilesEligible + FilesUnavailable + FilesFiltered + FilesNonProduction + FilesOutOfScope;
}

public sealed record ReviewCodeContext(string Path, string Kind, int StartLine, int EndLine, string Content, string? Symbol = null);
public sealed record ReviewFile(string Path, string PriorityBucket, string DiffHunks, string? ComponentKind = null);
public sealed record SubmitPrReviewRequest(string Provider, string SourceBranch, string TargetBranch, string CommitSha,
    ReviewFile[] Files, string? PullRequestId = null, string? RepositoryId = null, string? RepositoryName = null,
    int FilesSkippedByBudget = 0, ReviewPackage[]? AddedPackages = null, ReviewCoverageInput? Coverage = null,
    ReviewCodeContext[]? CodeContext = null);
public sealed record SubmitPrReviewResponse(Guid ReviewId, string Status, string ReviewUrl, string[] Warnings, int? FindingsCount = null);
public sealed record ReviewPage(int Page, int PageSize, int Total, AiReview[] Items);
public sealed record ReviewDetail(AiReview Review, ReviewFindingResponse[] Findings);
public sealed record ReviewFindingResponse(AiReviewFinding Finding, bool HasContent, bool InLatestReview, string WorkItemStatus = "None");
public sealed record TriageAiReviewFindingRequest(string TriageStatus, string? TriageNote = null, string? ValidationOutcome = null);
public sealed record QueueAiReviewWorkItemResponse(Guid FindingId, Guid OutboxMessageId, string Status);

public sealed record AiReviewFindingQueueItem(
    Guid Id,
    Guid ProjectId,
    string ProjectName,
    string ProjectSlug,
    Guid FirstReviewId,
    Guid LastReviewId,
    string PullRequestKey,
    string? PullRequestId,
    string SourceBranch,
    string Model,
    string Category,
    string Severity,
    string Confidence,
    string? CweId,
    string? RelatedAdvisoryId,
    string? RelatedPackage,
    string FilePath,
    int StartLine,
    int EndLine,
    string Title,
    string TriageStatus,
    string ValidationOutcome,
    string? TriageNote,
    string? TriagedBy,
    DateTimeOffset? TriagedAt,
    string? WorkItemId,
    string? WorkItemUrl,
    string? WorkItemProvider,
    string WorkItemStatus,
    DateTimeOffset CreatedAt,
    int SightingsCount,
    bool InLatestReview,
    bool HasContent,
    string? Explanation,
    string? SuggestedFix,
    string? FlaggedSnippet,
    DateTimeOffset? ContentExpiresAt);

public sealed record AiReviewPrecisionProjectBucket(
    Guid ProjectId,
    string ProjectName,
    string ProjectSlug,
    int Confirmed,
    int FalsePositive,
    double? PrecisionRate);

public sealed record AiReviewPrecisionModelBucket(
    string Model,
    int Confirmed,
    int FalsePositive,
    double? PrecisionRate);

public sealed record AiReviewFalsePositivePattern(
    Guid ProjectId, string ProjectName, string Category, string Identifier, int Findings, int PullRequests);

public sealed record AiReviewPrecisionSummary(
    int WindowDays,
    int ReviewsCount,
    int TotalFindings,
    int OpenCount,
    int ConfirmedCount,
    int FalsePositiveCount,
    int UnknownCount,
    int RiskAcceptedCount,
    int FixedCount,
    double? PrecisionRate,
    AiReviewPrecisionProjectBucket[] ByProject,
    AiReviewPrecisionModelBucket[] ByModel,
    AiReviewFalsePositivePattern[] FalsePositivePatterns);

public sealed record AiReviewFindingsQueueResponse(
    int Page,
    int PageSize,
    int Total,
    AiReviewFindingQueueItem[] Items,
    AiReviewPrecisionSummary Precision);
public sealed record PurgeResponse(int Purged);
public sealed record ConnectionResult(bool Ok, long LatencyMs, string? Model, string? Error);
public sealed record ConnectionRequest(string? BaseUrl = null, string? Model = null, string? ApiKey = null,
    string? AuthHeaderName = null, string? ApiVersionQuery = null, string? OutputTokenParameter = null, decimal? Temperature = null);

public sealed record UpdateAiReviewSettings(
    bool Enabled = false,
    string? BaseUrl = null,
    string AuthHeaderName = "Authorization",
    string? ApiVersionQuery = null,
    string? Model = null,
    string SnippetRetentionMode = "MetadataOnly",
    int SnippetRetentionDays = 30,
    long MonthlyTokenLimit = 2000000,
    decimal? InputCostPerMillionUsd = null,
    decimal? OutputCostPerMillionUsd = null,
    int MaxDiffBytes = 40960,
    int MaxFilesPerReview = 15,
    int MaxOutputTokens = 4000,
    string OutputTokenParameter = "max_tokens",
    decimal? Temperature = 0,
    string? CustomOrgGuidance = null,
    string? ApiKey = null,
    bool ClearApiKey = false,
    bool AllowCodeContext = false,
    int MaxContextBytes = 16384,
    int MaxContextEntries = 10,
    long? AiFixMonthlyTokenLimit = null,
    string? AiFixModel = null,
    int? AiFixMaxOutputTokens = null,
    int? AiFixMaxPatchFiles = null,
    int? AiFixMaxPayloadBytes = null);

public sealed record AiReviewSettingsResponse(
    bool Enabled,
    string? BaseUrl,
    string AuthHeaderName,
    string? ApiVersionQuery,
    string? Model,
    string SnippetRetentionMode,
    int SnippetRetentionDays,
    long MonthlyTokenLimit,
    decimal? InputCostPerMillionUsd,
    decimal? OutputCostPerMillionUsd,
    int MaxDiffBytes,
    int MaxFilesPerReview,
    int MaxOutputTokens,
    string OutputTokenParameter,
    decimal? Temperature,
    string? CustomOrgGuidance,
    bool HasApiKey,
    bool AllowCodeContext,
    int MaxContextBytes,
    int MaxContextEntries,
    long AiFixMonthlyTokenLimit = 0,
    string? AiFixModel = null,
    int AiFixMaxOutputTokens = 4000,
    int AiFixMaxPatchFiles = 8,
    int AiFixMaxPayloadBytes = 65536)
{
    internal static AiReviewSettingsResponse From(AiReviewSettings s) => new(
        s.Enabled,
        s.BaseUrl,
        s.AuthHeaderName,
        s.ApiVersionQuery,
        s.Model,
        s.SnippetRetentionMode,
        s.SnippetRetentionDays,
        s.MonthlyTokenLimit,
        s.InputCostPerMillionUsd,
        s.OutputCostPerMillionUsd,
        s.MaxDiffBytes,
        s.MaxFilesPerReview,
        s.MaxOutputTokens,
        s.OutputTokenParameter,
        s.Temperature,
        s.CustomOrgGuidance,
        s.ApiKeyProtected != null,
        s.AllowCodeContext,
        s.MaxContextBytes,
        s.MaxContextEntries,
        s.AiFixMonthlyTokenLimit,
        s.AiFixModel,
        s.AiFixMaxOutputTokens,
        s.AiFixMaxPatchFiles,
        s.AiFixMaxPayloadBytes);
}

public sealed record UpdateProjectAiReviewSettings(
    bool Enabled = false,
    string ScopeMode = "AllProdChanges",
    bool StoreFlaggedSnippets = false,
    int DailyReviewLimit = 20,
    long? MonthlyTokenLimit = null,
    bool PostPrComments = false,
    string? AzureRepositoryProject = null,
    string? AzureRepositoryId = null,
    string MinInlineCommentSeverity = "High",
    int MaxInlineComments = 5,
    bool IncludeCodeContext = false);

public sealed record ProjectAiReviewSettingsResponse(
    bool Enabled,
    string ScopeMode,
    bool StoreFlaggedSnippets,
    int DailyReviewLimit,
    long? MonthlyTokenLimit,
    bool PostPrComments,
    string? AzureRepositoryProject,
    string? AzureRepositoryId,
    string MinInlineCommentSeverity,
    int MaxInlineComments,
    bool GlobalEnabled, string SnippetRetentionMode,
    bool IncludeCodeContext, bool GlobalAllowCodeContext,
    string Provider, string? GitHubRepository)
{
    /// <summary><c>PostPrComments</c> is the switch of the selected provider. GitHub keeps its own, with the repository binding.</summary>
    internal static ProjectAiReviewSettingsResponse From(ProjectAiReviewSettings s, AiReviewSettings global, string provider, GitHubProjectBinding? binding) => new(
        s.Enabled,
        s.ScopeMode,
        s.StoreFlaggedSnippets,
        s.DailyReviewLimit,
        s.MonthlyTokenLimit,
        provider == IntegrationProviders.GitHub ? binding?.PostPrComments == true : provider == IntegrationProviders.AzureDevOps && s.PostPrComments,
        s.AzureRepositoryProject,
        s.AzureRepositoryId,
        s.MinInlineCommentSeverity,
        s.MaxInlineComments,
        global.Enabled, global.SnippetRetentionMode,
        s.IncludeCodeContext, global.AllowCodeContext,
        provider, binding?.RepositoryName);
}
