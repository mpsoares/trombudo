namespace TrombaPortal.Modules.Scanning.AiFix;

public enum AiFixMode
{
    UpgradeRepair = 0,
    SecurityFix = 1,
    LocalSecurityScan = 2
}

public sealed record AiFixBudgetResponse(
    bool Configured,
    bool HasBudget,
    string? Model,
    long UserMonthlyTokenLimit,
    long UserMonthlyTokensUsed,
    long UserMonthlyTokensRemaining,
    int? UserDailyRequestLimit,
    int UserDailyRequestsUsed,
    long GlobalMonthlyTokenLimit,
    long GlobalMonthlyTokensRemaining,
    int MaxPatchFiles,
    int MaxPayloadBytes,
    int MaxOutputTokens);

public sealed record AiFixFindingItem(
    Guid Id,
    Guid ReviewId,
    string CommitSha,
    string FilePath,
    int StartLine,
    int EndLine,
    string? CweId,
    string Severity,
    string Confidence,
    string Title,
    string TriageStatus,
    string? Explanation = null,
    string? SuggestedFix = null,
    string? FlaggedSnippet = null);

public sealed record AiFixFileExcerpt(string Path, int StartLine, string Text);

public sealed record AiFixUpgradeDelta(string Ecosystem, string Package, string From, string To);

public sealed record AiFixFindingInput(
    Guid Id,
    string? FilePath = null,
    int? StartLine = null,
    int? EndLine = null,
    string? Title = null,
    string? CweId = null,
    string? Severity = null);

public sealed record AiFixProposeRequest(
    string? ProjectSlug,
    AiFixMode Mode,
    AiFixFileExcerpt[] Files,
    AiFixUpgradeDelta[]? Upgrades = null,
    string[]? Diagnostics = null,
    AiFixFindingInput? Finding = null);

public sealed record AiFixPatch(
    string Path,
    string Search,
    string Replace,
    string Rationale);

public sealed record AiFixLocalFinding(
    string Path,
    int StartLine,
    int EndLine,
    string Title,
    string Severity,
    string? CweId = null);

public sealed record AiFixUsageSummary(
    int InputTokens,
    int OutputTokens,
    decimal? EstimatedCostUsd);

public sealed record AiFixProposeResponse(
    string Model,
    AiFixMode Mode,
    AiFixPatch[] Patches,
    AiFixLocalFinding[] Findings,
    AiFixUsageSummary Usage,
    long RemainingUserMonthlyTokens);

public sealed record AiFixUsageDay(DateOnly Date, long Tokens);

public sealed record AiFixDeveloperUsage(
    Guid UserId,
    string Email,
    string DisplayName,
    long Tokens,
    long MonthlyTokenLimit,
    int? DailyRequestLimit,
    int Requests,
    decimal? EstimatedCostUsd);

public sealed record AiFixUsageResponse(
    long Tokens,
    long MonthlyTokenLimit,
    decimal? EstimatedCostUsd,
    AiFixDeveloperUsage[] Developers,
    AiFixUsageDay[] Days);
