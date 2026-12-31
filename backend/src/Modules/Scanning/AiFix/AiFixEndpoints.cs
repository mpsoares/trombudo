using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Reviews;

namespace TrombaPortal.Modules.Scanning.AiFix;

internal static class AiFixEndpoints
{
    private static readonly Dictionary<string, int> SeverityOrder = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Info"] = 0,
        ["Low"] = 1,
        ["Medium"] = 2,
        ["High"] = 3,
        ["Critical"] = 4
    };

    internal static void MapAiFix(this IEndpointRouteBuilder endpoints)
    {
        var cli = endpoints.MapGroup("/api/v1/ai-fix")
            .WithTags("AI Fix")
            .RequireAuthorization(AuthPolicies.RequireAiFix);

        cli.MapGet("/budget", GetBudgetAsync)
            .WithName("GetAiFixBudget")
            .Produces<AiFixBudgetResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        cli.MapPost("/propose", ProposeAsync)
            .WithName("ProposeAiFix")
            .Produces<AiFixProposeResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status502BadGateway)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .ProducesProblem(StatusCodes.Status504GatewayTimeout);

        endpoints.MapGet("/api/v1/projects/{slug}/ai-fix/findings", ListFindingsAsync)
            .WithTags("AI Fix")
            .RequireAuthorization(AuthPolicies.RequireAiFix)
            .WithName("GetProjectAiFixFindings")
            .Produces<IReadOnlyList<AiFixFindingItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/admin/ai-fix/usage", GetAdminUsageAsync)
            .WithTags("Admin")
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetAdminAiFixUsage")
            .Produces<AiFixUsageResponse>(StatusCodes.Status200OK);
    }

    private static async Task<IResult> GetBudgetAsync(
        ClaimsPrincipal caller,
        TrombaDbContext db,
        AiFixQuotaCoordinator quota,
        AiReviewOptions options,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!TryGetUserId(caller, out var userId))
        {
            return Problem(403, "User required", "AI Fix requires a concrete user account.", "ai_fix_user_required");
        }

        var now = clock.GetUtcNow();
        var utcDay = DateOnly.FromDateTime(now.UtcDateTime);
        var utcMonth = new DateOnly(utcDay.Year, utcDay.Month, 1);
        var monthStart = new DateTimeOffset(utcMonth.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextMonthStart = new DateTimeOffset(utcMonth.AddMonths(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var dayStart = new DateTimeOffset(utcDay.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextDayStart = new DateTimeOffset(utcDay.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));

        var settings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();
        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == userId, ct);
        if (user == null)
        {
            return Results.Unauthorized();
        }

        var model = AiFixQuotaCoordinator.EffectiveModel(settings);
        var configured = options.Normalize(settings.BaseUrl) == settings.BaseUrl && settings.BaseUrl != null && model != null;

        var monthTotals = await db.AiFixUsageLogs
            .AsNoTracking()
            .Where(x => x.OccurredAtUtc >= monthStart && x.OccurredAtUtc < nextMonthStart)
            .GroupBy(_ => 1)
            .Select(g => new
            {
                GlobalTokens = g.Sum(x => (long)x.InputTokens + x.OutputTokens),
                UserTokens = g.Where(x => x.UserId == userId).Sum(x => (long)x.InputTokens + x.OutputTokens)
            })
            .SingleOrDefaultAsync(ct);

        var dayCommitted = await db.AiFixUsageLogs
            .AsNoTracking()
            .CountAsync(x => x.UserId == userId
                && x.OccurredAtUtc >= dayStart
                && x.OccurredAtUtc < nextDayStart
                && x.Outcome != "QuotaExceeded", ct);

        var (userReserved, globalReserved, dayReserved) = await quota.SnapshotReservationsAsync(userId, utcDay, utcMonth, ct);

        var userMonthUsed = (monthTotals?.UserTokens ?? 0L) + userReserved;
        var globalMonthUsed = (monthTotals?.GlobalTokens ?? 0L) + globalReserved;
        var userMonthRemaining = Math.Max(0L, user.AiFixMonthlyTokenLimit - userMonthUsed);
        var globalMonthRemaining = Math.Max(0L, settings.AiFixMonthlyTokenLimit - globalMonthUsed);
        var dayUsed = dayCommitted + dayReserved;

        var hasBudget = configured
            && settings.AiFixMonthlyTokenLimit > 0
            && user.AiFixMonthlyTokenLimit > 0
            && userMonthRemaining > 0
            && globalMonthRemaining > 0
            && (user.AiFixDailyRequestLimit is null || dayUsed < user.AiFixDailyRequestLimit.Value);

        return Results.Ok(new AiFixBudgetResponse(
            Configured: configured,
            HasBudget: hasBudget,
            Model: model,
            UserMonthlyTokenLimit: user.AiFixMonthlyTokenLimit,
            UserMonthlyTokensUsed: userMonthUsed,
            UserMonthlyTokensRemaining: userMonthRemaining,
            UserDailyRequestLimit: user.AiFixDailyRequestLimit,
            UserDailyRequestsUsed: dayUsed,
            GlobalMonthlyTokenLimit: settings.AiFixMonthlyTokenLimit,
            GlobalMonthlyTokensRemaining: globalMonthRemaining,
            MaxPatchFiles: settings.AiFixMaxPatchFiles,
            MaxPayloadBytes: settings.AiFixMaxPayloadBytes,
            MaxOutputTokens: settings.AiFixMaxOutputTokens));
    }

    private static async Task<IResult> ListFindingsAsync(
        string slug,
        string? branch,
        string? pullRequestKey,
        Guid[]? findingId,
        string? minSeverity,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var minRank = -1;
        if (!string.IsNullOrWhiteSpace(minSeverity))
        {
            if (!SeverityOrder.TryGetValue(minSeverity.Trim(), out minRank))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["minSeverity"] = ["minSeverity must be one of: Critical, High, Medium, Low, Info."]
                });
            }
        }

        var normalizedSlug = slug.Trim().ToLowerInvariant();
        var project = await db.Projects.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Slug.ToLower() == normalizedSlug, ct);
        if (project == null)
        {
            return Problem(404, "Project not found", $"Project '{slug}' was not found.", "project_not_found");
        }

        var globalSettings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();
        var projectSettings = await db.Set<ProjectAiReviewSettings>().AsNoTracking()
            .SingleOrDefaultAsync(x => x.ProjectId == project.Id, ct);
        var allowContent = globalSettings.SnippetRetentionMode == "FlaggedSnippets"
            && projectSettings?.StoreFlaggedSnippets == true;
        var now = clock.GetUtcNow();

        var query = from f in db.Set<AiReviewFinding>().AsNoTracking()
                    join r in db.Set<AiReview>().AsNoTracking() on f.LastReviewId equals r.Id
                    where f.ProjectId == project.Id
                        && f.Category == "CodeSecurity"
                        && (f.TriageStatus == "Open" || f.TriageStatus == "Confirmed")
                    select new { Finding = f, Review = r };

        if (!string.IsNullOrWhiteSpace(branch))
        {
            var trimmedBranch = branch.Trim();
            query = query.Where(x => x.Review.SourceBranch == trimmedBranch);
        }

        if (!string.IsNullOrWhiteSpace(pullRequestKey))
        {
            var trimmedKey = pullRequestKey.Trim();
            query = query.Where(x => x.Finding.PullRequestKey == trimmedKey);
        }

        if (findingId is { Length: > 0 })
        {
            query = query.Where(x => findingId.Contains(x.Finding.Id));
        }

        var rows = await query
            .OrderByDescending(x => x.Review.RequestedAt)
            .ThenBy(x => x.Finding.FilePath)
            .ThenBy(x => x.Finding.StartLine)
            .ToListAsync(ct);

        var findingIds = rows.Select(x => x.Finding.Id).ToArray();
        var sightings = findingIds.Length == 0
            ? new Dictionary<(Guid ReviewId, Guid FindingId), AiReviewFindingSighting>()
            : (await db.Set<AiReviewFindingSighting>().AsNoTracking()
                .Where(s => findingIds.Contains(s.FindingId))
                .ToListAsync(ct))
                .ToDictionary(s => (s.ReviewId, s.FindingId));

        var items = new List<AiFixFindingItem>(rows.Count);
        foreach (var row in rows)
        {
            var f = row.Finding;
            var r = row.Review;
            sightings.TryGetValue((f.LastReviewId, f.Id), out var sighting);
            var effectiveSeverity = sighting?.Severity ?? f.Severity;
            var effectiveConfidence = sighting?.Confidence ?? f.Confidence;

            if (minRank >= 0 && SeverityOrder.GetValueOrDefault(effectiveSeverity, 0) < minRank)
            {
                continue;
            }

            var includeContent = allowContent && f.ContentExpiresAt is { } exp && exp > now;
            items.Add(new AiFixFindingItem(
                Id: f.Id,
                ReviewId: r.Id,
                CommitSha: r.CommitSha,
                FilePath: f.FilePath,
                StartLine: sighting?.StartLine ?? f.StartLine,
                EndLine: sighting?.EndLine ?? f.EndLine,
                CweId: f.CweId,
                Severity: effectiveSeverity,
                Confidence: effectiveConfidence,
                Title: f.Title,
                TriageStatus: f.TriageStatus,
                Explanation: includeContent ? f.Explanation : null,
                SuggestedFix: includeContent ? f.SuggestedFix : null,
                FlaggedSnippet: includeContent ? f.FlaggedSnippet : null));
        }

        return Results.Ok(items);
    }

    private static async Task<IResult> ProposeAsync(
        AiFixProposeRequest request,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        AiFixQuotaCoordinator quota,
        AiFixProvider provider,
        ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        if (!TryGetUserId(caller, out var userId))
        {
            return Problem(403, "User required", "AI Fix requires a concrete user account.", "ai_fix_user_required");
        }

        var settingsSnapshot = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();
        if (!AiFixPrompt.TryValidateRequest(request, settingsSnapshot, out var validationErrors))
        {
            return Results.ValidationProblem(validationErrors);
        }

        Guid? projectId = null;
        AiReviewFinding? verifiedFinding = null;

        if (!string.IsNullOrWhiteSpace(request.ProjectSlug))
        {
            var normalizedSlug = request.ProjectSlug.Trim().ToLowerInvariant();
            var project = await db.Projects.AsNoTracking()
                .FirstOrDefaultAsync(p => p.Slug.ToLower() == normalizedSlug, ct);
            if (project == null)
            {
                return Problem(404, "Project not found", $"Project '{request.ProjectSlug}' was not found.", "project_not_found");
            }

            projectId = project.Id;
        }

        if (request.Mode == AiFixMode.SecurityFix)
        {
            verifiedFinding = await db.Set<AiReviewFinding>().AsNoTracking()
                .FirstOrDefaultAsync(f =>
                    f.Id == request.Finding!.Id
                    && f.ProjectId == projectId
                    && f.Category == "CodeSecurity"
                    && (f.TriageStatus == "Open" || f.TriageStatus == "Confirmed"), ct);

            if (verifiedFinding == null)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["finding.id"] = ["Finding was not found as an open or confirmed CodeSecurity finding in this project."]
                });
            }

            if (!request.Files.Any(f => string.Equals(f.Path, verifiedFinding.FilePath, StringComparison.Ordinal)))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["files"] = ["Submitted files must include the finding's file path."]
                });
            }
        }

        var built = AiFixPrompt.Build(request, verifiedFinding);
        var scopeName = request.Mode.ToString();

        var admission = await quota.TryAdmitAsync(db, userId, projectId, scopeName, built.PromptUtf8Bytes, ct);
        switch (admission.Status)
        {
            case AiFixAdmissionStatus.Busy:
                return Problem(429, "AI Fix already running", "Another AI Fix proposal is already in flight for your account.", "ai_fix_busy");
            case AiFixAdmissionStatus.Unconfigured:
                return Problem(403, "AI Fix not configured", "No AI provider base URL and model are configured in the portal.", "ai_fix_unconfigured");
            case AiFixAdmissionStatus.NoBudget:
                return Problem(403, "AI Fix budget unavailable", "Your account or the global AI Fix pool has no monthly token budget assigned.", "ai_fix_no_budget");
            case AiFixAdmissionStatus.DailyLimitExceeded:
                return Problem(429, "Daily AI Fix limit reached", "Your daily AI Fix request limit has been reached.", "ai_fix_daily_limit_exceeded");
            case AiFixAdmissionStatus.UserQuotaExceeded:
                return Problem(429, "Monthly AI Fix budget exceeded", "Your monthly AI Fix token budget cannot cover this request.", "ai_fix_user_quota_exceeded");
            case AiFixAdmissionStatus.GlobalQuotaExceeded:
                return Problem(429, "Global AI Fix pool exhausted", "The company monthly AI Fix token pool cannot cover this request.", "ai_fix_global_quota_exceeded");
            case AiFixAdmissionStatus.Admitted:
                break;
        }

        var reservation = admission.Reservation!;
        var settings = admission.Settings!;
        var model = admission.EffectiveModel!;

        AiFixProviderResult result;
        try
        {
            result = await provider.SendOnceAsync(settings, model, built.System, built.Message, ct);
        }
        catch
        {
            await quota.ReleaseCancelledBeforeDispatchAsync(reservation);
            throw;
        }

        if (!result.Dispatched)
        {
            await quota.ReleaseCancelledBeforeDispatchAsync(reservation);
            return result.Error == "cancelled_before_dispatch"
                ? Results.StatusCode(499)
                : Problem(502, "AI provider error", "Could not dispatch request to the configured AI provider.", "ai_fix_provider_error");
        }

        AiFixPatch[] patches = [];
        AiFixLocalFinding[] findings = [];
        string outcome;
        string? errorCode = null;
        int errorStatus = 200;

        if (result.Error == null && result.Content != null)
        {
            if (AiFixPrompt.TryParseOutput(result.Content, request.Mode, built.AllowedPaths, out patches, out findings))
            {
                outcome = "Completed";
            }
            else
            {
                outcome = "InvalidOutput";
                errorCode = "ai_fix_invalid_model_output";
                errorStatus = 502;
            }
        }
        else if (result.Error == "output_truncated")
        {
            outcome = "OutputTruncated";
            errorCode = "ai_fix_output_truncated";
            errorStatus = 502;
        }
        else if (result.Error == "invalid_model_output")
        {
            outcome = "InvalidOutput";
            errorCode = "ai_fix_invalid_model_output";
            errorStatus = 502;
        }
        else if (result.Error == "provider_timeout")
        {
            outcome = "ProviderError";
            errorCode = "ai_fix_provider_timeout";
            errorStatus = 504;
        }
        else
        {
            outcome = "ProviderError";
            errorCode = "ai_fix_provider_error";
            errorStatus = 502;
        }

        int billedInput;
        int billedOutput;
        string? logReason;
        if (result.HasReliableUsage)
        {
            billedInput = result.InputTokens;
            billedOutput = result.OutputTokens;
            logReason = errorCode ?? result.Error;
        }
        else
        {
            billedInput = (int)Math.Min(int.MaxValue, reservation.ReservedInputTokens);
            billedOutput = (int)Math.Min(int.MaxValue, reservation.ReservedOutputTokens);
            logReason = "UsageEstimated";
        }

        var cost = AiFixQuotaCoordinator.ComputeCost(settings, billedInput, billedOutput);
        var usageLog = new AiFixUsageLog
        {
            UserId = userId,
            ProjectId = projectId,
            Scope = scopeName,
            Model = model,
            InputTokens = billedInput,
            OutputTokens = billedOutput,
            EstimatedCostUsd = cost,
            Outcome = outcome,
            Reason = logReason,
            DurationMs = result.DurationMs,
            OccurredAtUtc = reservation.AdmittedAtUtc
        };

        var (persisted, remainingUserTokens) = await quota.CommitAndReleaseAsync(db, reservation, usageLog, admission.UserMonthlyLimit);

        var logger = loggerFactory.CreateLogger("TrombaPortal.AiFix");
        logger.LogInformation(
            "AI Fix proposal completed for {UserId}: Scope={Scope} Model={Model} Outcome={Outcome} InputTokens={InputTokens} OutputTokens={OutputTokens} DurationMs={DurationMs}",
            userId, scopeName, model, outcome, billedInput, billedOutput, result.DurationMs);

        if (!persisted)
        {
            return Problem(503, "Usage ledger unavailable", "Could not persist AI Fix usage; quota reservation remains held.", "ai_fix_usage_unavailable");
        }

        if (errorCode != null)
        {
            return Problem(errorStatus, "AI Fix proposal failed", errorCode switch
            {
                "ai_fix_provider_timeout" => "The AI provider timed out.",
                "ai_fix_output_truncated" => "The AI provider truncated its response before completing the JSON payload.",
                "ai_fix_invalid_model_output" => "The AI provider returned output that did not match the AI Fix schema.",
                _ => "The AI provider rejected or failed to process the request."
            }, errorCode);
        }

        return Results.Ok(new AiFixProposeResponse(
            Model: model,
            Mode: request.Mode,
            Patches: patches,
            Findings: findings,
            Usage: new AiFixUsageSummary(billedInput, billedOutput, cost),
            RemainingUserMonthlyTokens: remainingUserTokens));
    }

    private static async Task<AiFixUsageResponse> GetAdminUsageAsync(
        int? days,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var month = new DateOnly(today.Year, today.Month, 1);
        var count = Math.Clamp(days ?? 30, 1, 90);
        var first = today.AddDays(1 - count);
        var since = new DateTimeOffset((first < month ? first : month).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var settings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();

        var rows = await db.AiFixUsageLogs
            .AsNoTracking()
            .Where(x => x.OccurredAtUtc >= since && x.OccurredAtUtc <= now)
            .GroupBy(x => new { x.UserId, Date = DateOnly.FromDateTime(x.OccurredAtUtc.UtcDateTime) })
            .Select(g => new
            {
                g.Key.UserId,
                g.Key.Date,
                Tokens = g.Sum(x => (long)x.InputTokens + x.OutputTokens),
                Requests = g.Count(x => x.Outcome != "QuotaExceeded"),
                Cost = g.Sum(x => x.EstimatedCostUsd),
                Priced = g.Count(x => x.EstimatedCostUsd != null)
            })
            .ToListAsync(ct);

        var currentMonthRows = rows.Where(x => x.Date >= month).ToArray();
        var userIds = currentMonthRows.Select(x => x.UserId).Distinct().ToArray();

        var users = await db.Users
            .AsNoTracking()
            .Where(u => userIds.Contains(u.Id) || u.AiFixMonthlyTokenLimit > 0)
            .Select(u => new { u.Id, u.Email, u.DisplayName, u.AiFixMonthlyTokenLimit, u.AiFixDailyRequestLimit })
            .ToDictionaryAsync(u => u.Id, ct);

        var byUser = currentMonthRows.GroupBy(x => x.UserId).ToDictionary(g => g.Key, g => g.ToArray());
        var developers = users.Values
            .Select(u =>
            {
                var uRows = byUser.GetValueOrDefault(u.Id, []);
                var priced = uRows.Sum(x => x.Priced);
                return new AiFixDeveloperUsage(
                    u.Id,
                    u.Email,
                    u.DisplayName,
                    uRows.Sum(x => x.Tokens),
                    u.AiFixMonthlyTokenLimit,
                    u.AiFixDailyRequestLimit,
                    uRows.Sum(x => x.Requests),
                    priced > 0 ? uRows.Sum(x => x.Cost) : null);
            })
            .OrderByDescending(d => d.Tokens)
            .ThenBy(d => d.Email, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var daily = rows.GroupBy(x => x.Date).ToDictionary(g => g.Key, g => g.Sum(x => x.Tokens));
        var trend = Enumerable.Range(0, count)
            .Select(i => first.AddDays(i))
            .Select(date => new AiFixUsageDay(date, daily.GetValueOrDefault(date)))
            .ToArray();

        var totalTokens = currentMonthRows.Sum(x => x.Tokens);
        var totalCost = currentMonthRows.Any(x => x.Priced > 0) ? currentMonthRows.Sum(x => x.Cost) : null;

        return new AiFixUsageResponse(
            Tokens: totalTokens,
            MonthlyTokenLimit: settings.AiFixMonthlyTokenLimit,
            EstimatedCostUsd: totalCost,
            Developers: developers,
            Days: trend);
    }

    private static bool TryGetUserId(ClaimsPrincipal caller, out Guid userId) =>
        Guid.TryParse(caller.FindFirstValue(ClaimTypes.NameIdentifier), out userId);

    private static IResult Problem(int statusCode, string title, string detail, string code) =>
        Results.Problem(
            title: title,
            detail: detail,
            statusCode: statusCode,
            extensions: new Dictionary<string, object?> { ["code"] = code });
}
