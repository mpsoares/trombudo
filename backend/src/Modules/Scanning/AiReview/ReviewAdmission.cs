using System.Diagnostics;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal sealed class ReviewAdmission(TrombaDbContext db, ReviewQueue queue, ReviewFindings findings, IConfiguration config)
{
    internal async Task<IResult> HandleAsync(string slug, ClaimsPrincipal user, SubmitPrReviewRequest? request, CancellationToken ct)
    {
        var normalized = slug.Trim().ToLowerInvariant();
        var id = await db.Projects.Where(p => p.Slug == normalized && !p.IsArchived).Select(p => (Guid?)p.Id).SingleOrDefaultAsync(ct);
        if (user.FindFirstValue(AuthClaimTypes.ScopedProjectId) is string scope &&
            (!Guid.TryParse(scope, out var allowed) || allowed != id))
            return Problem(403, "project_forbidden");
        if (id == null) return Problem(404, "project_not_found");

        using var lease = await queue.EnterAsync(ct);
        var global = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(s => s.Id == 1, ct) ?? new();
        var project = await db.Set<ProjectAiReviewSettings>().FindAsync([id.Value], ct) ?? new() { ProjectId = id.Value };
        var enabled = global.Enabled && project.Enabled;
        var codeContextEnabled = global.AllowCodeContext && project.IncludeCodeContext;
        if (request == null)
        {
            var overrides = await db.ProjectComponents.Where(c => c.ProjectId == id &&
                    c.Status == ComponentStatus.Active && c.ClassificationOverride != null)
                .OrderBy(c => c.Path).Select(c => new { c.Path, c.ClassificationOverride }).ToListAsync(ct);
            var packages = await db.Findings.Where(f => f.ProjectId == id && f.Status == FindingStatus.Open &&
                    f.Type == FindingType.Vulnerability)
                .Select(f => new { f.Package.Ecosystem, f.Package.Name }).Distinct()
                .OrderBy(p => p.Ecosystem).ThenBy(p => p.Name).ToListAsync(ct);
            return Results.Ok(new ReviewConfig(enabled, project.ScopeMode, global.MaxDiffBytes, global.MaxFilesPerReview,
                overrides.Select(x => new ReviewOverride(x.Path, x.ClassificationOverride!.Value.ToString())).ToArray(),
                packages.Select(p => new VulnerablePackage(p.Ecosystem, p.Name)).ToArray(),
                SupportsReviewCoverage: true,
                CodeContextEnabled: codeContextEnabled,
                MaxContextBytes: global.MaxContextBytes,
                MaxContextEntries: global.MaxContextEntries));
        }
        if (!enabled)
        {
            ReviewMetrics.Request("disabled");
            return Problem(403, "ai_review_disabled");
        }
        if (Validate(request, global, codeContextEnabled) is { } invalid) return invalid;
        if (request.Files.Length == 0 && request.Coverage == null && project.ScopeMode == "AllProdChanges")
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["files"] = ["Submit at least one file."] });
        var prompt = await ReviewPrompt.CreateAsync(db, global, project, request, ct);
        var now = DateTimeOffset.UtcNow;
        var hasCodeContextTelemetry = request.CodeContext != null || request.Coverage?.CodeContextOmitted != null;
        var review = new AiReview
        {
            ProjectId = id.Value, Provider = request.Provider, PullRequestId = request.PullRequestId,
            RepositoryId = request.RepositoryId, RepositoryName = request.RepositoryName,
            SourceBranch = request.SourceBranch, TargetBranch = request.TargetBranch, CommitSha = request.CommitSha,
            PullRequestKey = request.PullRequestId == null ? $"branch:{request.SourceBranch}"
                : $"{request.Provider}:{request.RepositoryId}:{request.PullRequestId}",
            Model = global.Model!, PromptVersion = ReviewPrompt.Version, GuidanceVersion = prompt.GuidanceVersion, RequestedAt = now,
            DiffSha256 = prompt.DiffSha256, CacheKey = prompt.CacheKey, GuidanceCounts = prompt.GuidanceCounts,
            FilesSubmitted = request.Files.Length, FilesSkippedByBudget = request.FilesSkippedByBudget,
            FilesChanged = request.Coverage?.FilesChanged, FilesEligible = request.Coverage?.FilesEligible,
            FilesUnavailable = request.Coverage?.FilesUnavailable, FilesFiltered = request.Coverage?.FilesFiltered,
            FilesNonProduction = request.Coverage?.FilesNonProduction, FilesOutOfScope = request.Coverage?.FilesOutOfScope,
            FilesIncluded = prompt.Files.Length, AddedPackagesOmitted = request.Coverage?.AddedPackagesOmitted,
            ContextEntriesIncluded = prompt.Context.Length, ContextEntriesOmitted = prompt.ContextEntriesOmitted,
            CodeContextEntriesIncluded = hasCodeContextTelemetry ? prompt.CodeContext.Length : null,
            CodeContextEntriesOmitted = hasCodeContextTelemetry
                ? (request.Coverage?.CodeContextOmitted ?? 0) + prompt.CodeContextOmittedByPortal
                : null,
            CodeContextBytes = hasCodeContextTelemetry ? prompt.CodeContextBytes : null,
            OrgGuidanceVersion = string.IsNullOrEmpty(global.CustomOrgGuidance) ? 0 : global.OrgGuidanceVersion,
            DiffBytes = request.Files.Sum(f => Encoding.UTF8.GetByteCount(f.DiffHunks))
        };
        db.Add(review);
        var url = $"{config["Portal:PublicUrl"]?.TrimEnd('/')}/projects/{id}/ai-reviews/{review.Id}";
        // The review still runs. The warning tells the pipeline why its pull request gets no comments.
        var binding = request.PullRequestId == null ? null : await ReviewPrComments.LoadBindingAsync(db, id.Value, project, ct);
        string[] warnings = binding != null && (binding.Provider == IntegrationProviders.GitHub
                ? !binding.Matches(request.Provider, request.PullRequestId, request.RepositoryId)
                : request.Provider == binding.Provider && !string.Equals(request.RepositoryId?.Trim(), binding.RepositoryId, StringComparison.OrdinalIgnoreCase))
            ? ["repository_mismatch"] : [];
        SubmitPrReviewResponse Response(int? count = null) => new(review.Id, review.Status, url, warnings, count);

        async Task<IResult> Skip(string reason, bool limited)
        {
            review.Status = "Skipped";
            review.CompletedAt = now;
            review.SkipOrErrorReason = reason;
            if (limited) ReviewMetrics.Request(reason);
            await db.SaveChangesAsync(ct);
            return limited ? Problem(429, "ai_review_" + reason) : Results.Ok(Response(0));
        }

        if (prompt.Files.Length == 0)
            return await Skip(request.Files.Length == 0 && request.FilesSkippedByBudget > 0
                ? "no_files_fit_budget" : "no_security_relevant_changes", false);
        var source = await db.Set<AiReview>().Where(r => r.ProjectId == id && r.Status == "Completed" &&
                r.CacheKey == review.CacheKey).OrderByDescending(r => r.RequestedAt).Select(r => (Guid?)r.Id)
            .FirstOrDefaultAsync(ct);
        var store = global.SnippetRetentionMode == "FlaggedSnippets" && project.StoreFlaggedSnippets;
        if (source != null)
        {
            review.Status = "CachedHit";
            review.CompletedAt = now;
            await findings.ApplyAsync(review, await findings.ReportedAsync(source.Value, ct), store, global.SnippetRetentionDays, ct);
            db.Add(new AiUsageLog
            {
                ReviewId = review.Id, ProjectId = id, OccurredAt = now, Model = review.Model,
                Outcome = "CachedHit", WasCacheHit = true
            });
            await ReviewPrComments.EnqueueIfEligibleAsync(db, review, project, Activity.Current?.Id, ct);
            await db.SaveChangesAsync(ct);
            ReviewMetrics.Request("cached");
            return Results.Ok(Response(review.FindingsCount));
        }

        var tokens = prompt.Reservation(global.MaxOutputTokens);
        var day = new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero);
        var month = day.AddDays(1 - day.Day);
        var ledger = db.Set<AiUsageLog>().Where(x => x.OccurredAt >= month);
        async Task<bool> OverLimit(Guid? projectId, long limit)
        {
            var used = await ledger.Where(x => projectId == null || x.ProjectId == projectId)
                .SumAsync(x => (long)x.InputTokens + x.OutputTokens, ct);
            return used + queue.Reserved(projectId) + tokens > limit;
        }

        if (await OverLimit(null, global.MonthlyTokenLimit) ||
            project.MonthlyTokenLimit is long limit && await OverLimit(id, limit) ||
            await db.Set<AiReview>().CountAsync(r => r.ProjectId == id && r.RequestedAt >= day &&
                r.Status != "Skipped" && r.Status != "CachedHit", ct) >= project.DailyReviewLimit)
        {
            db.Add(new AiUsageLog
            {
                ReviewId = review.Id, ProjectId = id, OccurredAt = now, Model = review.Model, Outcome = "QuotaExceeded"
            });
            return await Skip("quota_exceeded", true);
        }
        if (queue.Full) return await Skip("queue_full", true);

        review.Status = "Queued";
        await db.SaveChangesAsync(CancellationToken.None);
        queue.Submit(new(review.Id, id.Value, review.PullRequestKey, global, store, prompt, Activity.Current?.Id), tokens);
        ReviewMetrics.Request("queued");
        return Results.Accepted(url, Response());
    }

    private static IResult Problem(int status, string code) =>
        Results.Problem(statusCode: status, title: code, extensions: new Dictionary<string, object?> { ["code"] = code });

    private static IResult? Validate(SubmitPrReviewRequest r, AiReviewSettings g, bool codeContextEnabled)
    {
        static bool Text(string? value, int max) => !string.IsNullOrWhiteSpace(value) && value.Length <= max &&
            !value.Any(char.IsControl) && ReviewText.Scrub(value) == value;
        static IResult Bad(string field, string reason = "Invalid value or limit exceeded.") =>
            Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [reason] });
        if (r.Provider is not ("Unknown" or "AzureDevOps" or "GitHub")) return Bad("provider");
        if (!Text(r.SourceBranch, 256) || !Text(r.TargetBranch, 256) || !Text(r.CommitSha, 64) ||
            r.FilesSkippedByBudget < 0 || r.PullRequestId != null && (!Text(r.PullRequestId, 64) || r.PullRequestId.Contains(':')) ||
            r.RepositoryId != null && !Text(r.RepositoryId, 200) || r.RepositoryName != null && !Text(r.RepositoryName, 200))
            return Bad("pullRequest");
        if (r.Files == null || r.Files.Length > g.MaxFilesPerReview ||
            r.Files.Any(f => f == null || !Text(f.Path, 500) || string.IsNullOrWhiteSpace(f.DiffHunks) ||
                f.PriorityBucket is not ("General" or "ScaLinked" or "SecurityHotspot")) ||
            r.Files.Select(f => f.Path).Distinct(StringComparer.Ordinal).Count() != r.Files.Length ||
            r.Files.Sum(f => (long)Encoding.UTF8.GetByteCount(f.DiffHunks)) > g.MaxDiffBytes) return Bad("files");
        if (r.Coverage != null && !r.Coverage.IsValid(r.Files.Length, r.FilesSkippedByBudget)) return Bad("coverage");
        if (r.AddedPackages is { Length: > 500 } || r.AddedPackages?.Any(p =>
                p == null || !Text(p.Name, 200) || !Text(p.Ecosystem, 64) || !Text(p.Version, 128)) == true)
            return Bad("addedPackages");
        if (r.CodeContext is { Length: > 0 })
        {
            if (!codeContextEnabled) return Bad("codeContext", "Code context is not enabled for this project.");
            if (r.CodeContext.Length > g.MaxContextEntries) return Bad("codeContext");
            var submittedPaths = r.Files.Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
            long totalBytes = 0;
            foreach (var c in r.CodeContext)
            {
                if (c == null || !Text(c.Path, 500) || !ReviewCodeContextPolicy.IsAllowedPath(c.Path, c.Kind) ||
                    c.Kind is not ("EnclosingMethod" or "ClassDeclaration" or "SecurityHelper") ||
                    c.StartLine < 1 || c.EndLine < c.StartLine ||
                    string.IsNullOrWhiteSpace(c.Content) || c.Content.Contains('\0') ||
                    (c.Symbol != null && !Text(c.Symbol, 200)))
                    return Bad("codeContext");
                if (c.Kind is "EnclosingMethod" or "ClassDeclaration" && !submittedPaths.Contains(c.Path))
                    return Bad("codeContext");
                totalBytes += Encoding.UTF8.GetByteCount(c.Content);
                if (totalBytes > g.MaxContextBytes) return Bad("codeContext");
            }
        }
        return null;
    }
}
