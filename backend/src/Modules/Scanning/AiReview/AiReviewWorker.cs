using System.Diagnostics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal sealed class AiReviewWorker(IServiceScopeFactory scopes, ReviewQueue queue, ReviewProvider provider,
    AiReviewOptions options, ILogger<AiReviewWorker> logger) : BackgroundService
{
    private readonly Dictionary<(Guid, string), TaskCompletionSource> _running = [];

    public override async Task StartAsync(CancellationToken ct)
    {
        // Finish recovery before Kestrel can accept work for this process.
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var lost = await db.Set<AiReview>().Where(x => x.Status == "Queued" || x.Status == "Running").ToListAsync(ct);
        if (lost.Count != 0)
        {
            var projectIds = lost.Select(r => r.ProjectId).Distinct().ToArray();
            var settingsByProject = await db.Set<ProjectAiReviewSettings>().AsNoTracking()
                .Where(s => projectIds.Contains(s.ProjectId))
                .ToDictionaryAsync(s => s.ProjectId, ct);
            foreach (var review in lost)
            {
                review.Status = "Failed";
                review.SkipOrErrorReason = "worker_restarted";
                review.CompletedAt = DateTimeOffset.UtcNow;
                db.Add(new AiUsageLog
                {
                    ReviewId = review.Id, ProjectId = review.ProjectId, Model = review.Model,
                    OccurredAt = review.CompletedAt.Value, Outcome = "Failed"
                });
                await ReviewPrComments.EnqueueIfEligibleAsync(db, review, settingsByProject.GetValueOrDefault(review.ProjectId), null, ct);
            }
            await db.SaveChangesAsync(ct);
        }
        await base.StartAsync(ct);
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(Enumerable.Range(0, Math.Clamp(options.MaxConcurrency, 1, 64)).Select(_ => ConsumeAsync(stoppingToken)));

    private async Task ConsumeAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var item = await queue.ReadAsync(ct);
            try { await RunAsync(item, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception)
            {
                // A provider or persistence exception can contain untrusted text. Never log the exception.
                logger.LogError("AI review {ReviewId} failed during processing.", item.ReviewId);
                try { await CompleteAsync(item, new(Error: "provider_error"), [], ct); }
                catch (Exception) { logger.LogError("Could not finalize AI review {ReviewId}.", item.ReviewId); }
            }
            finally
            {
                using var lease = await queue.EnterAsync(CancellationToken.None);
                queue.Release(item.ReviewId);
                item = null!;
            }
        }
    }

    private async Task RunAsync(AiReviewWorkItem item, CancellationToken ct)
    {
        ActivityContext.TryParse(item.TraceParent, null, out var parent);
        using var activity = TrombaTelemetry.ActivitySource.StartActivity("AiReview", ActivityKind.Consumer, parent);
        var key = (item.ProjectId, item.PullRequestKey);
        while (true)
        {
            Task wait;
            using (await queue.EnterAsync(ct))
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var review = await db.Set<AiReview>().FindAsync([item.ReviewId], ct);
                if (review?.Status != "Queued") return;
                var newer = await db.Set<AiReview>().AnyAsync(x => x.ProjectId == item.ProjectId &&
                    x.PullRequestKey == item.PullRequestKey && x.RequestedAt > review.RequestedAt &&
                    (x.Status != "Skipped" || x.SkipOrErrorReason == "no_security_relevant_changes"), ct);
                var enabled = await db.Set<AiReviewSettings>().AnyAsync(x => x.Id == 1 && x.Enabled && x.BaseUrl == item.Settings.BaseUrl, ct) &&
                    await db.Set<ProjectAiReviewSettings>().AnyAsync(x => x.ProjectId == item.ProjectId && x.Enabled, ct);
                if (newer || !enabled)
                {
                    review.Status = "Skipped";
                    review.SkipOrErrorReason = newer ? "superseded" : "ai_review_disabled";
                    review.CompletedAt = DateTimeOffset.UtcNow;
                    await db.SaveChangesAsync(ct);
                    return;
                }
                if (!_running.TryGetValue(key, out var active))
                {
                    review.Status = "Running";
                    await db.SaveChangesAsync(ct);
                    _running.Add(key, new(TaskCreationOptions.RunContinuationsAsynchronously));
                    break;
                }
                wait = active.Task;
            }
            await wait.WaitAsync(ct);
        }

        try
        {
            var result = await provider.SendAsync(item.Settings, item.Prompt.System, item.Prompt.Message, false, ct);
            List<AiReviewFinding> findings = [];
            if (result.Error == null)
            {
                try { findings = ReviewOutput.Parse(result.Content!, item.Prompt); }
                catch (JsonException) { result = result with { Error = "invalid_model_output" }; }
            }
            await CompleteAsync(item, result, findings, ct);
        }
        finally
        {
            using var lease = await queue.EnterAsync(CancellationToken.None);
            _running.Remove(key, out var active);
            active!.SetResult();
        }
    }

    private async Task CompleteAsync(AiReviewWorkItem item, ProviderResult result, List<AiReviewFinding> findings, CancellationToken ct)
    {
        using var lease = await queue.EnterAsync(ct);
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var review = await db.Set<AiReview>().FindAsync([item.ReviewId], ct);
        if (review?.Status is not ("Running" or "Queued")) return;
        var usage = result.Usage(item.Settings, review);
        db.Add(usage);
        review.Status = result.Error == null ? "Completed" : "Failed";
        review.SkipOrErrorReason = result.Error;
        review.CompletedAt = usage.OccurredAt;
        review.InputTokens = usage.InputTokens;
        review.OutputTokens = usage.OutputTokens;
        review.EstimatedCostUsd = usage.EstimatedCostUsd;
        review.DurationMs = result.Duration;
        var project = await db.Set<ProjectAiReviewSettings>().FindAsync([item.ProjectId], ct);
        if (result.Error == null)
        {
            var global = await db.Set<AiReviewSettings>().FindAsync([1], ct);
            var allow = item.StoreContent && global?.SnippetRetentionMode == "FlaggedSnippets" && project?.StoreFlaggedSnippets == true;
            await new ReviewFindings(db).ApplyAsync(review, findings, allow, global?.SnippetRetentionDays ?? 30, ct);
        }
        else ReviewMetrics.Request("failed");
        await ReviewPrComments.EnqueueIfEligibleAsync(db, review, project, Activity.Current?.Id ?? item.TraceParent, ct);
        await db.SaveChangesAsync(ct);
        queue.Release(item.ReviewId);
    }
}
