using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static class ReviewPrComments
{
    public static string OutboxKey(Guid reviewId) => $"ai-pr-comment:{reviewId:N}";

    /// <summary>The repository that an Admin bound for comments of the selected provider.</summary>
    internal sealed record Binding(string Provider, long Revision, string RepositoryId, long? GitHubRepositoryId = null)
    {
        public bool Matches(string? provider, string? pullRequestId, string? repositoryId) =>
            string.Equals(provider, Provider, StringComparison.Ordinal)
            && (GitHubRepositoryId is { } id
                ? IsPositive(pullRequestId, long.MaxValue) && long.TryParse(repositoryId, NumberStyles.None, CultureInfo.InvariantCulture, out var submitted) && submitted == id
                : IsPositive(pullRequestId, int.MaxValue) && string.Equals(repositoryId?.Trim(), RepositoryId, StringComparison.OrdinalIgnoreCase));

        private static bool IsPositive(string? text, long max) =>
            long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number > 0 && number <= max;
    }

    /// <summary>Null when the selected provider gets no comments for this project.</summary>
    public static async Task<Binding?> LoadBindingAsync(TrombaDbContext db, Guid projectId, ProjectAiReviewSettings? project, CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        if (settings.Provider == IntegrationProviders.AzureDevOps)
            return project is { PostPrComments: true } && !string.IsNullOrWhiteSpace(project.AzureRepositoryProject) && !string.IsNullOrWhiteSpace(project.AzureRepositoryId)
                ? new(settings.Provider, settings.Revision, project.AzureRepositoryId.Trim()) : null;
        if (settings.Provider != IntegrationProviders.GitHub) return null;
        var binding = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == projectId, ct);
        return binding is { PostPrComments: true } && IntegrationRouting.SourceTarget(binding) is { } target
            ? new(settings.Provider, settings.Revision, target.RepositoryId.ToString(CultureInfo.InvariantCulture), target.RepositoryId) : null;
    }

    public static async Task EnqueueIfEligibleAsync(TrombaDbContext db, AiReview review, ProjectAiReviewSettings? project, string? traceParent, CancellationToken ct)
    {
        if (review.Status is not ("Completed" or "CachedHit" or "Failed")) return;
        if (await LoadBindingAsync(db, review.ProjectId, project, ct) is not { } binding
            || !binding.Matches(review.Provider, review.PullRequestId, review.RepositoryId)) return;

        var now = review.CompletedAt ?? DateTimeOffset.UtcNow;
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = Guid.NewGuid(),
            EventType = DomainEventTypes.AiPrReviewCompleted,
            ProjectId = review.ProjectId,
            DeduplicationKey = OutboxKey(review.Id),
            PayloadJson = JsonSerializer.Serialize(new
            {
                reviewId = review.Id, destination = binding.Provider, routingRevision = binding.Revision, repositoryId = binding.GitHubRepositoryId
            }),
            CreatedAt = now,
            NextAttemptAt = now,
            TraceParent = traceParent
        });
    }

    private sealed record OutboxStatusRow(string Key, string Status, string? Reason);

    public static async Task PopulateStatusesAsync(TrombaDbContext db, IReadOnlyCollection<AiReview> reviews, CancellationToken ct)
    {
        if (reviews.Count == 0) return;

        var keys = reviews.Select(r => OutboxKey(r.Id)).ToArray();
        var rows = await db.Database.SqlQuery<OutboxStatusRow>($"""
            SELECT "DeduplicationKey" AS "Key", "Status" AS "Status", "LastError" AS "Reason"
            FROM outbox_messages
            WHERE "DeduplicationKey" = ANY({keys})
            """).ToListAsync(ct);

        var statuses = rows.ToDictionary(r => r.Key, StringComparer.Ordinal);
        foreach (var review in reviews)
        {
            if (!statuses.TryGetValue(OutboxKey(review.Id), out var row)) continue;
            // A delivery that ended without posting keeps its reason.
            review.PrCommentStatus = row is { Status: "Sent", Reason: not null } ? "Skipped" : MapStatus(row.Status);
            review.PrCommentReason = review.PrCommentStatus is "Skipped" or "Failed" ? row.Reason : null;
        }
    }

    private static string MapStatus(string outboxStatus) => outboxStatus switch
    {
        "Pending" or "Processing" => "Queued",
        "Sent" => "Delivered",
        "DeadLetter" => "Failed",
        _ => "NotRequested"
    };
}
