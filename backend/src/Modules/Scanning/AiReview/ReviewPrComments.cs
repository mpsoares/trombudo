using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static class ReviewPrComments
{
    public static string OutboxKey(Guid reviewId) => $"ai-pr-comment:{reviewId:N}";

    public static bool MatchesBinding(ProjectAiReviewSettings? project, string? provider, string? pullRequestId, string? repositoryId) =>
        project is { PostPrComments: true }
        && !string.IsNullOrWhiteSpace(project.AzureRepositoryProject)
        && !string.IsNullOrWhiteSpace(project.AzureRepositoryId)
        && string.Equals(provider, "AzureDevOps", StringComparison.Ordinal)
        && int.TryParse(pullRequestId, NumberStyles.None, CultureInfo.InvariantCulture, out var prId)
        && prId > 0
        && string.Equals(repositoryId?.Trim(), project.AzureRepositoryId.Trim(), StringComparison.OrdinalIgnoreCase);

    public static void EnqueueIfEligible(TrombaDbContext db, AiReview review, ProjectAiReviewSettings? project, string? traceParent)
    {
        if (review.Status is not ("Completed" or "CachedHit" or "Failed")) return;
        if (!MatchesBinding(project, review.Provider, review.PullRequestId, review.RepositoryId)) return;

        var now = review.CompletedAt ?? DateTimeOffset.UtcNow;
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = Guid.NewGuid(),
            EventType = DomainEventTypes.AiPrReviewCompleted,
            ProjectId = review.ProjectId,
            DeduplicationKey = OutboxKey(review.Id),
            PayloadJson = JsonSerializer.Serialize(new { reviewId = review.Id }),
            CreatedAt = now,
            NextAttemptAt = now,
            TraceParent = traceParent
        });
    }

    private sealed record OutboxStatusRow(string Key, string Status);

    public static async Task PopulateStatusesAsync(TrombaDbContext db, IReadOnlyCollection<AiReview> reviews, CancellationToken ct)
    {
        if (reviews.Count == 0) return;

        var keys = reviews.Select(r => OutboxKey(r.Id)).ToArray();
        var rows = await db.Database.SqlQuery<OutboxStatusRow>($"""
            SELECT "DeduplicationKey" AS "Key", "Status" AS "Status"
            FROM outbox_messages
            WHERE "DeduplicationKey" = ANY({keys})
            """).ToListAsync(ct);

        var statuses = rows.ToDictionary(r => r.Key, r => MapStatus(r.Status), StringComparer.Ordinal);
        foreach (var review in reviews)
        {
            review.PrCommentStatus = statuses.TryGetValue(OutboxKey(review.Id), out var status)
                ? status : "NotRequested";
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
