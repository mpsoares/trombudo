using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>Thrown when an outbox delivery cannot succeed on retry and should move directly to DeadLetter with its message.</summary>
internal sealed class PermanentOutboxException(string message) : Exception(message);

public sealed class OutboxDispatcherService(
    TrombaDbContext db,
    JobRunner jobs,
    AzureDevOpsConnector azure,
    GitHubIssueService github,
    IEnumerable<IPullRequestCommentPoster> prCommentPosters,
    EmailReminders email,
    IEnumerable<IUserEmailSender> userEmail,
    IOptions<IntegrationsOptions> options,
    ILogger<OutboxDispatcherService> logger)
{
    public const long AdvisoryLockKey = AdvisoryLockKeys.OutboxDispatcher;

    public async Task<OutboxDispatchResponse> DispatchBatchAsync(CancellationToken ct) =>
        await TryDispatchAsync(null, ct) ?? new OutboxDispatchResponse(0, 0, 0);

    public Task<OutboxDispatchResponse?> TryDispatchAsync(TimeSpan? cadence, CancellationToken ct) =>
        jobs.RunAsync("OutboxDispatcher", AdvisoryLockKey, cadence, DispatchLockedAsync, r => r.Claimed, ct);

    public IQueryable<DeadLetter> DeadLetters => db.Database.SqlQueryRaw<DeadLetter>("""
        SELECT "Id", "EventType", "ProjectId", "Destination", "CreatedAt", "AttemptCount",
               "LastError", "Status", "MaxAttempts", "IdempotencyKey", "NextAttemptAt"
        FROM outbox_messages WHERE "Status" = 'DeadLetter'
        """);

    public async Task<bool> RetryAsync(Guid id, CancellationToken ct) =>
        await db.Database.ExecuteSqlAsync($"""
            UPDATE outbox_messages SET "Status" = 'Pending', "AttemptCount" = 0,
                "NextAttemptAt" = now(), "LastError" = NULL
            WHERE "Id" = {id} AND "Status" = 'DeadLetter'
            """, ct) == 1;

    private sealed record Claim(Guid Id, string Destination, int MaxAttempts, string? TraceParent);
    private sealed record DeadLetterDestinationCount(string Destination, long Count);

    public async Task RefreshOutboxMetricsAsync(CancellationToken ct)
    {
        var oldestAge = await db.Database.SqlQueryRaw<double>("""
            SELECT COALESCE(EXTRACT(EPOCH FROM (now() - MIN("CreatedAt")))::double precision, 0.0) AS "Value"
            FROM outbox_messages WHERE "Status" = 'Pending' AND "ProcessedAt" IS NULL
            """).SingleAsync(ct);

        var deadCounts = await db.Database.SqlQueryRaw<DeadLetterDestinationCount>("""
            SELECT "Destination", count(*) AS "Count"
            FROM outbox_messages WHERE "Status" = 'DeadLetter'
            GROUP BY "Destination"
            """).ToListAsync(ct);

        var map = deadCounts.ToDictionary(d => d.Destination, d => d.Count, StringComparer.Ordinal);
        TrombaTelemetry.UpdateOutboxSnapshot(oldestAge, map);
    }

    private async Task<OutboxDispatchResponse> DispatchLockedAsync(CancellationToken ct)
    {
        // A single atomic statement commits before the first network call. The session lock
        // excludes live claimants, so Processing rows left by a crashed worker are safe to reclaim.
        var claims = await db.Database.SqlQuery<Claim>($"""
            WITH due AS (
                SELECT "Id" FROM outbox_messages
                WHERE "ProcessedAt" IS NULL AND "Status" IN ('Pending', 'Processing') AND "NextAttemptAt" <= now()
                ORDER BY "CreatedAt", "Id" LIMIT {Math.Clamp(options.Value.BatchSize, 1, 100)}
                FOR UPDATE SKIP LOCKED
            )
            UPDATE outbox_messages AS m SET "Status" = 'Processing',
                "MaxAttempts" = CASE WHEN m."AttemptCount" > 0 THEN m."MaxAttempts"
                                     WHEN m."Destination" = 'Email' THEN {EmailReminders.MaxAttempts}
                                     ELSE {Math.Max(1, options.Value.MaxAttempts)} END
            FROM due WHERE m."Id" = due."Id" RETURNING m."Id", m."Destination", m."MaxAttempts", m."TraceParent"
            """).ToListAsync(ct);

        var dispatched = 0;
        var failed = 0;
        EmailException? mailServerFailure = null;
        foreach (var claim in claims)
        {
            var id = claim.Id;
            ct.ThrowIfCancellationRequested();
            var message = await db.OutboxMessages.SingleOrDefaultAsync(m => m.Id == id && m.ProcessedAt == null, ct);
            if (message is null) continue;

            ActivityLink[]? links = null;
            if (!string.IsNullOrWhiteSpace(claim.TraceParent)
                && ActivityContext.TryParse(claim.TraceParent, null, out var originContext))
            {
                links = [new ActivityLink(originContext)];
            }

            using var dispatchSpan = TrombaTelemetry.ActivitySource.StartActivity(
                "outbox.dispatch",
                ActivityKind.Consumer,
                parentContext: Activity.Current?.Context ?? default,
                tags:
                [
                    new KeyValuePair<string, object?>("messaging.system", "tromba.outbox"),
                    new KeyValuePair<string, object?>("messaging.destination.name", claim.Destination),
                    new KeyValuePair<string, object?>("tromba.outbox.event_type", message.EventType)
                ],
                links: links);

            try
            {
                string? note = null;
                var external = IntegrationRouting.Destinations.Contains(claim.Destination);
                await using var gate = external ? await WorkItemService.AcquireAsync(db, TimeSpan.FromSeconds(10), ct) : null;
                // Read under the lock: a change of provider needs the same lock, so it cannot happen between here and the send.
                var provider = external ? await IntegrationRouting.CurrentAsync(db, ct) : null;
                if (provider is not null && !IntegrationRouting.IsCurrent(provider, claim.Destination, message.PayloadJson))
                    throw new PermanentOutboxException(IntegrationRouting.DestinationChanged);
                switch (claim.Destination)
                {
                    case "GitHubIssue":
                        await github.HandleAsync(provider!, message, ct);
                        break;
                    case "GitHubPrComment":
                        try
                        {
                            await prCommentPosters.Single(p => p.Provider == GitHubPrCommentPoster.ProviderName).PostAsync(message, ct);
                        }
                        catch (DeliverySkippedException skipped)
                        {
                            note = skipped.Message;
                        }
                        break;
                    case "AzureDevOps":
                        await azure.HandleAsync(message, ct);
                        break;
                    case "AzureDevOpsPrComment":
                        await prCommentPosters.Single(p => p.Provider == AzureDevOpsPrCommentPoster.ProviderName).PostAsync(message, ct);
                        break;
                    case "Email":
                        // One dead mail server costs one timeout per batch and not one per contact.
                        if (mailServerFailure is not null) throw mailServerFailure;
                        var user = userEmail.SingleOrDefault(s => s.EventType == message.EventType);
                        if (!await (user?.SendAsync(message, ct) ?? email.SendAsync(message, ct))) note = "No longer needed";
                        break;
                    case "Portal":
                        break;
                    default:
                        throw new NotSupportedException();
                }
                // Persist any work-item links and audit record atomically with the acknowledgement.
                await using var tx = await db.Database.BeginTransactionAsync(ct);
                await db.SaveChangesAsync(ct);
                await db.Database.ExecuteSqlAsync($"""
                    UPDATE outbox_messages SET "Status" = 'Sent', "ProcessedAt" = now(), "LastError" = {note}
                    WHERE "Id" = {id}
                    """, ct);
                await tx.CommitAsync(ct);
                dispatchSpan?.SetTag("tromba.outbox.outcome", "Sent");
                if (claim.Destination is "GitHubIssue" or "GitHubPrComment") TrombaTelemetry.RecordGitHubDelivery(claim.Destination, "sent");
                dispatched++;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // Never flush a failed handler's tracked changes alongside the next delivery.
                db.ChangeTracker.Clear();
                var attempts = message.AttemptCount + 1;
                if (ex is EmailException { IsServer: true } serverFailure) mailServerFailure = serverFailure;
                var terminal = attempts >= claim.MaxAttempts
                    || ex is NotSupportedException or PermanentOutboxException or EmailException { IsPermanent: true }
                        or GitHubException { Failure: GitHubFailure.Blocked or GitHubFailure.Rejected or GitHubFailure.Uncertain };
                var next = terminal ? DateTimeOffset.UtcNow
                    : DateTimeOffset.UtcNow.AddSeconds(Math.Min(3600, 30 * Math.Pow(2, attempts)));
                if (!terminal && ex is GitHubException { RetryAt: { } retryAt } && retryAt > next) next = retryAt;
                var (reason, metricReason) = ex switch
                {
                    PermanentOutboxException => (ex.Message, "other"),
                    EmailException => (ex.Message, "email"),
                    DeliveryBusyException => (ex.Message, "other"),
                    GitHubException gh => (gh.Message, gh.Failure switch
                    {
                        GitHubFailure.Unavailable => "network",
                        GitHubFailure.Rejected or GitHubFailure.RateLimited => "http",
                        _ => "other"
                    }),
                    HttpRequestException { StatusCode: { } status } => ($"HTTP {(int)status}", "http"),
                    HttpRequestException => ("Network failure", "network"),
                    OperationCanceledException => ("Delivery timed out", "timeout"),
                    CryptographicException => ("Credential unavailable", "credential"),
                    NotSupportedException => ("Unsupported destination", "other"),
                    _ => ("Delivery failed", "other")
                };
                var state = terminal ? "DeadLetter" : "Pending";
                await db.Database.ExecuteSqlAsync($"""
                    UPDATE outbox_messages SET "AttemptCount" = {attempts}, "NextAttemptAt" = {next},
                        "LastError" = {reason}, "Status" = {state}
                    WHERE "Id" = {id} AND "ProcessedAt" IS NULL
                    """, ct);
                if (claim.Destination is "AzureDevOps" or "AzureDevOpsPrComment")
                {
                    TrombaTelemetry.RecordAzdoRetry(metricReason);
                }
                else if (claim.Destination is "GitHubIssue" or "GitHubPrComment")
                {
                    TrombaTelemetry.RecordGitHubDelivery(claim.Destination, state == "DeadLetter" ? "failed" : "retry");
                }
                dispatchSpan?.SetStatus(ActivityStatusCode.Error, reason);
                dispatchSpan?.SetTag("tromba.outbox.outcome", state);
                logger.LogWarning("Outbox {MessageId} failed attempt {Attempt} ({Reason}, {Outcome})", id, attempts, reason, state);
                failed++;
            }
            db.ChangeTracker.Clear();
        }
        await RefreshOutboxMetricsAsync(ct);
        return new OutboxDispatchResponse(dispatched + failed, dispatched, failed);
    }
}
