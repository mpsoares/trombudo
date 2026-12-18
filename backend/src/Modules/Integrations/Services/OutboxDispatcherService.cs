using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class OutboxDispatcherService(
    TrombaDbContext db,
    JobRunner jobs,
    AzureDevOpsConnector azure,
    IOptions<IntegrationsOptions> options,
    ILogger<OutboxDispatcherService> logger)
{
    public const long AdvisoryLockKey = 728391046L;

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

    private sealed record Claim(Guid Id, string Destination, int MaxAttempts);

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
                "MaxAttempts" = CASE WHEN m."AttemptCount" = 0 THEN {Math.Max(1, options.Value.MaxAttempts)}
                                     ELSE m."MaxAttempts" END
            FROM due WHERE m."Id" = due."Id" RETURNING m."Id", m."Destination", m."MaxAttempts"
            """).ToListAsync(ct);

        var dispatched = 0;
        var failed = 0;
        foreach (var claim in claims)
        {
            var id = claim.Id;
            ct.ThrowIfCancellationRequested();
            var message = await db.OutboxMessages.SingleOrDefaultAsync(m => m.Id == id && m.ProcessedAt == null, ct);
            if (message is null) continue;
            try
            {
                await using var gate = claim.Destination == "AzureDevOps" ? await azure.AcquireAsync(ct) : null;
                switch (claim.Destination)
                {
                    case "AzureDevOps":
                        await azure.HandleAsync(message, ct);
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
                    UPDATE outbox_messages SET "Status" = 'Sent', "ProcessedAt" = now(), "LastError" = NULL
                    WHERE "Id" = {id}
                    """, ct);
                await tx.CommitAsync(ct);
                dispatched++;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // Never flush a failed handler's tracked changes alongside the next delivery.
                db.ChangeTracker.Clear();
                var attempts = message.AttemptCount + 1;
                var terminal = attempts >= claim.MaxAttempts || ex is NotSupportedException;
                var next = terminal ? DateTimeOffset.UtcNow
                    : DateTimeOffset.UtcNow.AddSeconds(Math.Min(3600, 30 * Math.Pow(2, attempts)));
                var reason = ex switch
                {
                    HttpRequestException { StatusCode: { } status } => $"HTTP {(int)status}",
                    HttpRequestException => "Network failure",
                    OperationCanceledException => "Delivery timed out",
                    CryptographicException => "Credential unavailable",
                    NotSupportedException => "Unsupported destination",
                    _ => "Delivery failed"
                };
                var state = terminal ? "DeadLetter" : "Pending";
                await db.Database.ExecuteSqlAsync($"""
                    UPDATE outbox_messages SET "AttemptCount" = {attempts}, "NextAttemptAt" = {next},
                        "LastError" = {reason}, "Status" = {state}
                    WHERE "Id" = {id} AND "ProcessedAt" IS NULL
                    """, ct);
                logger.LogWarning("Outbox {MessageId} failed attempt {Attempt} ({Reason})", id, attempts, reason);
                failed++;
            }
            db.ChangeTracker.Clear();
        }
        return new OutboxDispatchResponse(dispatched + failed, dispatched, failed);
    }
}
