using TrombaPortal.Infrastructure.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class OutboxDispatcherService(
    TrombaDbContext db,
    IEnumerable<IIntegrationEventHandler> handlers,
    IOptions<IntegrationsOptions> options,
    ILogger<OutboxDispatcherService> logger)
{
    public async Task<OutboxDispatchResponse> DispatchBatchAsync(CancellationToken ct)
    {
        var opts = options.Value;
        var now = DateTimeOffset.UtcNow;
        var batchSize = Math.Clamp(opts.BatchSize, 1, 100);
        var maxAttempts = Math.Max(1, opts.MaxAttempts);

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        var messages = await db.OutboxMessages
            .FromSqlInterpolated($"""
                SELECT * FROM outbox_messages
                WHERE "ProcessedAt" IS NULL
                  AND "NextAttemptAt" <= {now}
                  AND "AttemptCount" < {maxAttempts}
                ORDER BY "CreatedAt" ASC
                LIMIT {batchSize}
                FOR UPDATE SKIP LOCKED
                """)
            .ToListAsync(ct);

        if (messages.Count == 0)
        {
            await tx.CommitAsync(ct);
            return new OutboxDispatchResponse(0, 0, 0);
        }

        var handlerList = handlers.ToList();
        var dispatched = 0;
        var failed = 0;

        foreach (var message in messages)
        {
            try
            {
                // SLA states are surfaced in the portal only. Never forward them to external connectors.
                if (message.EventType is not (DomainEventTypes.SlaAtRisk or DomainEventTypes.SlaBreached))
                {
                    foreach (var handler in handlerList)
                        await handler.HandleAsync(message, ct);
                }

                message.ProcessedAt = DateTimeOffset.UtcNow;
                message.LastError = null;
                dispatched++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                message.AttemptCount++;
                var backoffSeconds = Math.Min(3600, (int)Math.Pow(2, message.AttemptCount) * 30);
                message.NextAttemptAt = DateTimeOffset.UtcNow.AddSeconds(backoffSeconds);
                message.LastError = ex.Message.Length > 2000 ? ex.Message[..2000] : ex.Message;
                failed++;

                logger.LogWarning(
                    ex,
                    "Outbox message {MessageId} ({EventType}) failed attempt {Attempt}/{Max}.",
                    message.Id,
                    message.EventType,
                    message.AttemptCount,
                    maxAttempts);
            }
        }

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        return new OutboxDispatchResponse(messages.Count, dispatched, failed);
    }
}
