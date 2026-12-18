using TrombaPortal.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class OutboxBackgroundService(
    IServiceScopeFactory scopeFactory,
    IOptions<IntegrationsOptions> options,
    ILogger<OutboxBackgroundService> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = options.Value;
        if (!opts.EnableOutboxWorker)
        {
            logger.LogInformation("OutboxBackgroundService is disabled (Integrations:EnableOutboxWorker = false).");
            return;
        }

        var interval = TimeSpan.FromSeconds(Math.Max(2, opts.PollIntervalSeconds));
        logger.LogInformation("OutboxBackgroundService started (interval = {Interval}).", interval);

        var nextSlaCheck = DateTimeOffset.MinValue;
        using var timer = new PeriodicTimer(interval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                var digestService = scope.ServiceProvider.GetRequiredService<ExecutiveDigestService>();
                await digestService.EnqueueDigestIfDueAsync(stoppingToken);
                var dispatcher = scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>();
                await dispatcher.DispatchBatchAsync(stoppingToken);
                var now = DateTimeOffset.UtcNow;
                if (now >= nextSlaCheck)
                {
                    nextSlaCheck = now.AddMinutes(5);
                    await SlaAlerts.EnqueueAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), now, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Outbox dispatch cycle failed; retrying on next tick.");
            }

            if (!await timer.WaitForNextTickAsync(stoppingToken))
            {
                break;
            }
        }
    }
}
