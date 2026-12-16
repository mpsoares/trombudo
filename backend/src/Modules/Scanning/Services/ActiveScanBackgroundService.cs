using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace TrombaPortal.Modules.Scanning.Services;

public sealed class ActiveScanBackgroundService(
    IServiceScopeFactory scopeFactory,
    IOptions<ScanningOptions> options,
    ILogger<ActiveScanBackgroundService> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = options.Value;
        if (!opts.EnableBackgroundWorker)
        {
            logger.LogInformation("ActiveScanBackgroundService is disabled (Scanning:EnableBackgroundWorker = false).");
            return;
        }

        var interval = TimeSpan.FromMinutes(Math.Max(1, opts.IntervalMinutes));
        logger.LogInformation("ActiveScanBackgroundService started (interval = {Interval}).", interval);

        using var timer = new PeriodicTimer(interval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                var coordinator = scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>();
                await coordinator.RunOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Active scan cycle failed; will retry on next interval.");
            }

            if (!await timer.WaitForNextTickAsync(stoppingToken))
            {
                break;
            }
        }
    }
}
