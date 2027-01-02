using System.Security.Claims;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services;
using TrombaPortal.Modules.Scanning.Reviews;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using TrombaPortal.Modules.Scanning.Services.PackageScoring;
using TrombaPortal.Modules.Scanning.Services.Watchlist;

namespace TrombaPortal.Api;

internal sealed record PortalJob(string Name, bool Enabled, TimeSpan Interval, bool RunOnStartup)
{
    public bool CanRunManually => Name is "FeedSync" or "ActiveScan" or "ReportsDigest" or "ReportGenerator" or "ReportCleanup"
        or "PackageHealthSync" or "PackageScoreSync" or "LicenseEvaluation" or "CraDeadlines" or "UserEmails" or "WatchlistSync" or "AiReviewCleanup";
}

internal sealed record QueuedPortalJob(PortalJob Job, string Trigger);

internal sealed class PortalJobs(IConfiguration configuration, InstallationPolicy? policy = null) : IReportGenerationNotifier, IActiveScanNotifier, ILicenseEvaluationNotifier, IWatchlistSyncNotifier, IPackageScoreNotifier
{
    internal bool Permitted(PortalJob job) => (policy?.Allows(ModuleAccess.ForJob(job.Name)) ?? true)
        && (job.Name != "ReportsDigest" || policy?.Allows("integrations") != false);
    internal readonly Channel<QueuedPortalJob> Manual = Channel.CreateBounded<QueuedPortalJob>(32);
    /// <summary>
    /// Scoring waits minutes for other servers. In its own queue, it does not hold up the vulnerability check after an import. One place
    /// is enough: a run scores everything that is new when it starts.
    /// </summary>
    internal readonly Channel<QueuedPortalJob> Scoring = Channel.CreateBounded<QueuedPortalJob>(1);

    private ChannelWriter<QueuedPortalJob> QueueOf(PortalJob job) => (job.Name == "PackageScoreSync" ? Scoring : Manual).Writer;

    internal PortalJob[] Schedules { get; } =
    [
        Hours(configuration, "FeedSync", 6, true, true),
        Hours(configuration, "ActiveScan", 6, true, false),
        Hours(configuration, "ReportsDigest", 168, false, false),
        new("OutboxDispatcher", configuration.GetValue("BackgroundJobs:OutboxDispatcher:Enabled", true),
            TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("BackgroundJobs:OutboxDispatcher:PollSeconds", 30), 1, 86400)), true),
        new("SlaAlerts", configuration.GetValue("BackgroundJobs:SlaAlerts:Enabled", true),
            TimeSpan.FromMinutes(Math.Clamp(configuration.GetValue("BackgroundJobs:SlaAlerts:IntervalMinutes", 5), 1, 1440)), true),
        new("CraDeadlines", configuration.GetValue("BackgroundJobs:CraDeadlines:Enabled", true),
            TimeSpan.FromMinutes(Math.Clamp(configuration.GetValue("BackgroundJobs:CraDeadlines:IntervalMinutes", 15), 1, 60)), true),
        new("UserEmails", configuration.GetValue("BackgroundJobs:UserEmails:Enabled", true),
            TimeSpan.FromMinutes(Math.Clamp(configuration.GetValue("BackgroundJobs:UserEmails:IntervalMinutes", 5), 1, 60)), true),
        new("ReportGenerator", configuration.GetValue("BackgroundJobs:ReportGenerator:Enabled", true),
            TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("BackgroundJobs:ReportGenerator:PollSeconds", 15), 1, 3600)), true),
        Hours(configuration, "ReportCleanup", 24, true, false),
        Hours(configuration, "AiReviewCleanup", 24, true, false),
        Hours(configuration, "PackageHealthSync", 6, true, false),
        Hours(configuration, "PackageScoreSync", 12, true, false),
        Hours(configuration, "LicenseEvaluation", 6, true, false),
        Hours(configuration, "WatchlistSync", 6, true, false)
    ];

    public void NotifyQueued()
    {
        var job = Schedules.Single(j => j.Name == "ReportGenerator");
        if (job.Enabled && Permitted(job))
        {
            Manual.Writer.TryWrite(new QueuedPortalJob(job, "Manual"));
        }
    }

    bool IActiveScanNotifier.Requested(string trigger)
    {
        var job = Schedules.Single(j => j.Name == "ActiveScan");
        return job.Enabled && Manual.Writer.TryWrite(new QueuedPortalJob(job, trigger));
    }

    bool ILicenseEvaluationNotifier.Requested(string trigger)
    {
        var job = Schedules.Single(j => j.Name == "LicenseEvaluation");
        return job.Enabled && Manual.Writer.TryWrite(new QueuedPortalJob(job, trigger));
    }

    bool IPackageScoreNotifier.Requested(string trigger)
    {
        var job = Schedules.Single(j => j.Name == "PackageScoreSync");
        return job.Enabled && QueueOf(job).TryWrite(new QueuedPortalJob(job, trigger));
    }

    bool IWatchlistSyncNotifier.Requested(string trigger)
    {
        var job = Schedules.Single(j => j.Name == "WatchlistSync");
        return job.Enabled && Permitted(job) && Manual.Writer.TryWrite(new QueuedPortalJob(job, trigger));
    }

    private static PortalJob Hours(IConfiguration config, string name, int hours, bool enabled, bool startup)
    {
        var settings = config.GetSection("BackgroundJobs:" + name);
        return new(name, settings.GetValue("Enabled", enabled),
            TimeSpan.FromHours(Math.Clamp(settings.GetValue("IntervalHours", hours), 1, 720)),
            settings.GetValue("RunOnStartup", startup));
    }

    /// <summary>
    /// How old the vulnerability data behind the findings is. Only an active scan applies feed data to findings, so its last
    /// success is the date that counts. A run cut off by a restart is not a feed failure.
    /// </summary>
    private async Task<VulnerabilityDataStatusResponse> GetVulnerabilityDataStatusAsync(JobRunner runner, CancellationToken ct)
    {
        var scans = runner.JobRuns.Where(r => r.JobName == "ActiveScan");
        var lastCheckedAt = await scans.Where(r => r.Status == "Succeeded").MaxAsync(r => (DateTimeOffset?)r.StartedAt, ct);
        var completed = runner.JobRuns.Where(r => (r.Status == "Succeeded" || r.Status == "Failed")
            && (r.ErrorMessage == null || (r.ErrorMessage != "Interrupted" && r.ErrorMessage != "Cancelled")));
        var lastScan = await completed.Where(r => r.JobName == "ActiveScan").OrderByDescending(r => r.StartedAt).FirstOrDefaultAsync(ct);
        var lastSync = await completed.Where(r => r.JobName == "FeedSync").OrderByDescending(r => r.StartedAt).FirstOrDefaultAsync(ct);

        // A scan that succeeded after a failed download fetched the feeds itself.
        var failure = lastScan is { Status: "Failed" } ? lastScan
            : lastSync is { Status: "Failed" } && !(lastCheckedAt > lastSync.StartedAt) ? lastSync
            : null;
        var staleAfter = Schedules.Single(j => j.Name == "ActiveScan").Interval * 2;
        var status = lastCheckedAt is null ? VulnerabilityDataStatus.NeverChecked
            : DateTimeOffset.UtcNow - lastCheckedAt > staleAfter ? VulnerabilityDataStatus.Stale
            : failure is not null ? VulnerabilityDataStatus.UpdateFailed
            : VulnerabilityDataStatus.Current;
        return new VulnerabilityDataStatusResponse(status, lastCheckedAt, failure?.StartedAt, staleAfter.TotalHours);
    }

    internal static void Map(WebApplication app)
    {
        // Every signed-in user reads findings, so every signed-in user may know how old they are. Error details stay Admin-only.
        app.MapGet("/api/v1/scanning/data-status", (PortalJobs jobs, JobRunner runner, CancellationToken ct) =>
                jobs.GetVulnerabilityDataStatusAsync(runner, ct))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetVulnerabilityDataStatus")
            .WithTags("Scanning");

        var group = app.MapGroup("/api/v1/admin/jobs").RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Jobs");
        group.MapGet("", async (PortalJobs jobs, JobRunner runner, TrombaDbContext db, CancellationToken ct) =>
        {
            var history = await runner.JobRuns.OrderByDescending(r => r.StartedAt).ToArrayAsync(ct);
            var schedules = jobs.Schedules.Select(j =>
            {
                var runs = history.Where(r => r.JobName == j.Name);
                var running = runs.FirstOrDefault(r => r.Status == "Running");
                var latest = running ?? runs.FirstOrDefault();
                return new JobSummary(j.Name, j.Enabled && jobs.Permitted(j), j.Interval, latest?.StartedAt, latest?.Status,
                    latest?.DurationMs, latest?.ErrorMessage, running is not null, j.CanRunManually && jobs.Permitted(j));
            }).ToArray();
            var counts = await db.Database.SqlQueryRaw<OutboxCounts>("""
                SELECT count(*) FILTER (WHERE "Status" = 'Pending') AS "Pending",
                       count(*) FILTER (WHERE "Status" = 'DeadLetter') AS "DeadLetter" FROM outbox_messages
                """).SingleAsync(ct);
            return new JobDashboard(schedules, counts);
        }).WithName("ListJobs");
        group.MapGet("/runs", async (JobRunner runner, string? name, int? limit, bool? hideEmpty, CancellationToken ct) =>
        {
            var query = runner.JobRuns;
            if (name is not null) query = query.Where(r => r.JobName == name);
            // Pollers run every few seconds and mostly find nothing. Those runs would push real failures off the list.
            if (hideEmpty == true) query = query.Where(r => r.Status != "Succeeded" || r.ItemsProcessed > 0);
            return await query.OrderByDescending(r => r.StartedAt).Take(Math.Clamp(limit ?? 50, 1, 200)).ToListAsync(ct);
        }).WithName("ListJobRuns");
        group.MapPost("/{jobName}/run", async (string jobName, PortalJobs jobs, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct) =>
        {
            var job = jobs.Schedules.SingleOrDefault(j => j.Name.Equals(jobName, StringComparison.OrdinalIgnoreCase));
            if (job is not { CanRunManually: true })
                return Results.Problem(statusCode: 404, title: "Unknown manual job");
            if (!jobs.Permitted(job)) return Results.Problem(statusCode: 403, title: "Module unavailable for this installation");
            if (!jobs.QueueOf(job).TryWrite(new QueuedPortalJob(job, "Manual")))
                return Results.Problem(statusCode: 429, title: "Manual job queue is full");

            var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = actor,
                Action = "Admin.JobRunRequested",
                EntityType = "BackgroundJob",
                EntityId = job.Name,
                DetailsJson = JsonSerializer.Serialize(new { jobName = job.Name, trigger = "Manual" }),
                Timestamp = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync(ct);
            return Results.Accepted();
        }).WithName("RunJob").Produces(202).ProducesProblem(404).ProducesProblem(429);
    }

    private sealed record JobSummary(string JobName, bool Enabled, TimeSpan Interval, DateTimeOffset? LastRunAt,
        string? LastStatus, long? LastDurationMs, string? LastError, bool IsRunning, bool CanRunManually);
    private sealed record OutboxCounts(long Pending, long DeadLetter);
    private sealed record JobDashboard(JobSummary[] Jobs, OutboxCounts Outbox);
}

internal enum VulnerabilityDataStatus { Current, UpdateFailed, Stale, NeverChecked }

/// <param name="Status">Whether findings were checked against the vulnerability feeds recently enough to trust.</param>
/// <param name="LastCheckedAt">Start of the last successful active scan, or null when none is on record.</param>
/// <param name="LastFailedAt">The failed refresh that has not been followed by a success, if any.</param>
/// <param name="StaleAfterHours">Two active scan intervals.</param>
internal sealed record VulnerabilityDataStatusResponse(VulnerabilityDataStatus Status, DateTimeOffset? LastCheckedAt,
    DateTimeOffset? LastFailedAt, double StaleAfterHours);

internal sealed class PortalWorker(PortalJobs jobs, IServiceScopeFactory scopes, ILogger<PortalWorker> logger)
    : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(jobs.Schedules.Where(job => job.Enabled).Select(job => LoopAsync(job, stoppingToken))
            .Append(QueuedAsync(jobs.Manual, stoppingToken)).Append(QueuedAsync(jobs.Scoring, stoppingToken)));

    private async Task QueuedAsync(Channel<QueuedPortalJob> queue, CancellationToken ct)
    {
        await foreach (var queued in queue.Reader.ReadAllAsync(ct))
            await RunAsync(queued.Job, queued.Trigger, ct);
    }

    private async Task LoopAsync(PortalJob job, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(job.Interval);
        if (job.RunOnStartup) await RunAsync(job, "Scheduled", ct);
        while (await timer.WaitForNextTickAsync(ct))
            await RunAsync(job, "Scheduled", ct);
    }

    private async Task RunAsync(PortalJob job, string trigger, CancellationToken ct)
    {
        // Expiring suppressions is core work even when SLA notifications are disabled.
        if (job.Name != "SlaAlerts" && !jobs.Permitted(job)) return;
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var sp = scope.ServiceProvider;
            var runner = sp.GetRequiredService<JobRunner>();
            TimeSpan? cadence = trigger is "Manual" or "SbomImport" or "ScanUploaded" or "PolicyChange" or "ReleaseCreated" or "WatchlistRuleChanged" ? null : job.Interval;
            switch (job.Name)
            {
                case "FeedSync":
                    var sync = await runner.RunAsync(job.Name, AdvisoryLockKeys.FeedSync, cadence,
                        async token => new { Count = await sp.GetRequiredService<FeedSyncService>().RefreshAsync(token) },
                        r => r.Count, ct);
                    var scan = jobs.Schedules.Single(j => j.Name == "ActiveScan");
                    if (sync is not null && scan.Enabled)
                        await RunAsync(scan, "PostFeedSync", ct);
                    break;
                case "ActiveScan":
                    await sp.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(ct, cadence, trigger);
                    break;
                case "OutboxDispatcher":
                    await sp.GetRequiredService<OutboxDispatcherService>().TryDispatchAsync(cadence, ct);
                    break;
                case "ReportsDigest":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.ReportsDigest, cadence,
                        token => sp.GetRequiredService<ExecutiveDigestService>().SendNowAsync("system:reports", token),
                        _ => 1, ct);
                    break;
                case "SlaAlerts":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.SlaAlerts, cadence, async token =>
                    {
                        var db = sp.GetRequiredService<TrombaDbContext>();
                        var now = DateTimeOffset.UtcNow;
                        // An approval expires without anyone saving a change, so its findings are opened here.
                        var opened = await ApprovedSuppressions.ReopenEndedAsync(db, null, now, token);
                        return new { Count = opened + (jobs.Permitted(job) ? await SlaAlerts.EnqueueAsync(db, now, token) : 0) };
                    }, r => r.Count, ct);
                    break;
                case "CraDeadlines":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.CraDeadlines, cadence, async token =>
                        new
                        {
                            Count = await sp.GetRequiredService<CraDeadlineAlerts>().EnqueueAsync(DateTimeOffset.UtcNow, token)
                                + await sp.GetRequiredService<ExploitationAlerts>().EnqueueAsync(token)
                        },
                        r => r.Count, ct);
                    break;
                case "UserEmails":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.UserEmails, cadence, async token =>
                        new { Count = await sp.GetRequiredService<ReviewEmails>().EnqueueAsync(checkLicenses: cadence is null, token) },
                        r => r.Count, ct);
                    break;
                case "ReportGenerator":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.ReportGenerator, cadence, async token =>
                        new { Count = await sp.GetRequiredService<ReportJobService>().GeneratePendingAsync(token) },
                        r => r.Count, ct);
                    break;
                case "AiReviewCleanup":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.AiReviewCleanup, cadence, async token =>
                        new { Count = await sp.GetRequiredService<ReviewFindings>().PurgeAsync(false, token) },
                        r => r.Count, ct);
                    break;
                case "ReportCleanup":
                    await runner.RunAsync(job.Name, AdvisoryLockKeys.ReportCleanup, cadence, async token =>
                        new { Count = await sp.GetRequiredService<ReportJobService>().CleanupExpiredAsync(token) },
                        r => r.Count, ct);
                    break;
                case "PackageHealthSync":
                    await sp.GetRequiredService<PackageHealthSyncService>().RunOnceAsync(ct, cadence, trigger);
                    break;
                case "PackageScoreSync":
                    await sp.GetRequiredService<PackageScoreSyncService>().RunOnceAsync(ct, cadence, trigger);
                    break;
                case "LicenseEvaluation":
                    await sp.GetRequiredService<LicenseEvaluationCoordinator>().RunOnceAsync(ct, cadence, trigger);
                    break;
                case "WatchlistSync":
                    await sp.GetRequiredService<WatchlistSyncService>().RunOnceAsync(ct, cadence, trigger);
                    break;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            logger.LogError("Job {Job} failed ({ExceptionType})", job.Name, ex.GetType().Name);
        }
    }
}
