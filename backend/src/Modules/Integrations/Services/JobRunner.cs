using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed record JobRun(Guid Id, string JobName, string Trigger, DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt, string Status, long? DurationMs, int ItemsProcessed, string? ErrorMessage,
    string? TraceParent = null);

public sealed class JobRunner(TrombaDbContext db, ILogger<JobRunner> logger)
{
    public static async Task InitializeAsync(TrombaDbContext db, CancellationToken ct)
    {
        await using var schema = typeof(JobRunner).Assembly.GetManifestResourceStream(
            "TrombaPortal.Modules.Integrations.Persistence.BackgroundJobs.sql")!;
        using var reader = new StreamReader(schema);
        await db.Database.ExecuteSqlRawAsync(await reader.ReadToEndAsync(ct), ct);
    }

    public IQueryable<JobRun> JobRuns => db.Database.SqlQueryRaw<JobRun>(
        """
        SELECT "Id", "JobName", "Trigger", "StartedAt", "FinishedAt", "Status",
               "DurationMs", "ItemsProcessed", "ErrorMessage", "TraceParent"
        FROM job_runs
        """);

    // Session locks survive individual commits, but never require a transaction across HTTP.
    public async Task<T?> RunAsync<T>(string name, long key, TimeSpan? cadence,
        Func<CancellationToken, Task<T>> work, Func<T, int> count, CancellationToken ct,
        string? trigger = null, Func<T, string?>? skippedReason = null,
        Func<T, string?>? failureReason = null, TimeSpan? minimumSpacing = null) where T : class
    {
        trigger ??= cadence.HasValue ? "Scheduled" : "Manual";
        var id = Guid.NewGuid();
        using var activity = TrombaTelemetry.ActivitySource.StartActivity($"job.{name}", ActivityKind.Internal);
        activity?.SetTag("tromba.job.name", name);
        activity?.SetTag("tromba.job.trigger", trigger);
        activity?.SetTag("tromba.job.run_id", id.ToString());
        var traceParent = activity?.Id ?? Activity.Current?.Id;

        using var logScope = logger.BeginScope(new Dictionary<string, object?>
        {
            ["JobName"] = name,
            ["RunId"] = id.ToString()
        });

        await using var jobLock = await SessionLock.TryAcquireAsync(db, key, ct);
        var now = DateTimeOffset.UtcNow;
        if (jobLock is null)
        {
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO job_runs ("Id","JobName","Trigger","StartedAt","FinishedAt","DurationMs","Status","TraceParent")
                VALUES ({id},{name},{trigger},{now},{now},0,'Skipped',{traceParent})
                """, ct);
            activity?.SetTag("tromba.job.outcome", "Skipped");
            TrombaTelemetry.RecordJobRun(name, "Skipped", trigger);
            logger.LogInformation("Job {JobName} skipped ({Outcome})", name, "Skipped");
            return null;
        }

        // Holding this lock proves a previous Running record belongs to a stopped process.
        await db.Database.ExecuteSqlAsync($"""
            UPDATE job_runs SET "Status" = 'Failed', "FinishedAt" = {now}, "ErrorMessage" = 'Interrupted'
            WHERE "JobName" = {name} AND "FinishedAt" IS NULL
            """, ct);
        // A tenant minimum applies across UTC window boundaries and to manual runs too.
        if (minimumSpacing is { } spacing && await JobRuns.AnyAsync(r => r.JobName == name
            && r.Status != "Skipped" && r.StartedAt > now - spacing, ct))
            return null;
        if (cadence is { } interval)
        {
            // Fixed UTC windows avoid skipping every other tick due to PeriodicTimer jitter.
            var start = now.AddTicks(-(now.UtcTicks % interval.Ticks));
            if (await JobRuns.AnyAsync(r => r.JobName == name && r.Trigger != "Manual"
                && r.Status != "Skipped" && r.ErrorMessage != "Interrupted" && r.StartedAt >= start, ct))
                return null;
        }

        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO job_runs ("Id", "JobName", "Trigger", "StartedAt", "Status", "TraceParent")
            VALUES ({id}, {name}, {trigger}, {now}, 'Running', {traceParent})
            """, ct);
        var status = "Succeeded";
        string? error = null;
        var items = 0;
        try
        {
            var result = await work(ct);
            if (skippedReason?.Invoke(result) is { Length: > 0 } reason)
            {
                status = "Skipped";
                error = reason;
                items = 0;
            }
            else if (failureReason?.Invoke(result) is { Length: > 0 } failure)
            {
                status = "Failed";
                error = failure;
                items = count(result);
                activity?.SetStatus(ActivityStatusCode.Error, error);
            }
            else
            {
                items = count(result);
            }
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            status = "Failed";
            error = "Cancelled";
            activity?.SetStatus(ActivityStatusCode.Error, error);
            throw;
        }
        catch (Exception ex)
        {
            status = "Failed";
            error = ex is HttpRequestException { StatusCode: { } code } ? $"HTTP {(int)code}" : ex.GetType().Name;
            activity?.SetStatus(ActivityStatusCode.Error, error);
            throw;
        }
        finally
        {
            var finished = DateTimeOffset.UtcNow;
            var durationMs = (long)(finished - now).TotalMilliseconds;
            await db.Database.ExecuteSqlAsync($"""
                UPDATE job_runs SET "Status" = {status}, "ErrorMessage" = {error}, "FinishedAt" = {finished},
                    "DurationMs" = {durationMs}, "ItemsProcessed" = {items}
                WHERE "Id" = {id};
                DELETE FROM job_runs WHERE "Id" IN (
                    SELECT "Id" FROM job_runs WHERE "JobName" = {name} AND "FinishedAt" IS NOT NULL
                    ORDER BY "StartedAt" DESC OFFSET 100
                )
                """, CancellationToken.None);
            activity?.SetTag("tromba.job.outcome", status);
            activity?.SetTag("tromba.job.items_processed", items);
            TrombaTelemetry.RecordJobRun(name, status, trigger);
            logger.LogInformation("Job {JobName} finished with {Outcome} in {DurationMs}ms ({ItemsProcessed} items)",
                name, status, durationMs, items);
        }
    }
}

internal sealed class SessionLock(TrombaDbContext db, long key) : IAsyncDisposable
{
    internal static async Task<SessionLock?> TryAcquireAsync(TrombaDbContext db, long key, CancellationToken ct)
    {
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            if (await db.Database.SqlQuery<bool>($"SELECT pg_try_advisory_lock({key}) AS \"Value\"").SingleAsync(ct))
                return new SessionLock(db, key);
        }
        catch
        {
            await db.Database.CloseConnectionAsync();
            throw;
        }
        await db.Database.CloseConnectionAsync();
        return null;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock({key})", CancellationToken.None);
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }
}
