using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed record JobRun(Guid Id, string JobName, string Trigger, DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt, string Status, long? DurationMs, int ItemsProcessed, string? ErrorMessage);

public sealed class JobRunner(TrombaDbContext db)
{
    public static async Task InitializeAsync(TrombaDbContext db, CancellationToken ct)
    {
        await using var schema = typeof(JobRunner).Assembly.GetManifestResourceStream(
            "TrombaPortal.Modules.Integrations.Persistence.BackgroundJobs.sql")!;
        using var reader = new StreamReader(schema);
        await db.Database.ExecuteSqlRawAsync(await reader.ReadToEndAsync(ct), ct);
    }

    public IQueryable<JobRun> JobRuns => db.Database.SqlQueryRaw<JobRun>("SELECT * FROM job_runs");

    // Session locks survive individual commits, but never require a transaction across HTTP.
    public async Task<T?> RunAsync<T>(string name, long key, TimeSpan? cadence,
        Func<CancellationToken, Task<T>> work, Func<T, int> count, CancellationToken ct,
        string? trigger = null) where T : class
    {
        trigger ??= cadence.HasValue ? "Scheduled" : "Manual";
        await using var jobLock = await SessionLock.TryAcquireAsync(db, key, ct);
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid();
        if (jobLock is null)
        {
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO job_runs ("Id","JobName","Trigger","StartedAt","FinishedAt","DurationMs","Status")
                VALUES ({id},{name},{trigger},{now},{now},0,'Skipped')
                """, ct);
            return null;
        }

        // Holding this lock proves a previous Running record belongs to a stopped process.
        await db.Database.ExecuteSqlAsync($"""
            UPDATE job_runs SET "Status" = 'Failed', "FinishedAt" = {now}, "ErrorMessage" = 'Interrupted'
            WHERE "JobName" = {name} AND "FinishedAt" IS NULL
            """, ct);
        if (cadence is { } interval)
        {
            // Fixed UTC windows avoid skipping every other tick due to PeriodicTimer jitter.
            var start = now.AddTicks(-(now.UtcTicks % interval.Ticks));
            if (await JobRuns.AnyAsync(r => r.JobName == name && r.Trigger != "Manual"
                && r.Status != "Skipped" && r.ErrorMessage != "Interrupted" && r.StartedAt >= start, ct))
                return null;
        }

        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO job_runs ("Id", "JobName", "Trigger", "StartedAt", "Status")
            VALUES ({id}, {name}, {trigger}, {now}, 'Running')
            """, ct);
        var status = "Succeeded";
        string? error = null;
        var items = 0;
        try
        {
            var result = await work(ct);
            items = count(result);
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            status = "Failed";
            error = "Cancelled";
            throw;
        }
        catch (Exception ex)
        {
            status = "Failed";
            error = ex is HttpRequestException { StatusCode: { } code } ? $"HTTP {(int)code}" : ex.GetType().Name;
            throw;
        }
        finally
        {
            var finished = DateTimeOffset.UtcNow;
            await db.Database.ExecuteSqlAsync($"""
                UPDATE job_runs SET "Status" = {status}, "ErrorMessage" = {error}, "FinishedAt" = {finished},
                    "DurationMs" = {(long)(finished - now).TotalMilliseconds}, "ItemsProcessed" = {items}
                WHERE "Id" = {id};
                DELETE FROM job_runs WHERE "Id" IN (
                    SELECT "Id" FROM job_runs WHERE "JobName" = {name} AND "FinishedAt" IS NOT NULL
                    ORDER BY "StartedAt" DESC OFFSET 100
                )
                """, CancellationToken.None);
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
