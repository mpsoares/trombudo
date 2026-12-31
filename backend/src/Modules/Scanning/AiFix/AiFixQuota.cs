using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Scanning.Reviews;

namespace TrombaPortal.Modules.Scanning.AiFix;

internal sealed record AiFixReservation(
    Guid Id,
    Guid UserId,
    DateOnly UtcDay,
    DateOnly UtcMonth,
    long ReservedInputTokens,
    long ReservedOutputTokens,
    DateTimeOffset AdmittedAtUtc)
{
    public long TotalTokens => ReservedInputTokens + ReservedOutputTokens;
}

internal enum AiFixAdmissionStatus
{
    Admitted,
    Busy,
    Unconfigured,
    NoBudget,
    UserQuotaExceeded,
    GlobalQuotaExceeded,
    DailyLimitExceeded
}

internal sealed record AiFixAdmissionResult(
    AiFixAdmissionStatus Status,
    AiFixReservation? Reservation,
    AiReviewSettings? Settings,
    string? EffectiveModel,
    long UserMonthlyLimit);

/// <summary>
/// Single-replica admission and reservation coordinator for Portal AI Fix.
/// Checks both UTC monthly pools and the developer's UTC daily request count under one short lock,
/// never holds the lock across network I/O, and keeps reservations counted if ledger persistence fails.
/// </summary>
internal sealed class AiFixQuotaCoordinator(TimeProvider clock, AiReviewOptions options)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly HashSet<Guid> _busyUsers = [];
    private readonly Dictionary<Guid, AiFixReservation> _reservations = [];

    public async Task<(long UserTokens, long GlobalTokens, int DailyRequests)> SnapshotUsageAsync(
        TrombaDbContext db, Guid userId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var day = DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime);
            var month = new DateOnly(day.Year, day.Month, 1);
            return await ReadUsageAsync(db, userId, day, month, ct);
        }
        finally
        {
            _gate.Release();
        }
    }

    // Both callers hold the admission gate until the ledger and reservations have been counted.
    private async Task<(long UserTokens, long GlobalTokens, int DailyRequests)> ReadUsageAsync(
        TrombaDbContext db, Guid userId, DateOnly utcDay, DateOnly utcMonth, CancellationToken ct)
    {
        var monthStart = new DateTimeOffset(utcMonth.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextMonthStart = new DateTimeOffset(utcMonth.AddMonths(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var dayStart = new DateTimeOffset(utcDay.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextDayStart = new DateTimeOffset(utcDay.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));

        var totals = await db.AiFixUsageLogs.AsNoTracking()
            .Where(x => x.OccurredAtUtc >= monthStart && x.OccurredAtUtc < nextMonthStart)
            .GroupBy(_ => 1)
            .Select(g => new
            {
                GlobalTokens = g.Sum(x => (long)x.InputTokens + x.OutputTokens),
                UserTokens = g.Where(x => x.UserId == userId).Sum(x => (long)x.InputTokens + x.OutputTokens),
                Requests = g.Count(x => x.UserId == userId && x.OccurredAtUtc >= dayStart
                    && x.OccurredAtUtc < nextDayStart && x.Outcome != "QuotaExceeded")
            })
            .SingleOrDefaultAsync(ct);

        var (userReserved, globalReserved, dayReserved) = ComputeReserved(userId, utcDay, utcMonth);
        return ((totals?.UserTokens ?? 0L) + userReserved, (totals?.GlobalTokens ?? 0L) + globalReserved,
            (totals?.Requests ?? 0) + dayReserved);
    }

    public async Task<AiFixAdmissionResult> TryAdmitAsync(
        TrombaDbContext db,
        Guid userId,
        Guid? projectId,
        string scope,
        long incomingInputTokens,
        CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (_busyUsers.Contains(userId))
            {
                return new(AiFixAdmissionStatus.Busy, null, null, null, 0);
            }

            var now = clock.GetUtcNow();
            var utcDay = DateOnly.FromDateTime(now.UtcDateTime);
            var utcMonth = new DateOnly(utcDay.Year, utcDay.Month, 1);
            var settings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();
            var effectiveModel = EffectiveModel(settings);
            if (options.Normalize(settings.BaseUrl) != settings.BaseUrl || settings.BaseUrl == null || effectiveModel == null)
            {
                return new(AiFixAdmissionStatus.Unconfigured, null, settings, null, 0);
            }

            var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == userId, ct);
            if (user == null || settings.AiFixMonthlyTokenLimit <= 0 || user.AiFixMonthlyTokenLimit <= 0)
            {
                return new(AiFixAdmissionStatus.NoBudget, null, settings, effectiveModel, user?.AiFixMonthlyTokenLimit ?? 0);
            }

            var (userMonthUsed, globalMonthUsed, userDayUsed) =
                await ReadUsageAsync(db, userId, utcDay, utcMonth, ct);

            long incomingOutput = settings.AiFixMaxOutputTokens;
            var incomingTotal = incomingInputTokens + incomingOutput;

            if (user.AiFixDailyRequestLimit is int dailyCap && userDayUsed + 1 > dailyCap)
            {
                await RecordDeniedQuotaAsync(db, userId, projectId, scope, effectiveModel, "daily_limit_exceeded", now, ct);
                return new(AiFixAdmissionStatus.DailyLimitExceeded, null, settings, effectiveModel, user.AiFixMonthlyTokenLimit);
            }

            if (userMonthUsed + incomingTotal > user.AiFixMonthlyTokenLimit)
            {
                await RecordDeniedQuotaAsync(db, userId, projectId, scope, effectiveModel, "user_quota_exceeded", now, ct);
                return new(AiFixAdmissionStatus.UserQuotaExceeded, null, settings, effectiveModel, user.AiFixMonthlyTokenLimit);
            }

            if (globalMonthUsed + incomingTotal > settings.AiFixMonthlyTokenLimit)
            {
                await RecordDeniedQuotaAsync(db, userId, projectId, scope, effectiveModel, "global_quota_exceeded", now, ct);
                return new(AiFixAdmissionStatus.GlobalQuotaExceeded, null, settings, effectiveModel, user.AiFixMonthlyTokenLimit);
            }

            var reservation = new AiFixReservation(
                Guid.NewGuid(),
                userId,
                utcDay,
                utcMonth,
                incomingInputTokens,
                incomingOutput,
                now);

            _busyUsers.Add(userId);
            _reservations.Add(reservation.Id, reservation);

            return new(
                AiFixAdmissionStatus.Admitted,
                reservation,
                settings,
                effectiveModel,
                user.AiFixMonthlyTokenLimit);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ReleaseCancelledBeforeDispatchAsync(AiFixReservation reservation)
    {
        await _gate.WaitAsync(CancellationToken.None);
        try
        {
            _busyUsers.Remove(reservation.UserId);
            _reservations.Remove(reservation.Id);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Persists the usage ledger row BEFORE releasing the reservation.
    /// If persistence fails, frees the developer's busy slot so they do not deadlock,
    /// keeps the reservation counted so quotas stay enforced, and returns false (caller returns 503).
    /// </summary>
    public async Task<(bool Persisted, long RemainingUserMonthlyTokens)> CommitAndReleaseAsync(
        TrombaDbContext db,
        AiFixReservation reservation,
        AiFixUsageLog log,
        long userMonthlyLimit)
    {
        await _gate.WaitAsync(CancellationToken.None);
        try
        {
            try
            {
                db.AiFixUsageLogs.Add(log);
                await db.SaveChangesAsync(CancellationToken.None);
            }
            catch
            {
                // Detach the failed row and keep the reservation counted for quota safety.
                db.Entry(log).State = EntityState.Detached;
                _busyUsers.Remove(reservation.UserId);
                return (false, 0);
            }

            _busyUsers.Remove(reservation.UserId);
            _reservations.Remove(reservation.Id);

            var monthStart = new DateTimeOffset(reservation.UtcMonth.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
            var nextMonthStart = new DateTimeOffset(reservation.UtcMonth.AddMonths(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
            var committedUserTokens = await db.AiFixUsageLogs
                .AsNoTracking()
                .Where(x => x.UserId == reservation.UserId && x.OccurredAtUtc >= monthStart && x.OccurredAtUtc < nextMonthStart)
                .SumAsync(x => (long)x.InputTokens + x.OutputTokens, CancellationToken.None);
            var (remainingUserReserved, _, _) = ComputeReserved(reservation.UserId, reservation.UtcDay, reservation.UtcMonth);
            var remaining = Math.Max(0L, userMonthlyLimit - (committedUserTokens + remainingUserReserved));
            return (true, remaining);
        }
        finally
        {
            _gate.Release();
        }
    }

    public static string? EffectiveModel(AiReviewSettings settings)
    {
        var candidate = !string.IsNullOrWhiteSpace(settings.AiFixModel) ? settings.AiFixModel : settings.Model;
        return string.IsNullOrWhiteSpace(candidate) ? null : candidate.Trim();
    }

    public static decimal? ComputeCost(AiReviewSettings settings, int inputTokens, int outputTokens)
    {
        if (settings.InputCostPerMillionUsd == null && settings.OutputCostPerMillionUsd == null)
        {
            return null;
        }

        var cost = decimal.Round(
            (inputTokens * (settings.InputCostPerMillionUsd ?? 0m) + outputTokens * (settings.OutputCostPerMillionUsd ?? 0m)) / 1_000_000m,
            6);
        return cost >= 1_000_000m ? null : cost;
    }

    private (long UserMonthReserved, long GlobalMonthReserved, int UserDayReserved) ComputeReserved(
        Guid userId, DateOnly utcDay, DateOnly utcMonth)
    {
        long userMonth = 0;
        long globalMonth = 0;
        var userDay = 0;

        foreach (var r in _reservations.Values)
        {
            if (r.UtcMonth == utcMonth)
            {
                globalMonth += r.TotalTokens;
                if (r.UserId == userId)
                {
                    userMonth += r.TotalTokens;
                }
            }

            if (r.UserId == userId && r.UtcDay == utcDay)
            {
                userDay++;
            }
        }

        return (userMonth, globalMonth, userDay);
    }

    private static async Task RecordDeniedQuotaAsync(
        TrombaDbContext db,
        Guid userId,
        Guid? projectId,
        string scope,
        string model,
        string reason,
        DateTimeOffset now,
        CancellationToken ct)
    {
        db.AiFixUsageLogs.Add(new AiFixUsageLog
        {
            UserId = userId,
            ProjectId = projectId,
            Scope = scope,
            Model = model,
            InputTokens = 0,
            OutputTokens = 0,
            EstimatedCostUsd = null,
            Outcome = "QuotaExceeded",
            Reason = reason,
            DurationMs = 0,
            OccurredAtUtc = now
        });
        await db.SaveChangesAsync(ct);
    }
}
