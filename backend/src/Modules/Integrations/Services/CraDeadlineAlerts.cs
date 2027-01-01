using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>What an event says. It holds IDs and times only, because the outbox is not the place for what a case is about.</summary>
internal sealed record CraDeadlineEvent(Guid CaseId, CraStep Step, CraMoment Moment, DateTimeOffset Deadline);

/// <summary>
/// Tells people when a legal deadline comes near and when it has passed, in the portal and by e-mail. The deadline is part of each key,
/// so a corrected time starts new reminders. Rules: <c>plan/specs/cra.md</c>, section 6.
/// </summary>
public sealed class CraDeadlineAlerts(TrombaDbContext db, EmailReminders email)
{
    public async Task<int> EnqueueAsync(DateTimeOffset now, CancellationToken ct)
    {
        var cases = await db.CraCases.AsNoTracking().Include(c => c.Steps).Where(c => c.Status != CraCaseStatus.Closed).ToListAsync(ct);
        var steps = cases.SelectMany(c => CraClock.Steps(c, now).Select(s => (Case: c, Step: s))).ToArray();
        var due = steps.Select(s => (s.Case, s.Step, Moment: CraClock.LatestMoment(s.Step, now))).Where(s => s.Moment is not null)
            .ToDictionary(s => $"{DomainEventTypes.CraDeadline}:{CraReminderSource.SourceId(s.Case.Id, s.Step)}:{s.Moment}");
        var known = await db.OutboxMessages.Where(m => due.Keys.Contains(m.DeduplicationKey!)).Select(m => m.DeduplicationKey!).ToListAsync(ct);

        var count = 0;
        foreach (var (key, (item, step, moment)) in due.ExceptBy(known, d => d.Key))
        {
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(), EventType = DomainEventTypes.CraDeadline, DeduplicationKey = key, CreatedAt = now, NextAttemptAt = now,
                PayloadJson = JsonSerializer.Serialize(new CraDeadlineEvent(item.Id, step.Step, moment!.Value, step.Deadline!.Value))
            });
            var source = CraReminderSource.SourceId(item.Id, step);
            await email.QueueAsync(CraReminderSource.KindName, source, $"{source}:{moment}", ct);
            count++;
        }
        // The event and its e-mails are saved together, so neither goes missing alone.
        await db.SaveChangesAsync(ct);
        TrombaTelemetry.UpdateCraSnapshot(cases.Count, steps.Count(s => s.Step.State == CraStepState.Overdue), await SignalAssessment.Unassessed(db).CountAsync(ct));
        return count;
    }

    /// <summary>The events of the last days that still matter, one for each step. Others are about a step that is done, or an old deadline.</summary>
    internal static async Task<IReadOnlyList<(OutboxMessage Message, CraDeadlineEvent Event, int Number)>> CurrentAsync(TrombaDbContext db, DateTimeOffset since, CancellationToken ct)
    {
        var events = (await db.OutboxMessages.AsNoTracking().Where(m => m.EventType == DomainEventTypes.CraDeadline && m.CreatedAt >= since)
                .OrderByDescending(m => m.CreatedAt).ToListAsync(ct))
            .Select(m => (Message: m, Event: JsonSerializer.Deserialize<CraDeadlineEvent>(m.PayloadJson)!))
            .ToArray();
        var ids = events.Select(e => e.Event.CaseId).Distinct().ToArray();
        var cases = await db.CraCases.AsNoTracking().Include(c => c.Steps).Where(c => ids.Contains(c.Id) && c.Status != CraCaseStatus.Closed).ToDictionaryAsync(c => c.Id, ct);
        return
        [
            // Current ones first, then the newest of each step: a time that was corrected and set back leaves a newer event that no longer counts.
            .. (from e in events
                let item = cases.GetValueOrDefault(e.Event.CaseId)
                where item is not null && CraReminderSource.IsCurrent(item, e.Event.Step, e.Event.Deadline)
                select (e.Message, e.Event, item.Number)).DistinctBy(e => (e.Event.CaseId, e.Event.Step))
        ];
    }
}

internal sealed class CraReminderSource(TrombaDbContext db, TrombaPortal.Infrastructure.IRegionalSettings? regional = null) : IEmailReminderSource
{
    internal const string KindName = "CraDeadline";

    public string Kind => KindName;

    internal static string SourceId(Guid caseId, CraStepStatus step) => $"{caseId:N}:{step.Step}:{step.Deadline!.Value.ToUnixTimeSeconds()}";

    /// <summary>False when the step is done, the decision changed or the deadline moved.</summary>
    internal static bool IsCurrent(CraCase item, CraStep step, DateTimeOffset deadline) => CraClock.Steps(item, DateTimeOffset.UtcNow)
        .Any(s => s.Step == step && !s.IsFinished && s.Deadline?.ToUnixTimeSeconds() == deadline.ToUnixTimeSeconds());

    public async Task<EmailReminder?> FindAsync(string sourceId, CancellationToken ct)
    {
        var parts = sourceId.Split(':');
        var (id, step) = (Guid.ParseExact(parts[0], "N"), Enum.Parse<CraStep>(parts[1]));
        var deadline = DateTimeOffset.FromUnixTimeSeconds(long.Parse(parts[2], CultureInfo.InvariantCulture));
        var item = await db.CraCases.AsNoTracking().Include(c => c.Steps).FirstOrDefaultAsync(c => c.Id == id && c.Status != CraCaseStatus.Closed, ct);
        return item is not null && IsCurrent(item, step, deadline)
            ? EmailReminder.ForDeadline(CraClock.Label(step), item.Number.ToString(CultureInfo.InvariantCulture), deadline, $"/compliance?tab=cases&case={id}", regional?.Locale)
            : null;
    }
}
