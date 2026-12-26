using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>Reminders about deadlines to every contact. Rules: <c>plan/specs/email.md</c>.</summary>
public sealed class EmailReminders(TrombaDbContext db, EmailSettings settings, EmailSender sender,
    IEnumerable<IEmailReminderSource> sources, IConfiguration configuration)
{
    /// <summary>With waits of at most an hour, these cover a day without a mail server.</summary>
    public const int MaxAttempts = 30;

    private sealed record Payload(string Kind, string SourceId, Guid ContactId);

    /// <summary>
    /// Adds one e-mail for each contact to the caller's transaction, unless it was queued before. Nothing is queued while e-mail
    /// is off, and the Compliance page says so.
    /// </summary>
    /// <param name="kind">The <see cref="IEmailReminderSource"/> that supplies the text.</param>
    /// <param name="eventKey">Names the event. A second call with the same key adds nothing.</param>
    public async Task QueueAsync(string kind, string sourceId, string eventKey, CancellationToken ct)
    {
        if (settings.State == EmailState.Off) return;
        var now = DateTimeOffset.UtcNow;
        var contacts = await db.EmailContacts.AsNoTracking().Select(c => c.Id).ToListAsync(ct);
        var keys = contacts.ToDictionary(id => $"{DomainEventTypes.EmailReminder}:{kind}:{eventKey}:{id:N}");
        var queued = await db.OutboxMessages.Where(m => keys.Keys.Contains(m.DeduplicationKey!)).Select(m => m.DeduplicationKey!).ToListAsync(ct);
        db.OutboxMessages.AddRange(keys.ExceptBy(queued, k => k.Key).Select(k => new OutboxMessage
        {
            Id = Guid.NewGuid(), EventType = DomainEventTypes.EmailReminder, DeduplicationKey = k.Key,
            // The address is looked up when the mail is sent, so a removed contact gets nothing more.
            PayloadJson = JsonSerializer.Serialize(new Payload(kind, sourceId, k.Value)), CreatedAt = now, NextAttemptAt = now
        }));
    }

    /// <summary>Returns false when the contact was removed or the reminder is no longer needed.</summary>
    internal async Task<bool> SendAsync(OutboxMessage message, CancellationToken ct)
    {
        var payload = JsonSerializer.Deserialize<Payload>(message.PayloadJson)!;
        var contact = await db.EmailContacts.AsNoTracking().FirstOrDefaultAsync(c => c.Id == payload.ContactId, ct);
        if (contact is null) return false;
        var source = sources.SingleOrDefault(s => s.Kind == payload.Kind) ?? throw new NotSupportedException();
        if (await source.FindAsync(payload.SourceId, ct) is not { } reminder) return false;

        // Always the full time and never "in 4 hours", because a mail can arrive late.
        var deadline = reminder.Deadline.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        var link = PortalAddress.From(configuration) is { } portal ? $"Open the case: {portal}{reminder.Path}" : "Open the portal to see the case.";
        await sender.SendAsync(message.Id, contact.Name, contact.Address, $"Tromba Portal: deadline for case {reminder.Reference}", $"""
            A legal deadline is recorded in the Tromba Portal.

            Step: {reminder.Step}
            Case: {reminder.Reference}
            Deadline: {deadline} UTC

            {link}

            This e-mail leaves out the details on purpose. Sign in to the portal to see them.
            """, ct);
        return true;
    }
}
