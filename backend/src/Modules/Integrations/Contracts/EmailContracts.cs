using System.Globalization;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

/// <summary>
/// What an e-mail to the contacts or to a project owner says. Mail travels through other systems, so it holds fixed texts of the portal, numbers and times
/// only: never a vulnerability, a package, a project, a product, or something that a person typed.
/// </summary>
/// <param name="Subject">Without the name of the portal, which is added.</param>
/// <param name="Text">Without the link and the note on missing details, which are added.</param>
/// <param name="Target">What the link opens, such as "case".</param>
/// <param name="Path">The page in the portal, starting with a slash.</param>
/// <param name="Recipient">The address, for a reminder that does not go to the contacts.</param>
public sealed record EmailReminder(string Subject, string Text, string Target, string Path, string? Recipient = null)
{
    /// <param name="step">A fixed text such as "Early warning".</param>
    /// <param name="reference">A neutral number of the case.</param>
    public static EmailReminder ForDeadline(string step, string reference, DateTimeOffset deadline, string path, TrombaPortal.Infrastructure.RegionalDefaults? locale = null) =>
        locale?.Language == "pt-PT"
        ? new($"prazo do processo {reference}", $"""
            O Tromba Portal tem um prazo legal registado.

            Etapa: {step}
            Processo: {reference}
            Prazo: {locale.Timestamp(deadline)} ({deadline.UtcDateTime:yyyy-MM-dd HH:mm} UTC)
            """, "processo", path)
        :
        // Always the full time and never "in 4 hours", because a mail can arrive late.
        new($"deadline for case {reference}", $"""
            A legal deadline is recorded in the Tromba Portal.

            Step: {step}
            Case: {reference}
            Deadline: {deadline.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC{(locale is { TimeZone: not "UTC" } ? $" ({locale.Timestamp(deadline)})" : "")}
            """, "case", path);
}

/// <summary>Supplies what a reminder says at the time when it is sent.</summary>
public interface IEmailReminderSource
{
    string Kind { get; }

    /// <summary>Null when the reminder is no longer needed, for example because the step is done.</summary>
    Task<EmailReminder?> FindAsync(string sourceId, CancellationToken ct);
}

/// <summary>Sends one kind of e-mail to users of the portal. The API project has them, because accounts are its part.</summary>
public interface IUserEmailSender
{
    /// <summary>The outbox messages that it sends.</summary>
    string EventType { get; }

    /// <summary>Returns false when the e-mail is no longer needed.</summary>
    Task<bool> SendAsync(OutboxMessage message, CancellationToken ct);
}

public enum EmailState { Off, Invalid, Ready }

/// <param name="Retrying">E-mails that failed and are tried again.</param>
/// <param name="Failed">E-mails of the last 30 days that the portal gave up on.</param>
/// <param name="LastError">Why the latest of these failed.</param>
/// <param name="AllReviewersOptedOut">For some kind of suppression that the caller can decide, there are reviewers and none of them wants e-mail.</param>
public sealed record EmailStatusResponse(EmailState State, int Contacts, int Retrying, int Failed, string? LastError, bool AllReviewersOptedOut);

public sealed record EmailContactResponse(Guid Id, string Name, string Address, DateTimeOffset CreatedAt);

public sealed record CreateEmailContactRequest(string? Name, string? Address);
