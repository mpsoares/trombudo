using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

/// <summary>What an e-mail reminder may say. It has no place for details on purpose, because mail travels through other systems.</summary>
/// <param name="Step">A fixed text of the portal such as "Early warning", never something that a person typed.</param>
/// <param name="Reference">A neutral number or ID of the case.</param>
/// <param name="Path">The page in the portal, starting with a slash.</param>
public sealed record EmailReminder(string Step, string Reference, DateTimeOffset Deadline, string Path);

/// <summary>Supplies what a reminder says at the time when it is sent.</summary>
public interface IEmailReminderSource
{
    string Kind { get; }

    /// <summary>Null when the reminder is no longer needed, for example because the step is done.</summary>
    Task<EmailReminder?> FindAsync(string sourceId, CancellationToken ct);
}

/// <summary>Sends the e-mails to owners of accounts (<c>AccountEmail</c>). The API project has it, because accounts are its part.</summary>
public interface IAccountEmailSender
{
    /// <summary>Returns false when the e-mail is no longer needed.</summary>
    Task<bool> SendAsync(OutboxMessage message, CancellationToken ct);
}

public enum EmailState { Off, Invalid, Ready }

/// <param name="Retrying">E-mails that failed and are tried again.</param>
/// <param name="Failed">E-mails of the last 30 days that the portal gave up on.</param>
/// <param name="LastError">Why the latest of these failed.</param>
public sealed record EmailStatusResponse(EmailState State, int Contacts, int Retrying, int Failed, string? LastError);

public sealed record EmailContactResponse(Guid Id, string Name, string Address, DateTimeOffset CreatedAt);

public sealed record CreateEmailContactRequest(string? Name, string? Address);
