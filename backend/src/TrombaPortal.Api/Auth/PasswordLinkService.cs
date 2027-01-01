using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Api.Auth;

/// <summary>
/// Links by e-mail that set a password, and the mail about a changed one. Rules: <c>plan/specs/email-accounts-alerts.md</c>, section 3.
/// </summary>
public sealed class PasswordLinkService(TrombaDbContext db, LocalAccountService accounts, EmailSettings settings, EmailSender sender,
    IOptions<AuthOptions> options, IHostEnvironment environment, IConfiguration configuration, TimeProvider clock, TrombaPortal.Infrastructure.IRegionalSettings? regional = null) : IUserEmailSender
{
    private const int MaxRequestsPerDay = 5;
    private static readonly TimeSpan RequestInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ResetLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan InvitationLifetime = TimeSpan.FromDays(7);

    private enum MailKind { Reset, Changed }

    /// <summary>What the outbox holds: no address and no link.</summary>
    private sealed record Payload(MailKind Kind, Guid UserId, DateTimeOffset RequestedAt);

    /// <summary>
    /// The address that links start with, or null when no link can be sent. It never comes from the request, where a caller could set
    /// it, and needs https, because a link is as good as a password.
    /// </summary>
    private string? LinkAddress =>
        settings.State == EmailState.Ready && options.Value.IsLocalLoginEnabled(environment)
        && PortalAddress.From(configuration) is { } address
        && (address.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || environment.IsDevelopment() || environment.IsEnvironment("Testing"))
            ? address
            : null;

    public string EventType => DomainEventTypes.AccountEmail;

    public bool IsAvailable => LinkAddress is not null;

    /// <summary>Queues a mail with a link, if there is an active local account with this address and it did not ask too often.</summary>
    public async Task RequestResetAsync(string email, string? remoteIp, CancellationToken ct)
    {
        var normalized = User.NormalizeEmail(email);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // The lock lets requests at the same moment count one after the other.
        var user = await db.Users.FromSql($"""SELECT * FROM users WHERE "Email" = {normalized} FOR UPDATE""").AsNoTracking().FirstOrDefaultAsync(ct);
        if (user is not { IsActive: true, AuthProvider: UserAuthProvider.Local }) return;

        var now = clock.GetUtcNow();
        var prefix = Key(MailKind.Reset, user.Id);
        var since = now.AddDays(-1);
        var earlier = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.EventType == DomainEventTypes.AccountEmail && m.DeduplicationKey!.StartsWith(prefix) && m.CreatedAt > since)
            .Select(m => m.CreatedAt).ToListAsync(ct);
        if (earlier.Count >= MaxRequestsPerDay || earlier.Any(time => time > now - RequestInterval)) return;

        Queue(MailKind.Reset, user.Id, now);
        accounts.Audit(user.Email, "Auth.PasswordResetRequested", user.Id.ToString(), now, new { remoteIp });
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    /// <summary>Uses up the link and sets the password. False for a link that is unknown, used, replaced or expired.</summary>
    public async Task<bool> SetPasswordAsync(string token, string newPassword, string? remoteIp, CancellationToken ct)
    {
        var (hash, now) = (Hash(token), clock.GetUtcNow());
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // The lock makes a second use wait, and it then finds no link. The user comes first here and wherever links are ended.
        var user = await db.Users.FromSql($"""
            SELECT u.* FROM users u JOIN password_links l ON l."UserId" = u."Id" WHERE l."TokenHash" = {hash} FOR UPDATE OF u
            """).FirstOrDefaultAsync(ct);
        if (user is not { IsActive: true, AuthProvider: UserAuthProvider.Local }) return false;
        if (await db.PasswordLinks.Where(l => l.TokenHash == hash && l.ExpiresAt > now).ExecuteDeleteAsync(ct) != 1) return false;

        accounts.SetPassword(user, newPassword, mustChange: false, now);
        accounts.Audit(user.Email, "Auth.PasswordSetByLink", user.Id.ToString(), now, new { remoteIp });
        QueueChanged(user.Id, now);
        await db.SaveChangesAsync(ct);
        await EndLinksAsync(user.Id, ct);
        await UserPatAuth.RevokeAllActiveAsync(db, user.Id, user.Email, now, ct);
        await transaction.CommitAsync(ct);
        return true;
    }

    /// <summary>Call it in the transaction that changes a password or disables an account, after saving the user.</summary>
    public Task EndLinksAsync(Guid userId, CancellationToken ct) => db.PasswordLinks.Where(l => l.UserId == userId).ExecuteDeleteAsync(ct);

    /// <summary>Adds the mail that tells the owner about a new password to the caller's changes. Nothing is queued while e-mail does not work.</summary>
    public void QueueChanged(Guid userId, DateTimeOffset now)
    {
        if (settings.State == EmailState.Ready) Queue(MailKind.Changed, userId, now);
    }

    /// <summary>Sends a link for an Admin at once. Somebody who never signed in gets an invitation, which is valid longer.</summary>
    /// <param name="isNew">True when the account was just created.</param>
    /// <returns>Null when the mail server took the mail, otherwise the reason.</returns>
    public async Task<string?> SendForAdminAsync(User user, bool isNew, string actor, CancellationToken ct)
    {
        var purpose = isNew || user.LastLoginAtUtc is null ? PasswordLinkPurpose.Invitation : PasswordLinkPurpose.Reset;
        string? error = null;
        try
        {
            await SendLinkAsync(Guid.NewGuid(), user, purpose, byAdmin: true, ct);
        }
        catch (EmailException ex)
        {
            error = ex.Message;
        }
        accounts.Audit(actor, "User.LinkSent", user.Id.ToString(), clock.GetUtcNow(), new { user.Email, purpose = purpose.ToString(), error });
        await db.SaveChangesAsync(ct);
        return error;
    }

    public async Task<bool> SendAsync(OutboxMessage message, CancellationToken ct)
    {
        var payload = JsonSerializer.Deserialize<Payload>(message.PayloadJson)!;
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == payload.UserId, ct);
        if (user is not { IsActive: true, AuthProvider: UserAuthProvider.Local }) return false;

        if (payload.Kind == MailKind.Reset)
        {
            if (LinkAddress is null || clock.GetUtcNow() - payload.RequestedAt > ResetLifetime) return false;
            await SendLinkAsync(message.Id, user, PasswordLinkPurpose.Reset, byAdmin: false, ct);
            return true;
        }

        var locale = regional?.Locale;
        if (locale?.Language == "pt-PT")
        {
            var site = PortalAddress.From(configuration) is { } url ? $" em {url}" : "";
            await SendMailAsync(message.Id, user, "Tromba Portal: palavra-passe alterada", $"""
                A palavra-passe da sua conta{site} foi alterada em {locale.Timestamp(payload.RequestedAt)}.

                Se não foi o autor desta alteração, contacte imediatamente o administrador.
                """, ct);
            return true;
        }

        var at = PortalAddress.From(configuration) is { } address ? $" at {address}" : "";
        await SendMailAsync(message.Id, user, "Tromba Portal: your password was changed", $"""
            The password of your account{at} was changed on {locale?.Timestamp(payload.RequestedAt) ?? Time(payload.RequestedAt) + " UTC"}.

            If it was not you, tell your Admin at once.
            """, ct);
        return true;
    }

    private async Task SendLinkAsync(Guid id, User user, PasswordLinkPurpose purpose, bool byAdmin, CancellationToken ct)
    {
        var address = LinkAddress ?? throw new EmailException("Links are not available", isPermanent: true);
        var token = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var expires = clock.GetUtcNow() + (purpose == PasswordLinkPurpose.Invitation ? InvitationLifetime : ResetLifetime);
        // Stored before the mail goes out, so that every link that arrives works.
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO password_links ("UserId", "Purpose", "TokenHash", "ExpiresAt") VALUES ({user.Id}, {purpose.ToString()}, {Hash(token)}, {expires})
            ON CONFLICT ("UserId", "Purpose") DO UPDATE SET "TokenHash" = excluded."TokenHash", "ExpiresAt" = excluded."ExpiresAt"
            """, ct);

        // After the # it is not sent to any server, so no proxy logs it.
        var link = $"{address}/set-password#{token}";
        var locale = regional?.Locale;
        var until = locale?.Timestamp(expires) ?? Time(expires) + " UTC";
        if (locale?.Language == "pt-PT")
        {
            var invitation = purpose == PasswordLinkPurpose.Invitation;
            var intro = invitation ? $"O administrador criou uma conta para si em {address}."
                : byAdmin ? $"O administrador repôs a sua palavra-passe em {address}. A anterior deixou de funcionar."
                : $"Foi pedida uma nova palavra-passe para a sua conta em {address}.";
            var help = invitation ? "Se expirar, peça outro ao administrador."
                : byAdmin ? "Se expirar, use a recuperação de palavra-passe no início de sessão."
                : "Se não fez este pedido, ignore o email. A palavra-passe mantém-se.";
            await SendMailAsync(id, user, invitation ? "Tromba Portal: a sua conta" : "Tromba Portal: definir palavra-passe", $"""
                {intro}

                Defina a palavra-passe aqui: {link}

                O endereço só pode ser usado uma vez, até {until}. {help}
                """, ct);
            return;
        }
        var (subject, text) = (purpose, byAdmin) switch
        {
            (PasswordLinkPurpose.Invitation, _) => ("Tromba Portal: your account", $"""
                An Admin created an account for you at {address}.

                Choose your password here: {link}

                The link works once, until {until}. If it has expired, ask your Admin for a new one.
                """),
            (_, true) => ("Tromba Portal: set a new password", $"""
                An Admin reset the password of your account at {address}. The old password no longer works.

                Set a new one here: {link}

                The link works once, until {until}. If it has expired, choose "Forgot password?" on the sign-in page.
                """),
            _ => ("Tromba Portal: set a new password", $"""
                Somebody asked for a new password for your account at {address}.

                Set it here: {link}

                The link works once, until {until}.

                If it was not you, ignore this e-mail. Your password stays as it is.
                """)
        };
        await SendMailAsync(id, user, subject, text, ct);
    }

    /// <summary>Without the display name, because it is something that a person typed.</summary>
    private Task SendMailAsync(Guid id, User user, string subject, string text, CancellationToken ct) =>
        EmailSettings.NormalizeAddress(user.Email) is { } address
            ? sender.SendAsync(id, "", address, subject, text, ct)
            : throw new EmailException("Address not usable", isPermanent: true);

    private void Queue(MailKind kind, Guid userId, DateTimeOffset now) => db.OutboxMessages.Add(new OutboxMessage
    {
        Id = Guid.NewGuid(), EventType = DomainEventTypes.AccountEmail, DeduplicationKey = Key(kind, userId) + Guid.NewGuid().ToString("N"),
        PayloadJson = JsonSerializer.Serialize(new Payload(kind, userId, now)), CreatedAt = now, NextAttemptAt = now
    });

    private static string Key(MailKind kind, Guid userId) => $"{DomainEventTypes.AccountEmail}:{kind}:{userId:N}:";

    private static string Hash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}
