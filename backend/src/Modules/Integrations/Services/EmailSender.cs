using System.Net.Sockets;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>An e-mail that could not be sent. The message is a fixed text, because the answer of a server can contain addresses.</summary>
/// <param name="isPermanent">Trying again cannot help.</param>
/// <param name="isServer">The server itself does not work, so other e-mails would fail too.</param>
public sealed class EmailException(string reason, bool isPermanent = false, bool isServer = false) : Exception(reason)
{
    public bool IsPermanent => isPermanent;
    public bool IsServer => isServer;
}

public sealed class EmailSender(EmailSettings settings, Func<SmtpClient> createClient)
{
    /// <summary>Returns when the mail server took the mail. Whether it arrives is not known.</summary>
    /// <param name="id">Sending the same ID again gives the same Message-ID.</param>
    public async Task SendAsync(Guid id, string name, string address, string subject, string text, CancellationToken ct)
    {
        if (settings.State != Contracts.EmailState.Ready) throw new EmailException("E-mail is not set up", isServer: true);

        using var message = new MimeMessage
        {
            MessageId = $"{id:N}@{settings.From[(settings.From.IndexOf('@') + 1)..]}",
            Subject = subject,
            Body = new TextPart("plain") { Text = text }
        };
        message.From.Add(new MailboxAddress("Tromba Portal", settings.From));
        message.To.Add(new MailboxAddress(name, address));
        // Keeps out-of-office answers away.
        message.Headers.Add(HeaderId.AutoSubmitted, "auto-generated");

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(settings.Timeout);
        using var client = createClient();
        var step = Step.Connect;
        try
        {
            await client.ConnectAsync(settings.Host, settings.Port, settings.Security, limit.Token);
            if (settings.UserName is not null)
            {
                step = Step.SignIn;
                await client.AuthenticateAsync(settings.UserName, settings.Password!, limit.Token);
            }
            step = Step.Send;
            await client.SendAsync(message, limit.Token);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            throw Explain(ex, step);
        }

        try
        {
            await client.DisconnectAsync(quit: true, limit.Token);
        }
        catch (Exception)
        {
            // The server has the mail already. A failure here must not send it again.
        }
    }

    private enum Step { Connect, SignIn, Send }

    private static EmailException Explain(Exception ex, Step step) => (ex, step) switch
    {
        (OperationCanceledException, _) => new("Timed out", isServer: true),
        // NotSupported: the server offers no STARTTLS.
        (SslHandshakeException or NotSupportedException, Step.Connect) => new("Encryption failed", isServer: true),
        (AuthenticationException or NotSupportedException or SmtpCommandException, Step.SignIn) => new("Sign-in refused", isServer: true),
        (ServiceNotAuthenticatedException, _) => new("Sign-in refused", isServer: true),
        (SmtpCommandException { StatusCode: SmtpStatusCode.AuthenticationRequired }, _) => new("Sign-in refused", isServer: true),
        // The sender is a setting that somebody can correct, so this is tried again.
        (SmtpCommandException { ErrorCode: SmtpErrorCode.SenderNotAccepted }, _) => new("Sender refused", isServer: true),
        (SmtpCommandException { ErrorCode: SmtpErrorCode.RecipientNotAccepted } e, _) => new("Recipient refused", (int)e.StatusCode >= 500),
        (SmtpCommandException e, Step.Send) => new("Message refused", (int)e.StatusCode >= 500),
        (SocketException or IOException or ProtocolException or CommandException, _) => new("Mail server not reachable", isServer: true),
        _ => new("Delivery failed")
    };
}
