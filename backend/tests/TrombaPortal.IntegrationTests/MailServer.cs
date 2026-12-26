using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TrombaPortal.IntegrationTests;

/// <summary>A small SMTP server on this machine. Its certificate is not trusted by anyone.</summary>
internal sealed class MailServer : IAsyncDisposable
{
    public const string SecretAnswer = "server-says-secret";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly X509Certificate2 _certificate = CreateCertificate();
    private readonly Task _loop;

    public MailServer()
    {
        _listener.Start();
        _loop = Task.Run(AcceptAsync);
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public bool OffersStartTls { get; set; }
    /// <summary>User name and password as "user:password". Null needs no sign-in.</summary>
    public string? Login { get; set; }
    /// <summary>Closes every connection at once.</summary>
    public bool Away { get; set; }
    /// <summary>Accepts a connection and never answers.</summary>
    public bool Silent { get; set; }
    public string? RefusedRecipient { get; set; }
    public string RecipientCode { get; set; } = "550";
    public bool RefusesSender { get; set; }

    public int Connections;
    public ConcurrentQueue<string> Commands { get; } = new();
    public ConcurrentQueue<(string To, string Text)> Mails { get; } = new();

    private async Task AcceptAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_stop.Token); }
            catch (Exception) { return; }
            Interlocked.Increment(ref Connections);
            _ = Task.Run(async () =>
            {
                using (client)
                {
                    try { await ServeAsync(client.GetStream()); }
                    catch (Exception) { /* The client went away, which some tests expect. */ }
                }
            });
        }
    }

    private async Task ServeAsync(Stream stream)
    {
        if (Away) return;
        if (Silent) { await Task.Delay(Timeout.Infinite, _stop.Token); return; }
        var (encrypted, signedIn, to) = (false, Login is null, "");
        await SayAsync("220 test");
        while (await ReadLineAsync(stream) is { } line)
        {
            Commands.Enqueue(line);
            var command = line.Split(' ', ':')[0].ToUpperInvariant();
            switch (command)
            {
                case "EHLO":
                    await SayAsync("250-test");
                    if (OffersStartTls && !encrypted) await SayAsync("250-STARTTLS");
                    if (Login is not null) await SayAsync("250-AUTH PLAIN");
                    await SayAsync("250 OK");
                    break;
                case "STARTTLS":
                    await SayAsync("220 go");
                    var secure = new SslStream(stream);
                    await secure.AuthenticateAsServerAsync(_certificate);
                    (stream, encrypted) = (secure, true);
                    break;
                case "AUTH":
                    signedIn = Encoding.UTF8.GetString(Convert.FromBase64String(line.Split(' ')[2])).TrimStart('\0').Replace('\0', ':') == Login;
                    await SayAsync(signedIn ? "235 OK" : $"535 {SecretAnswer}");
                    break;
                case "MAIL":
                    await SayAsync(!signedIn ? $"530 {SecretAnswer}" : RefusesSender ? $"550 {SecretAnswer}" : "250 OK");
                    break;
                case "RCPT":
                    to = line[(line.IndexOf('<') + 1)..line.IndexOf('>')];
                    await SayAsync(to == RefusedRecipient ? $"{RecipientCode} {SecretAnswer} {to}" : "250 OK");
                    break;
                case "DATA":
                    await SayAsync("354 go");
                    var text = new StringBuilder();
                    while (await ReadLineAsync(stream) is { } part && part != ".") text.Append(part).Append('\n');
                    Mails.Enqueue((to, text.ToString()));
                    await SayAsync("250 OK");
                    break;
                case "QUIT":
                    await SayAsync("221 bye");
                    return;
                default:
                    await SayAsync("250 OK");
                    break;
            }
        }

        async Task SayAsync(string answer) => await stream.WriteAsync(Encoding.ASCII.GetBytes(answer + "\r\n"));
    }

    // Byte by byte, so that nothing of the TLS handshake is read too early.
    private static async Task<string?> ReadLineAsync(Stream stream)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (await stream.ReadAsync(one) == 1)
        {
            if (one[0] == '\n') return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
            line.Add(one[0]);
        }
        return null;
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // Windows cannot use a key for a server that exists only in memory.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _loop;
        _certificate.Dispose();
        _stop.Dispose();
    }
}
