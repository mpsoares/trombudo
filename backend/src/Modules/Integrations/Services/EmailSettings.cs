using System.Net;
using System.Text.RegularExpressions;
using MailKit.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// The mail server of this installation (<c>Email:*</c>). It is not a setting in the portal, so an Admin cannot point the
/// server at an internal address. Wrong settings do not stop the portal; they make <see cref="State"/> invalid.
/// </summary>
/// <remarks>A class and not a record, because a record would print the password.</remarks>
public sealed partial class EmailSettings
{
    public EmailState State { get; private init; }
    public string Host { get; private init; } = "";
    public int Port { get; private init; }
    public SecureSocketOptions Security { get; private init; }
    public string From { get; private init; } = "";
    public string? UserName { get; private init; }
    public string? Password { get; private init; }
    public TimeSpan Timeout { get; private init; }

    public static EmailSettings Read(IConfiguration configuration, IHostEnvironment environment)
    {
        if (Value("Host") is not { } host) return new() { State = EmailState.Off };

        var (user, password, from) = (Value("UserName"), Value("Password"), NormalizeAddress(Value("From")));
        SecureSocketOptions? security = (Value("Security") ?? "StartTls") switch
        {
            // Not StartTlsWhenAvailable, which goes on without encryption when somebody removes the offer on the way.
            "StartTls" => SecureSocketOptions.StartTls,
            "Tls" => SecureSocketOptions.SslOnConnect,
            "None" when user is null && password is null && IsLocal(host)
                && (environment.IsDevelopment() || environment.IsEnvironment("Testing")) => SecureSocketOptions.None,
            _ => null
        };
        var hasPort = int.TryParse(Value("Port") ?? "587", out var port) && port is > 0 and <= 65535;
        if (security is null || !hasPort || from is null || user is null != password is null)
            return new() { State = EmailState.Invalid };

        return new()
        {
            State = EmailState.Ready, Host = host, Port = port, Security = security.Value, From = from, UserName = user, Password = password,
            Timeout = TimeSpan.FromSeconds(int.TryParse(Value("TimeoutSeconds"), out var seconds) ? Math.Clamp(seconds, 1, 60) : 15)
        };

        string? Value(string name) => configuration["Email:" + name] is { } value && !string.IsNullOrWhiteSpace(value) ? value : null;
    }

    /// <summary>The address trimmed and in lower case, or null when it is not exactly one plain address.</summary>
    public static string? NormalizeAddress(string? address) =>
        address?.Trim().ToLowerInvariant() is { Length: <= 254 } trimmed && AddressPattern().IsMatch(trimmed) ? trimmed : null;

    /// <summary>This machine, or the test mail server of <c>docker-compose.yml</c>, which has a container of its own.</summary>
    private static bool IsLocal(string host) => host is "localhost" or "mailpit" || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

    // \z and not $, which also allows a line break at the end.
    [GeneratedRegex(@"\A[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z")]
    private static partial Regex AddressPattern();
}
