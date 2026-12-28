using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed class AiReviewOptions
{
    public bool AllowPrivateEndpoints { get; set; }
    public int QueueCapacity { get; set; } = 64;
    public int MaxConcurrency { get; set; } = 2;
    public int RequestTimeoutSeconds { get; set; } = 120;

    public string? Normalize(string? value)
    {
        if (!Uri.TryCreate(value?.Trim(), UriKind.Absolute, out var uri)
            || uri.Scheme != "https" && !(AllowPrivateEndpoints && uri.Scheme == "http")
            || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.Query.Length != 0
            || uri.AbsoluteUri.Length > 500 || uri.Host.Length == 0
            || IPAddress.TryParse(uri.IdnHost, out var ip) && !Allowed(ip, uri.Scheme == "http"))
            return null;
        return uri.AbsoluteUri.TrimEnd('/');
    }

    public bool Allowed(IPAddress ip, bool http)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var bytes = ip.GetAddressBytes();
        var local = IPAddress.IsLoopback(ip);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (bytes[0] is 0 or >= 224 || bytes is [169, 254, ..]) return false;
            local |= bytes is [10, ..] or [172, >= 16 and <= 31, ..] or [192, 168, ..] or [100, >= 64 and <= 127, ..];
        }
        else
        {
            if (ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return false;
            local |= (bytes[0] & 0xfe) == 0xfc;
        }
        return local ? AllowPrivateEndpoints : !http;
    }

    public static bool ValidHeader(string? header) =>
        header is { Length: > 0 and <= 64 } && Regex.IsMatch(header, @"\A[A-Za-z0-9-]+\z")
        && header.ToLowerInvariant() is not ("host" or "connection" or "transfer-encoding" or "content-length"
            or "upgrade" or "proxy-authorization" or "trailer" or "expect" or "te");

    public SocketsHttpHandler Handler() => new()
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        ConnectCallback = async (context, ct) =>
        {
            var endpoint = context.DnsEndPoint;
            var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, ct);
            var http = context.InitialRequestMessage.RequestUri!.Scheme == "http";
            if (addresses.Length == 0 || addresses.Any(ip => !Allowed(ip, http)))
                throw new HttpRequestException("Provider address blocked.");
            // Connect only to this answer. Never resolve a second time after validation.
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(addresses, endpoint.Port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    };
}

public sealed class ProviderCredentials(IDataProtectionProvider provider)
{
    private IDataProtector For(string url) => provider.CreateProtector("TrombaPortal.AiReview.ApiKey.v1", url);

    public string Protect(string url, string value) => "dp:v1:" + For(url).Protect(value);
    public string Unprotect(string url, string value) =>
        value.StartsWith("dp:v1:", StringComparison.Ordinal)
            ? For(url).Unprotect(value[6..])
            : throw new System.Security.Cryptography.CryptographicException();
}
