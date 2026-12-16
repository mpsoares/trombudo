using System.Security.Cryptography;
using System.Text;

namespace TrombaPortal.Infrastructure.Security;

public static class ApiKeyHasher
{
    private const string KeyPrefixToken = "trmb_";

    public static string Hash(string rawApiKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawApiKey);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawApiKey));
        return Convert.ToHexStringLower(bytes);
    }

    public static (string RawKey, string Prefix, string Hash) Generate()
    {
        Span<byte> randomBytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(randomBytes);

        var token = Convert.ToBase64String(randomBytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        var rawKey = $"{KeyPrefixToken}{token}";
        var prefix = rawKey[..Math.Min(12, rawKey.Length)];
        var hash = Hash(rawKey);
        return (rawKey, prefix, hash);
    }
}
