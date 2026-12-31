using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace TrombaPortal.Infrastructure.Security;

public static class ApiKeyHasher
{
    private const string KeyPrefixToken = "trmb_";
    public const string UserPatPrefix = "tromba_pat_";
    private const int UserPatRandomBytes = 32;
    private const int UserPatDisplayRandomChars = 6;
    private const int UserPatEncodedLength = 43; // Base64Url length of 32 bytes without padding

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

        var token = Base64Url.EncodeToString(randomBytes);

        var rawKey = $"{KeyPrefixToken}{token}";
        var prefix = rawKey[..Math.Min(12, rawKey.Length)];
        var hash = Hash(rawKey);
        return (rawKey, prefix, hash);
    }

    /// <summary>
    /// Generates a user personal access token (<c>tromba_pat_</c> + 32 random bytes in unpadded Base64url),
    /// its display prefix through the first 6 random characters, and its SHA-256 hex hash.
    /// </summary>
    public static (string RawToken, string Prefix, string Hash) GenerateUserPat()
    {
        Span<byte> randomBytes = stackalloc byte[UserPatRandomBytes];
        RandomNumberGenerator.Fill(randomBytes);

        var encoded = Base64Url.EncodeToString(randomBytes);
        var rawToken = $"{UserPatPrefix}{encoded}";
        var prefix = rawToken[..(UserPatPrefix.Length + UserPatDisplayRandomChars)];
        var hash = Hash(rawToken);
        return (rawToken, prefix, hash);
    }

    public static bool IsUserPatPrefix(string? value) =>
        value is not null && value.StartsWith(UserPatPrefix, StringComparison.Ordinal);

    public static bool IsWellFormedUserPat(string? value)
    {
        if (value is null
            || value.Length != UserPatPrefix.Length + UserPatEncodedLength
            || !value.StartsWith(UserPatPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = UserPatPrefix.Length; i < value.Length; i++)
        {
            var c = value[i];
            if (!((c is >= 'A' and <= 'Z') || (c is >= 'a' and <= 'z') || (c is >= '0' and <= '9') || c is '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }
}
