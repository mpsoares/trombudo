using Tromba.Model;

namespace Tromba.Inventory;

/// <summary>
/// Parses and validates cryptographic digests from NuGet and npm/pnpm/yarn lockfiles into canonical
/// CycloneDX 1.5 algorithm names (<c>SHA-512</c>, <c>SHA-384</c>, <c>SHA-256</c>, <c>SHA-1</c>) and lowercase hex.
/// Malformed or placeholder values are ignored rather than emitted as schema-invalid hashes.
/// </summary>
public static class PackageHashes
{
    public const string Sha512 = "SHA-512";
    public const string Sha384 = "SHA-384";
    public const string Sha256 = "SHA-256";
    public const string Sha1 = "SHA-1";

    /// <summary>NuGet <c>project.assets.json</c> <c>sha512</c> or <c>packages.lock.json</c> <c>contentHash</c> (base64 SHA-512).</summary>
    public static List<ComponentHash>? FromNuGetSha512(string? base64) =>
        TryBase64(Sha512, 64, base64) is { } h ? [h] : null;

    /// <summary>W3C Subresource Integrity string (e.g. <c>sha512-&lt;base64&gt;</c>, optionally space-separated).</summary>
    public static List<ComponentHash>? FromSri(string? integrity)
    {
        if (string.IsNullOrWhiteSpace(integrity))
        {
            return null;
        }

        List<ComponentHash>? list = null;
        foreach (var rawToken in integrity.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            var token = rawToken;
            var q = token.IndexOf('?', StringComparison.Ordinal);
            if (q >= 0)
            {
                token = token[..q];
            }

            var dash = token.IndexOf('-', StringComparison.Ordinal);
            if (dash <= 0 || dash == token.Length - 1)
            {
                continue;
            }

            var (alg, expectedBytes) = token[..dash].ToLowerInvariant() switch
            {
                "sha512" => (Sha512, 64),
                "sha384" => (Sha384, 48),
                "sha256" => (Sha256, 32),
                "sha1" => (Sha1, 20),
                _ => ("", 0),
            };
            if (expectedBytes == 0)
            {
                continue;
            }

            if (TryBase64(alg, expectedBytes, token[(dash + 1)..]) is { } h)
            {
                (list ??= []).Add(h);
            }
        }

        return Normalize(list);
    }

    /// <summary>Yarn classic <c>resolved</c> URL fragment (<c>#&lt;40-hex-sha1&gt;</c>).</summary>
    public static List<ComponentHash>? FromResolvedUrlFragment(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }

        var hash = url.LastIndexOf('#');
        if (hash < 0 || hash == url.Length - 1)
        {
            return null;
        }

        var frag = url[(hash + 1)..].Trim();
        if (frag.Length != 40 || !IsAsciiHex(frag))
        {
            return null;
        }

        return [new ComponentHash(Sha1, frag.ToLowerInvariant())];
    }

    public static List<ComponentHash>? Merge(params IEnumerable<ComponentHash>?[] sources)
    {
        List<ComponentHash>? all = null;
        foreach (var s in sources)
        {
            if (s is null)
            {
                continue;
            }

            foreach (var h in s)
            {
                (all ??= []).Add(h);
            }
        }

        return Normalize(all);
    }

    private static List<ComponentHash>? Normalize(List<ComponentHash>? list)
    {
        if (list is not { Count: > 0 })
        {
            return null;
        }

        var dedup = list
            .Distinct()
            .OrderBy(h => h.Algorithm, StringComparer.Ordinal)
            .ThenBy(h => h.Content, StringComparer.Ordinal)
            .ToList();
        return dedup.Count > 0 ? dedup : null;
    }

    private static ComponentHash? TryBase64(string alg, int expectedBytes, string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            return null;
        }

        var trimmed = base64.Trim();
        Span<byte> buf = stackalloc byte[expectedBytes];
        return Convert.TryFromBase64String(trimmed, buf, out var written) && written == expectedBytes
            ? new ComponentHash(alg, Convert.ToHexStringLower(buf))
            : null;
    }

    private static bool IsAsciiHex(string s)
    {
        foreach (var c in s)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
