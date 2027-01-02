using System.Text;
using System.Text.RegularExpressions;

namespace TrombaPortal.Infrastructure.Packages;

public enum PackageUrlError
{
    None = 0,
    InvalidPurl = 1,
    UnsupportedType = 2,
    MissingVersion = 3
}

public sealed record ParsedPackageUrl(
    string RawType,
    string Ecosystem,
    string Name,
    string Version);

/// <summary>
/// Writes Package URLs (purls), and reads them for the six ecosystems supported by SBOM import
/// (plan/specs/sbom-import.md §3.2.2–3.2.3).
/// </summary>
public static partial class PackageUrl
{
    [GeneratedRegex("[-_.]+", RegexOptions.CultureInvariant)]
    private static partial Regex Pep503SeparatorRegex();

    /// <summary>The purl of a package as the portal stores it. <see cref="TryParse(string?, out ParsedPackageUrl?)"/> reads it back.</summary>
    public static string Build(string ecosystem, string name, string version)
    {
        var purlType = ecosystem.Trim().ToLowerInvariant() switch
        {
            "nuget" => "nuget",
            "npm" => "npm",
            "pypi" => "pypi",
            "maven" => "maven",
            "cargo" => "cargo",
            "go" or "golang" => "golang",
            _ => ecosystem.Trim().ToLowerInvariant()
        };

        // Maven packages are stored as group:artifact. In a purl the group is the namespace.
        var path = purlType == "maven" ? name.Trim().Replace(':', '/') : name.Trim();
        var encodedName = string.Join("/", path.Split('/').Select(Uri.EscapeDataString));
        // Go modules are stored without the "v" of their version (OSV form), but a purl has it. The standard library has none.
        var purlVersion = version.Trim();
        if (purlType == "golang" && path != "stdlib" && purlVersion.Length > 0 && char.IsAsciiDigit(purlVersion[0]))
            purlVersion = "v" + purlVersion;
        var encodedVer = Uri.EscapeDataString(purlVersion);
        return $"pkg:{purlType}/{encodedName}@{encodedVer}";
    }

    public static bool TryParse(string? raw, out ParsedPackageUrl? result) =>
        TryParse(raw, out result, out _, out _);

    /// <param name="versionOptional">For a search: without a version the result has an empty one.</param>
    public static bool TryParse(
        string? raw,
        out ParsedPackageUrl? result,
        out PackageUrlError error,
        out string? unsupportedType,
        bool versionOptional = false)
    {
        result = null;
        unsupportedType = null;
        error = PackageUrlError.InvalidPurl;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var span = raw.AsSpan().Trim();
        if (!span.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        span = span[4..];
        // Purl spec allows leading slashes after "pkg:" (e.g. pkg://npm/lodash@4.17.21).
        while (span.Length > 0 && span[0] == '/')
        {
            span = span[1..];
        }

        // Strip subpath (#...) and qualifiers (?...) right-to-left.
        var hashIdx = span.IndexOf('#');
        if (hashIdx >= 0)
        {
            span = span[..hashIdx];
        }

        var queryIdx = span.IndexOf('?');
        if (queryIdx >= 0)
        {
            span = span[..queryIdx];
        }

        var typeSlash = span.IndexOf('/');
        if (typeSlash <= 0)
        {
            return false;
        }

        var rawType = span[..typeSlash].ToString().Trim().ToLowerInvariant();
        if (!IsValidTypeToken(rawType))
        {
            return false;
        }

        var remainder = span[(typeSlash + 1)..];
        while (remainder.Length > 0 && remainder[0] == '/')
        {
            remainder = remainder[1..];
        }

        if (remainder.Length == 0)
        {
            return false;
        }

        // Split version on the LAST '@' (npm namespaces can start with '@' or '%40').
        var atIdx = remainder.LastIndexOf('@');
        ReadOnlySpan<char> pathPart;
        ReadOnlySpan<char> versionPart;
        var hasAt = atIdx >= 0;
        if (hasAt)
        {
            // Distinguish an unencoded npm scope like "@angular/core" with no version from "name@version".
            var afterAt = remainder[(atIdx + 1)..];
            if (afterAt.IndexOf('/') >= 0)
            {
                pathPart = remainder;
                versionPart = ReadOnlySpan<char>.Empty;
                hasAt = false;
            }
            else
            {
                pathPart = remainder[..atIdx];
                versionPart = afterAt;
            }
        }
        else
        {
            pathPart = remainder;
            versionPart = ReadOnlySpan<char>.Empty;
        }

        while (pathPart.Length > 0 && pathPart[^1] == '/')
        {
            pathPart = pathPart[..^1];
        }

        if (pathPart.Length == 0)
        {
            return false;
        }

        var segments = pathPart.ToString().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return false;
        }

        var decodedSegments = new string[segments.Length];
        for (var i = 0; i < segments.Length; i++)
        {
            if (!TryPercentDecode(segments[i], out var decoded) || string.IsNullOrWhiteSpace(decoded))
            {
                return false;
            }
            decodedSegments[i] = decoded.Trim();
        }

        string? decodedVersion = null;
        if (hasAt)
        {
            if (!TryPercentDecode(versionPart.ToString(), out var ver))
            {
                return false;
            }
            decodedVersion = ver.Trim();
        }

        // Check supported type before missing-version so unsupported types are accurately categorized.
        if (rawType is not ("nuget" or "npm" or "pypi" or "maven" or "golang" or "cargo"))
        {
            error = PackageUrlError.UnsupportedType;
            unsupportedType = rawType;
            return false;
        }

        if (string.IsNullOrWhiteSpace(decodedVersion)) decodedVersion = "";
        if (decodedVersion.Length == 0 && !versionOptional)
        {
            error = PackageUrlError.MissingVersion;
            return false;
        }

        var namePart = decodedSegments[^1];
        var namespaceParts = decodedSegments.Length > 1 ? decodedSegments[..^1] : [];

        string ecosystem;
        string normalizedName;
        var normalizedVersion = decodedVersion;

        switch (rawType)
        {
            case "nuget":
                if (namespaceParts.Length > 0) return false;
                ecosystem = "nuget";
                normalizedName = namePart;
                break;

            case "npm":
                if (namespaceParts.Length > 1) return false;
                ecosystem = "npm";
                if (namespaceParts.Length == 1)
                {
                    var ns = namespaceParts[0];
                    normalizedName = ns.StartsWith('@') ? $"{ns}/{namePart}" : $"@{ns}/{namePart}";
                }
                else
                {
                    normalizedName = namePart;
                }
                break;

            case "pypi":
                if (namespaceParts.Length > 0) return false;
                ecosystem = "pypi";
                normalizedName = Pep503SeparatorRegex().Replace(namePart.ToLowerInvariant(), "-");
                break;

            case "maven":
                if (namespaceParts.Length == 0) return false;
                ecosystem = "maven";
                normalizedName = $"{string.Join('/', namespaceParts)}:{namePart}";
                break;

            case "golang":
                ecosystem = "go";
                normalizedName = namespaceParts.Length > 0
                    ? $"{string.Join('/', namespaceParts)}/{namePart}"
                    : namePart;
                // OSV's Go ecosystem uses SemVer without a leading "v" (e.g. "0.17.0"). Normalizing
                // strips a leading "v"/"V" followed by a digit so syft ("v0.17.0") and trivy ("0.17.0")
                // share one catalog row.
                if (normalizedVersion.Length > 1
                    && (normalizedVersion[0] == 'v' || normalizedVersion[0] == 'V')
                    && char.IsAsciiDigit(normalizedVersion[1]))
                {
                    normalizedVersion = normalizedVersion[1..];
                }
                break;

            case "cargo":
                if (namespaceParts.Length > 0) return false;
                ecosystem = "cargo";
                normalizedName = namePart;
                break;

            default:
                error = PackageUrlError.UnsupportedType;
                unsupportedType = rawType;
                return false;
        }

        if (string.IsNullOrWhiteSpace(normalizedName) || (decodedVersion.Length > 0 && string.IsNullOrWhiteSpace(normalizedVersion)))
        {
            error = PackageUrlError.InvalidPurl;
            return false;
        }

        error = PackageUrlError.None;
        result = new ParsedPackageUrl(rawType, ecosystem, normalizedName, normalizedVersion);
        return true;
    }

    private static bool IsValidTypeToken(string type)
    {
        if (type.Length == 0 || !char.IsAsciiLetter(type[0]))
        {
            return false;
        }

        foreach (var ch in type)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '+' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryPercentDecode(string input, out string decoded)
    {
        decoded = string.Empty;
        if (!input.Contains('%'))
        {
            decoded = input;
            return true;
        }

        var bytes = new List<byte>(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '%')
            {
                if (i + 2 >= input.Length) return false;
                var hi = HexValue(input[i + 1]);
                var lo = HexValue(input[i + 2]);
                if (hi < 0 || lo < 0) return false;
                bytes.Add((byte)((hi << 4) | lo));
                i += 2;
            }
            else
            {
                if (ch <= 0x7F)
                {
                    bytes.Add((byte)ch);
                }
                else
                {
                    bytes.AddRange(Encoding.UTF8.GetBytes([ch]));
                }
            }
        }

        decoded = Encoding.UTF8.GetString(bytes.ToArray());
        return true;
    }

    private static int HexValue(char ch) => ch switch
    {
        >= '0' and <= '9' => ch - '0',
        >= 'a' and <= 'f' => ch - 'a' + 10,
        >= 'A' and <= 'F' => ch - 'A' + 10,
        _ => -1
    };
}
