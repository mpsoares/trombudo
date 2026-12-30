using System.Text.RegularExpressions;

namespace TrombaPortal.Infrastructure.Observability;

/// <summary>
/// Mandatory secret redaction (decision A7, OBS-01): strips PATs, GitHub tokens, API keys,
/// Authorization headers, session cookies, Data Protection payloads, and password hashes from logs and telemetry.
/// </summary>
public static partial class SecretRedactor
{
    public const string Redacted = "[REDACTED]";

    private static readonly string[] SensitiveKeyFragments =
    [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "x-api-key",
        "authorization",
        "cookie",
        "securitystamp",
        "connectionstring",
        "privatekey",
        "credential",
        "rawkey",
        "keyhash",
        "passwordhash"
    ];

    public static bool IsSensitiveKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return false;
        foreach (var fragment in SensitiveKeyFragments)
        {
            if (key.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return PatKeyPattern().IsMatch(key);
    }

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input)) return input ?? string.Empty;

        var result = input;
        result = AuthorizationSchemePattern().Replace(result, $"$1 {Redacted}");
        result = HeaderAssignmentPattern().Replace(result, $"$1{Redacted}");
        result = KnownTokenPrefixPattern().Replace(result, Redacted);
        result = SessionCookiePattern().Replace(result, $"tromba.session={Redacted}");
        result = UrlUserInfoPattern().Replace(result, $"$1{Redacted}@");
        result = SensitiveQueryParamPattern().Replace(result, $"$1{Redacted}");
        return result;
    }

    public static object? RedactKeyValue(string? key, object? value)
    {
        if (IsSensitiveKey(key)) return Redacted;
        return value switch
        {
            null => null,
            string s => Redact(s),
            _ => value
        };
    }

    [GeneratedRegex(@"\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{4,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuthorizationSchemePattern();

    [GeneratedRegex(@"\b((?:X-Api-Key|Authorization|Cookie|Set-Cookie|PersonalAccessToken|GitHubToken|(?:Nvd)?ApiKey|NVD_API_KEY|Password|PasswordHash)\s*[:=]\s*)([^\s,;""']+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HeaderAssignmentPattern();

    [GeneratedRegex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_.\-]{8,}|\bgithub_pat_[A-Za-z0-9_]{8,}|\btrmb_[A-Za-z0-9_\-]{6,}|\bdp:v1:[A-Za-z0-9\-._~+/=]{8,}", RegexOptions.CultureInvariant)]
    private static partial Regex KnownTokenPrefixPattern();

    [GeneratedRegex(@"tromba\.session=[^;\s""']+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SessionCookiePattern();

    [GeneratedRegex(@"(https?://)([^/\s:@]+:[^/\s@]+)@", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlUserInfoPattern();

    [GeneratedRegex(@"([?&](?:token|api_key|apikey|pat|password|secret|access_token)=)([^&\s]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SensitiveQueryParamPattern();

    [GeneratedRegex(@"(?:^|[^A-Za-z])pat(?:$|[^A-Za-z])|(?:Azdo|AzureDevOps)Pat$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PatKeyPattern();
}
