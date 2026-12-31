using System.Net;
using System.Text.RegularExpressions;

namespace Tromba.Fix;

public enum AiFixScope
{
    Upgrades,
    Security,
    All,
}

public enum AiFixProviderKind
{
    None,
    Portal,
    Direct,
}

public enum AiFixSecuritySource
{
    Auto,
    Portal,
    LocalDiff,
}

public sealed class AiFixOptions
{
    public bool Enabled { get; set; }
    public AiFixScope Scope { get; set; } = AiFixScope.Upgrades;
    public AiFixProviderKind? ExplicitProvider { get; set; }
    public AiFixSecuritySource SecuritySource { get; set; } = AiFixSecuritySource.Auto;
    public string? PortalUrl { get; set; }
    public string? PortalProject { get; set; }
    public string? UserToken { get; set; }
    public bool UserTokenFromFlag { get; set; }
    public string? AiEndpoint { get; set; }
    public string? AiModel { get; set; }
    public string? AiApiKey { get; set; }
    public string? AiAuthHeader { get; set; }
    public string? TargetBranch { get; set; }
    public List<Guid> FindingIds { get; } = [];
    public string MaxUpgrade { get; set; } = "minor";
    public bool Transitive { get; set; } = true;
    public bool RunTests { get; set; } = true;
    public bool RequireTests { get; set; }
    public bool SkipTests { get; set; }
    public int MaxRetries { get; set; } = 2;
    public TimeSpan VerifyTimeout { get; set; } = TimeSpan.FromMinutes(15);
    public int RequestTimeoutSeconds { get; set; } = 120;
}

public sealed record ResolvedAiFixRouting(
    AiFixProviderKind Provider,
    Uri BaseUri,
    string DisplayDestination,
    string? UserToken,
    string? PortalProject,
    string? Model,
    string? DirectApiKey,
    string DirectAuthHeader,
    bool IsLoopback);

public sealed class AiFixUsageException(string message) : Exception(message);

public sealed class AiFixException(string message, string? code = null) : Exception(message)
{
    public string? Code { get; } = code;
}

public static partial class AiFixRouting
{
    public const string UserPatPrefix = "tromba_pat_";
    private const int UserPatEncodedLength = 43;
    public const int DefaultMaxPatchFiles = 8;
    public const int DefaultMaxPayloadBytes = 65536;
    public const int DefaultMaxOutputTokens = 4000;
    public const int MaxChangedLinesPerPhase = 400;

    [GeneratedRegex(@"\A[A-Za-z0-9-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValidHeaderRegex();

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

    public static ResolvedAiFixRouting Resolve(AiFixOptions opts, Func<string, string?> getEnv)
    {
        string? Env(string name) => getEnv(name)?.Trim() is { Length: > 0 } s ? s : null;

        if (opts.RequireTests && opts.SkipTests)
        {
            throw new AiFixUsageException("--ai-run-tests and --no-tests cannot both be specified");
        }

        if (opts.MaxRetries is < 0 or > 3)
        {
            throw new AiFixUsageException("--ai-max-retries must be between 0 and 3");
        }

        var portalUrl = opts.PortalUrl?.Trim() is { Length: > 0 } pu ? pu : Env("TROMBA_PORTAL_URL");
        var userToken = opts.UserToken?.Trim() is { Length: > 0 } ut ? ut : Env("TROMBA_USER_TOKEN");
        var portalProject = opts.PortalProject?.Trim() is { Length: > 0 } pp ? pp : Env("TROMBA_PORTAL_PROJECT");
        var pipelineApiKeyPresent = Env("TROMBA_API_KEY") is not null;

        var directEndpoint = opts.AiEndpoint?.Trim() is { Length: > 0 } de ? de : Env("TROMBA_AI_ENDPOINT");
        var directModel = opts.AiModel?.Trim() is { Length: > 0 } dm ? dm : Env("TROMBA_AI_MODEL");
        var directApiKey = opts.AiApiKey?.Trim() is { Length: > 0 } dk ? dk : Env("TROMBA_AI_API_KEY");
        var directAuthHeader = opts.AiAuthHeader?.Trim() is { Length: > 0 } dh ? dh : Env("TROMBA_AI_AUTH_HEADER") ?? "Authorization";

        var hasPortalConfig = portalUrl is not null || userToken is not null;
        var hasDirectConfig = directEndpoint is not null || directModel is not null;

        AiFixProviderKind provider;
        if (opts.ExplicitProvider is { } explicitKind and not AiFixProviderKind.None)
        {
            provider = explicitKind;
        }
        else if (hasPortalConfig && hasDirectConfig)
        {
            throw new AiFixUsageException("Both Portal and Direct AI settings are present. Pass --ai-provider portal or --ai-provider direct explicitly.");
        }
        else if (hasPortalConfig)
        {
            provider = AiFixProviderKind.Portal;
        }
        else if (hasDirectConfig)
        {
            provider = AiFixProviderKind.Direct;
        }
        else
        {
            throw new AiFixUsageException("No AI provider is configured. Set TROMBA_PORTAL_URL + TROMBA_USER_TOKEN for Portal mode, or --ai-endpoint + --ai-model for Direct mode.");
        }

        if (opts.FindingIds.Count > 0 && opts.SecuritySource == AiFixSecuritySource.LocalDiff)
        {
            throw new AiFixUsageException("--finding cannot be combined with --ai-security-source local-diff");
        }

        if (provider == AiFixProviderKind.Portal)
        {
            if (portalUrl is null)
            {
                throw new AiFixUsageException("Portal AI Fix requires --portal-url or TROMBA_PORTAL_URL");
            }

            if (userToken is null)
            {
                throw new AiFixUsageException(pipelineApiKeyPresent
                    ? "Portal AI Fix requires a personal access token (TROMBA_USER_TOKEN, tromba_pat_...). Pipeline API keys (TROMBA_API_KEY) are never accepted for developer AI Fix."
                    : "Portal AI Fix requires a personal access token via TROMBA_USER_TOKEN (tromba_pat_...)");
            }

            if (!IsWellFormedUserPat(userToken))
            {
                throw new AiFixUsageException("TROMBA_USER_TOKEN must be a valid personal access token starting with 'tromba_pat_'");
            }

            var (uri, isLoopback) = ValidateEndpointUri(portalUrl, "Portal URL");
            var display = $"Portal ({uri.GetLeftPart(UriPartial.Authority)}{uri.AbsolutePath.TrimEnd('/')})";
            return new ResolvedAiFixRouting(
                AiFixProviderKind.Portal,
                uri,
                display,
                userToken,
                portalProject,
                null,
                null,
                "Authorization",
                isLoopback);
        }

        // Direct OpenAI-compatible provider mode
        if (opts.SecuritySource == AiFixSecuritySource.Portal || opts.FindingIds.Count > 0)
        {
            throw new AiFixUsageException("Portal finding selection (--ai-security-source portal or --finding) is not allowed in Direct provider mode");
        }

        if (directEndpoint is null)
        {
            throw new AiFixUsageException("Direct AI Fix requires --ai-endpoint or TROMBA_AI_ENDPOINT");
        }

        if (directModel is null || directModel.Length > 120 || directModel.Any(char.IsControl))
        {
            throw new AiFixUsageException("Direct AI Fix requires a valid --ai-model or TROMBA_AI_MODEL");
        }

        if (!ValidHeaderRegex().IsMatch(directAuthHeader))
        {
            throw new AiFixUsageException("TROMBA_AI_AUTH_HEADER must be a valid HTTP header name");
        }

        var (directUri, directLoopback) = ValidateEndpointUri(directEndpoint, "AI endpoint");
        var scopeLabel = directLoopback ? "Direct local" : "Direct remote";
        var directDisplay = $"{scopeLabel} ({directUri.GetLeftPart(UriPartial.Authority)}{directUri.AbsolutePath.TrimEnd('/')}, model: {directModel})";
        return new ResolvedAiFixRouting(
            AiFixProviderKind.Direct,
            directUri,
            directDisplay,
            null,
            null,
            directModel,
            directApiKey,
            directAuthHeader,
            directLoopback);
    }

    public static (Uri Uri, bool IsLoopback) ValidateEndpointUri(string raw, string label)
    {
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            || uri.UserInfo.Length != 0
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0
            || uri.Host.Length == 0)
        {
            throw new AiFixUsageException($"{label} must be an absolute URL without credentials, query or fragment");
        }

        var isLoopback = IsLoopbackHost(uri.Host);
        if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            return (EnsureTrailingSlash(uri), isLoopback);
        }

        if (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && isLoopback)
        {
            return (EnsureTrailingSlash(uri), true);
        }

        throw new AiFixUsageException($"{label} must use https:// (http:// is allowed only for loopback hosts localhost, 127.0.0.1 or [::1])");
    }

    public static bool IsLoopbackHost(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip);
    }

    private static Uri EnsureTrailingSlash(Uri uri)
    {
        var s = uri.AbsoluteUri.TrimEnd('/') + "/";
        return new Uri(s, UriKind.Absolute);
    }
}
