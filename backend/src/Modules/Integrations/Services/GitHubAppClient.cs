using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Services;

public enum GitHubFailure
{
    /// <summary>The portal's own rules refuse the write. Nothing was sent.</summary>
    Blocked,
    /// <summary>GitHub answered and refused the request, so nothing was written.</summary>
    Rejected,
    /// <summary>GitHub asks to wait. Nothing was written.</summary>
    RateLimited,
    /// <summary>No usable answer. A write may have happened.</summary>
    Unavailable,
    /// <summary>An earlier write has no known result, and a person has to look.</summary>
    Uncertain
}

/// <summary>The message is safe to show: it never contains text from GitHub, credentials or what was being sent.</summary>
public sealed class GitHubException(GitHubFailure failure, string message, DateTimeOffset? retryAt = null, int? statusCode = null) : Exception(message)
{
    public GitHubFailure Failure { get; } = failure;
    public DateTimeOffset? RetryAt { get; } = retryAt;
    public int? StatusCode { get; } = statusCode;
}

public sealed record GitHubRepository(long Id, long OwnerId, string FullName, string Visibility, bool Archived, bool HasIssues)
{
    public string WebUrl => $"https://github.com/{FullName}";
}

public sealed record GitHubInstallation(string AppSlug, string Account, bool Suspended, bool CanReadMetadata, bool CanWriteIssues, bool CanWritePullRequests);

public sealed class GitHubCredentials(IDataProtectionProvider provider)
{
    private const string Prefix = "dp:v1:";

    private IDataProtector Protector(long appId) =>
        provider.CreateProtector("TrombaPortal.GitHub.AppKey.v1", appId.ToString(CultureInfo.InvariantCulture));

    public string Protect(long appId, string privateKey) => Prefix + Protector(appId).Protect(privateKey);

    public static bool IsPrivateKey(string pem)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            // A public key also imports. Only a private one can sign.
            rsa.SignData([1], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return rsa.KeySize >= 2048;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary>A token that identifies the app itself. GitHub accepts at most ten minutes.</summary>
    public string AppToken(IntegrationProviderSettings settings, DateTimeOffset now)
    {
        if (!IntegrationRouting.IsConnected(settings))
            throw new GitHubException(GitHubFailure.Blocked, "The GitHub App connection is not complete.");
        if (!settings.ProtectedPrivateKey!.StartsWith(Prefix, StringComparison.Ordinal))
            throw new CryptographicException("Unprotected GitHub credential.");
        using var rsa = RSA.Create();
        rsa.ImportFromPem(Protector(settings.AppId!.Value).Unprotect(settings.ProtectedPrivateKey[Prefix.Length..]));
        var head = Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = "JWT" }));
        var claims = Encode(JsonSerializer.SerializeToUtf8Bytes(new
        {
            iat = now.AddSeconds(-60).ToUnixTimeSeconds(),
            exp = now.AddMinutes(9).ToUnixTimeSeconds(),
            iss = settings.AppId.Value.ToString(CultureInfo.InvariantCulture)
        }));
        var signature = rsa.SignData(Encoding.ASCII.GetBytes($"{head}.{claims}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{head}.{claims}.{Encode(signature)}";
    }

    private static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>Talks to api.github.com as the company's GitHub App. Installation tokens live only in memory, for one operation.</summary>
public sealed partial class GitHubAppClient(IHttpClientFactory httpClientFactory, GitHubCredentials credentials)
{
    public const string HttpClientName = "GitHubApp";
    public const string ApiVersion = "2026-03-10";
    private const string Api = "https://api.github.com";

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9._-]{1,100}\z", RegexOptions.CultureInvariant)]
    private static partial Regex FullNamePattern();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9-]{0,99}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SlugPattern();

    public async Task<GitHubInstallation> ReadInstallationAsync(IntegrationProviderSettings settings, CancellationToken ct)
    {
        var jwt = credentials.AppToken(settings, DateTimeOffset.UtcNow);
        var slug = await AppSlugAsync(settings, jwt, ct);
        using var doc = await SendAsync(HttpMethod.Get, $"/app/installations/{Text(settings.InstallationId!.Value)}", jwt, null, ct);
        return Read(() =>
        {
            var root = doc.RootElement;
            if (root.GetProperty("app_id").GetInt64() != settings.AppId) throw new InvalidOperationException();
            var permissions = root.GetProperty("permissions");
            string? Permission(string name) => permissions.TryGetProperty(name, out var value) ? value.GetString() : null;
            return new GitHubInstallation(slug, root.GetProperty("account").GetProperty("login").GetString() ?? "",
                root.TryGetProperty("suspended_at", out var suspended) && suspended.ValueKind != JsonValueKind.Null,
                Permission("metadata") is "read" or "write", Permission("issues") == "write", Permission("pull_requests") == "write");
        });
    }

    /// <summary>The login under which the app writes. Only text by this login is ever recognised as the portal's own.</summary>
    public async Task<string> BotLoginAsync(IntegrationProviderSettings settings, CancellationToken ct) =>
        await AppSlugAsync(settings, credentials.AppToken(settings, DateTimeOffset.UtcNow), ct) + "[bot]";

    private async Task<string> AppSlugAsync(IntegrationProviderSettings settings, string jwt, CancellationToken ct)
    {
        using var doc = await SendAsync(HttpMethod.Get, "/app", jwt, null, ct);
        return Read(() =>
        {
            var slug = doc.RootElement.GetProperty("slug").GetString();
            return doc.RootElement.GetProperty("id").GetInt64() == settings.AppId && slug is not null && SlugPattern().IsMatch(slug)
                ? slug : throw new InvalidOperationException();
        });
    }

    /// <summary>A token for one repository and only the named permission, besides metadata.</summary>
    public Task<string> RepositoryTokenAsync(IntegrationProviderSettings settings, long repositoryId, string? permission, string access, CancellationToken ct)
    {
        var permissions = new Dictionary<string, string> { ["metadata"] = "read" };
        if (permission is not null) permissions[permission] = access;
        return TokenAsync(settings, new { repository_ids = new[] { repositoryId }, permissions }, ct);
    }

    private async Task<string> TokenAsync(IntegrationProviderSettings settings, object body, CancellationToken ct)
    {
        var jwt = credentials.AppToken(settings, DateTimeOffset.UtcNow);
        using var doc = await SendAsync(HttpMethod.Post, $"/app/installations/{Text(settings.InstallationId!.Value)}/access_tokens", jwt, body, ct);
        return Read(() => doc.RootElement.GetProperty("token").GetString() is { Length: > 0 } token ? token : throw new InvalidOperationException());
    }

    /// <summary>The repository as the installation sees it now. A token for one repository lists only that one.</summary>
    public async Task<GitHubRepository> ReadRepositoryAsync(string token, long repositoryId, CancellationToken ct)
    {
        using var doc = await SendAsync(HttpMethod.Get, "/installation/repositories?per_page=100", token, null, ct);
        return Read(() => doc.RootElement.GetProperty("repositories").EnumerateArray().Select(ReadRepository).ToList())
            .SingleOrDefault(r => r.Id == repositoryId)
            ?? throw new GitHubException(GitHubFailure.Blocked, "The GitHub App cannot access this repository.");
    }

    public async Task<(List<GitHubRepository> Repositories, bool Complete)> ListRepositoriesAsync(IntegrationProviderSettings settings, CancellationToken ct)
    {
        var token = await TokenAsync(settings, new { permissions = new Dictionary<string, string> { ["metadata"] = "read" } }, ct);
        List<GitHubRepository> all = [];
        for (var page = 1; page <= 10; page++)
        {
            using var doc = await SendAsync(HttpMethod.Get, $"/installation/repositories?per_page=100&page={Text(page)}", token, null, ct);
            var rows = Read(() => doc.RootElement.GetProperty("repositories").EnumerateArray().Select(ReadRepository).ToList());
            all.AddRange(rows);
            if (rows.Count < 100) return (all, true);
        }
        return (all, false);
    }

    private static GitHubRepository ReadRepository(JsonElement item)
    {
        var name = item.GetProperty("full_name").GetString();
        if (name is null || !FullNamePattern().IsMatch(name)) throw new InvalidOperationException();
        return new GitHubRepository(item.GetProperty("id").GetInt64(), item.GetProperty("owner").GetProperty("id").GetInt64(), name,
            item.TryGetProperty("visibility", out var visibility) ? visibility.GetString() ?? "unknown" : "unknown",
            item.GetProperty("archived").GetBoolean() || item.TryGetProperty("disabled", out var disabled) && disabled.GetBoolean(),
            item.GetProperty("has_issues").GetBoolean());
    }

    /// <summary>
    /// Sends one request. <paramref name="path"/> is built from numbers and names that <see cref="ReadRepositoryAsync"/> checked.
    /// </summary>
    public async Task<JsonDocument> SendAsync(HttpMethod method, string path, string bearer, object? body, CancellationToken ct)
    {
        using var client = httpClientFactory.CreateClient(HttpClientName);
        using var request = new HttpRequestMessage(method, Api + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.Add("X-GitHub-Api-Version", ApiVersion);
        if (body is not null) request.Content = JsonContent.Create(body);
        try
        {
            using var response = await client.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) throw await FailureAsync(response, ct);
            return await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or IOException
            || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            throw new GitHubException(GitHubFailure.Unavailable, "GitHub did not give a usable answer.");
        }
    }

    private static async Task<GitHubException> FailureAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var status = response.StatusCode;
        if (status is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests && await RetryAtAsync(response, ct) is { } retryAt)
            return new(GitHubFailure.RateLimited, "GitHub's rate limit was reached.", retryAt);
        if ((int)status >= 500 || status == HttpStatusCode.RequestTimeout)
            return new(GitHubFailure.Unavailable, $"GitHub is not available (HTTP {(int)status}).");
        return new(GitHubFailure.Rejected, status switch
        {
            HttpStatusCode.Unauthorized => "GitHub rejected the app credentials (HTTP 401).",
            HttpStatusCode.Forbidden => "The GitHub App lacks a required permission (HTTP 403).",
            HttpStatusCode.NotFound => "GitHub did not find the installation, repository or pull request (HTTP 404).",
            HttpStatusCode.Gone => "Issues are disabled in the GitHub repository (HTTP 410).",
            _ => $"GitHub rejected the request (HTTP {(int)status})."
        }, statusCode: (int)status);
    }

    // GitHub also answers 403 for a rate limit, and only the headers or the text tell it from a missing permission.
    private static async Task<DateTimeOffset?> RetryAtAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (response.Headers.RetryAfter is { } after)
            return after.Date ?? now + (after.Delta ?? TimeSpan.FromMinutes(1));
        if (Header("x-ratelimit-remaining") == "0")
            return long.TryParse(Header("x-ratelimit-reset"), NumberStyles.None, CultureInfo.InvariantCulture, out var reset)
                && reset < DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds(reset) : now.AddMinutes(1);
        if (response.StatusCode == HttpStatusCode.TooManyRequests
            || (await response.Content.ReadAsStringAsync(ct)).Contains("secondary rate limit", StringComparison.OrdinalIgnoreCase))
            return now.AddMinutes(1);
        return null;

        string? Header(string name) => response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault() : null;
    }

    /// <summary>Reads an answer. One without the documented fields counts as no answer.</summary>
    internal static T Read<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new GitHubException(GitHubFailure.Unavailable, "GitHub did not give a usable answer.");
        }
    }

    internal static string Text(long value) => value.ToString(CultureInfo.InvariantCulture);
}
