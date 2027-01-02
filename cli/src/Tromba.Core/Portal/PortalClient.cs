using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tromba.Advisory;
using Tromba.Cache;
using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Portal;

public sealed record PortalEffectivePolicy(
    string? ProjectSlug,
    Guid? ProjectId,
    IReadOnlyList<PortalLicenseRule> LicenseRules,
    IReadOnlyList<PortalSuppressionRule> Suppressions);

public sealed record PortalCachedPolicy(
    string? ETag,
    PortalEffectivePolicy Policy);

public sealed record PortalLicenseRule(
    string SpdxId,
    string Decision,
    string Scope,
    DateTimeOffset UpdatedAt);

public sealed record PortalSuppressionRule(
    Guid Id,
    string TargetType,
    string TargetValue,
    string ReasonType,
    string Justification,
    DateTimeOffset ExpiresAt,
    string Scope,
    string? VexKind = null);

public sealed record PortalScanComponent(
    string Path,
    string Kind,
    string Ecosystem,
    string Name,
    IReadOnlyList<string> Solutions,
    string? WorkspaceRoot,
    string Classification,
    string ClassificationReason);

public sealed record PortalScanPackageComponent(
    string Path,
    bool IsTransitive,
    bool? IsDev = null,
    IReadOnlyList<string>? DependencyPath = null);

public sealed record PortalScanPackage(
    string Ecosystem,
    string Name,
    string Version,
    bool IsTransitive,
    string? License = null,
    bool? IsDev = null,
    bool IsTestProject = false,
    IReadOnlyList<PortalScanPackageComponent>? Components = null,
    bool Excluded = false,
    string? ExcludedBy = null,
    IReadOnlyList<ComponentHash>? Hashes = null,
    IReadOnlyList<string>? DependencyPath = null);

/// <summary>
/// Static reachability verdict for one finding (report schema 1.4.0 <c>reachability</c>). Information only: the portal
/// never lets it change severity, SLA, alerts or policy. Absent means "not analysed", which is not the same as unknown.
/// </summary>
public sealed record PortalReachability(
    string Status,
    string? Level = null,
    IReadOnlyList<string>? Symbols = null,
    IReadOnlyList<string>? Evidence = null,
    string? Reason = null);

/// <summary>
/// <see cref="Aliases"/> are the advisory's other IDs, so that a portal suppression written for any of them applies.
/// <see cref="IsSuppressed"/> says what this scan did. The portal decides the status from its own approved suppressions.
/// </summary>
public sealed record PortalScanFinding(
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string Type,
    string ExternalId,
    string Severity,
    string? FixedVersion,
    decimal? EpssScore,
    bool IsKev,
    bool IsSuppressed = false,
    PortalReachability? Reachability = null,
    IReadOnlyList<string>? Aliases = null,
    string? Summary = null,
    decimal? CvssScore = null);

public sealed record PortalLocalSuppression(
    string TargetType,
    string TargetValue,
    string Kind,
    string Justification,
    DateTimeOffset ExpiresAt,
    string? Author = null);

/// <summary>
/// How good the scan was. The portal resolves a finding that an upload leaves out only when the assessment is complete and the
/// view is full. After a failed one it also keeps its package list.
/// </summary>
public sealed record PortalScanAssessment(string? Id, string? SourceRevision, string Status, PortalReportView ReportView);

public sealed record PortalReportView(string Kind, int Total, int Visible, IReadOnlyList<string>? Filters = null);

/// <summary>
/// <see cref="UncheckedComponents"/> are project files the scan found but did not check. The portal keeps their packages and
/// findings instead of reading them as removed.
/// </summary>
public sealed record PortalScanUploadRequest(
    string ProjectSlug,
    string? ProjectName,
    string? DefaultBranch,
    string? RepositoryUrl,
    string Branch,
    string CommitSha,
    string Source,
    DateTimeOffset ScannedAt,
    IReadOnlyList<PortalScanPackage> Packages,
    IReadOnlyList<PortalScanFinding> Findings,
    IReadOnlyList<PortalLocalSuppression>? LocalSuppressions = null,
    bool CreateProject = false,
    string? ScanRoot = null,
    IReadOnlyList<PortalScanComponent>? Components = null,
    PortalScanAssessment? Assessment = null,
    IReadOnlyList<string>? UncheckedComponents = null);

public sealed record PortalScanUploadResponse(
    Guid ScanId,
    Guid ProjectId,
    string ProjectSlug,
    string Branch,
    string CommitSha,
    bool DefaultBranchUpdated,
    bool ProjectCreated = false);

public sealed record PortalUploadSummary(
    string ProjectUrl,
    string ProjectSlug,
    Guid ProjectId,
    Guid ScanId,
    bool DefaultBranchUpdated,
    int PackageCount,
    int FindingCount,
    bool ProjectCreated = false);

public sealed record PortalProbeResult(
    bool Configured,
    bool Healthy,
    bool Authenticated,
    bool ProjectExists,
    HttpStatusCode? StatusCode,
    int LicenseRuleCount,
    int SuppressionCount,
    string Status,
    string Summary,
    string? Detail = null,
    string? NextStep = null);

public sealed record PortalContext(
    Uri BaseUri,
    string ApiKey,
    string ProjectSlug,
    string ProjectName,
    string Branch,
    string DefaultBranch,
    string CommitSha,
    string? RepositoryUrl,
    bool Strict = false,
    bool CreateProject = false,
    string ProjectSlugSource = "default",
    string? TargetDirectory = null,
    string? RepoRoot = null,
    bool UsesUserPat = false)
{
    internal string MissingProjectWarning => UsesUserPat
        ? $"portal project \"{ProjectSlug}\" not found (slug from {ProjectSlugSource}); using global portal policy"
        : $"portal project \"{ProjectSlug}\" not found (slug from {ProjectSlugSource}); the scan will not be uploaded. " +
          "Create the project in the portal, pass the right slug with --portal-project, or rerun with --portal-create-project";

    public string BuildProjectUiUrl(Guid projectId) =>
        new Uri(BaseUri, $"projects/{projectId}").ToString();

    public static PortalContext? Resolve(
        ScanOptions opts,
        string displayTarget,
        string? sourceRevision,
        Func<string, string?> env,
        List<string> warnings,
        bool allowUserPat = false)
    {
        var rawUrl = !string.IsNullOrWhiteSpace(opts.PortalUrl)
            ? opts.PortalUrl.Trim()
            : env("TROMBA_PORTAL_URL")?.Trim();

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var baseUri)
            || (baseUri.Scheme != Uri.UriSchemeHttp && baseUri.Scheme != Uri.UriSchemeHttps))
        {
            warnings.Add($"portal URL \"{rawUrl}\" is invalid (expected http:// or https://); continuing in degraded fallback mode with local policy");
            return null;
        }

        var apiKey = !string.IsNullOrWhiteSpace(opts.ApiKey)
            ? opts.ApiKey.Trim()
            : env("TROMBA_API_KEY")?.Trim();

        var usesUserPat = false;
        if (string.IsNullOrWhiteSpace(apiKey) && allowUserPat)
        {
            var userToken = env("TROMBA_USER_TOKEN")?.Trim();
            if (!string.IsNullOrWhiteSpace(userToken))
            {
                if (!Tromba.Fix.AiFixRouting.IsWellFormedUserPat(userToken))
                {
                    warnings.Add("TROMBA_USER_TOKEN is not a valid personal access token (expected prefix 'tromba_pat_'); continuing in degraded fallback mode with local policy");
                    return null;
                }

                apiKey = userToken;
                usesUserPat = true;
            }
        }

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            warnings.Add(allowUserPat
                ? "portal URL is configured without an API key (--api-key or TROMBA_API_KEY) or personal access token (TROMBA_USER_TOKEN); continuing in degraded fallback mode with local policy"
                : "portal URL is configured without an API key (--api-key or TROMBA_API_KEY); continuing in degraded fallback mode with local policy");
            return null;
        }

        var repoDir = Directory.Exists(displayTarget)
            ? displayTarget
            : Path.GetDirectoryName(displayTarget) ?? displayTarget;

        var (gitBranch, gitSha, gitDefaultBranch, gitRemoteUrl, gitRoot) = ReadGitMetadata(repoDir);
        var localDirPath = gitRoot ?? repoDir;
        var localDirSource = gitRoot is not null ? "repository directory name" : "directory name";

        var project = env("TROMBA_PORTAL_PROJECT");
        var github = env("GITHUB_REPOSITORY");
        var (rawProjectName, nameSource) = FirstProjectValue(
            (opts.PortalProject, "--portal-project"),
            (project, "TROMBA_PORTAL_PROJECT"),
            (env("BUILD_REPOSITORY_NAME"), "BUILD_REPOSITORY_NAME"),
            (env("CI_PROJECT_NAME"), "CI_PROJECT_NAME"),
            (ExtractRepoName(github), "GITHUB_REPOSITORY"),
            (Path.GetFileName(localDirPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)), localDirSource),
            ("default-project", "default"));

        var (rawSlug, slugSource) = FirstProjectValue(
            (opts.PortalProject, "--portal-project"),
            (project, "TROMBA_PORTAL_PROJECT"),
            (github, "GITHUB_REPOSITORY"),
            (env("CI_PROJECT_PATH"), "CI_PROJECT_PATH"),
            (rawProjectName, nameSource));

        var branch = FirstNonEmpty(
            opts.PortalBranch,
            env("TROMBA_PORTAL_BRANCH"),
            env("GITHUB_REF_NAME"),
            env("BUILD_SOURCEBRANCHNAME"),
            env("CI_COMMIT_REF_NAME"),
            gitBranch,
            "main")!;

        var defaultBranch = FirstNonEmpty(
            opts.PortalDefaultBranch,
            env("TROMBA_PORTAL_DEFAULT_BRANCH"),
            env("CI_DEFAULT_BRANCH"),
            gitDefaultBranch,
            "main")!;

        var commitSha = FirstNonEmpty(
            sourceRevision,
            env("GITHUB_SHA"),
            env("BUILD_SOURCEVERSION"),
            env("CI_COMMIT_SHA"),
            gitSha,
            "unknown")!;

        var repoUrl = SanitizeRepositoryUrl(FirstNonEmpty(
            env("BUILD_REPOSITORY_URI"),
            env("CI_PROJECT_URL"),
            CombineGitHubRepoUrl(env("GITHUB_SERVER_URL"), github),
            gitRemoteUrl));

        var strict = opts.PortalStrict || ScanPipeline.IsTruthy(env("TROMBA_PORTAL_STRICT"));

        var normalizedBase = new Uri(baseUri.ToString().TrimEnd('/') + "/");
        return new PortalContext(
            normalizedBase,
            apiKey,
            NormalizeSlug(rawSlug),
            rawProjectName,
            branch,
            defaultBranch,
            commitSha,
            repoUrl,
            strict,
            !usesUserPat && (opts.PortalCreateProject || ScanPipeline.IsTruthy(env("TROMBA_PORTAL_CREATE_PROJECT"))),
            slugSource,
            TargetDirectory: Path.GetFullPath(repoDir),
            RepoRoot: gitRoot ?? Path.GetFullPath(repoDir),
            UsesUserPat: usesUserPat);
    }

    private static (string Value, string Source) FirstProjectValue(params (string? Value, string Source)[] candidates)
    {
        var (value, source) = candidates.First(c => !string.IsNullOrWhiteSpace(c.Value));
        return (value!.Trim(), source);
    }

    private static string? FirstNonEmpty(params string?[] values)
    {
        foreach (var v in values)
        {
            if (!string.IsNullOrWhiteSpace(v))
            {
                return v.Trim();
            }
        }
        return null;
    }

    private static string? ExtractRepoName(string? ownerAndRepo)
    {
        if (string.IsNullOrWhiteSpace(ownerAndRepo)) return null;
        var idx = ownerAndRepo.LastIndexOf('/');
        return idx >= 0 && idx + 1 < ownerAndRepo.Length ? ownerAndRepo[(idx + 1)..] : ownerAndRepo;
    }

    private static string? CombineGitHubRepoUrl(string? serverUrl, string? repo)
    {
        if (string.IsNullOrWhiteSpace(serverUrl) || string.IsNullOrWhiteSpace(repo)) return null;
        return $"{serverUrl.Trim().TrimEnd('/')}/{repo.Trim().TrimStart('/')}";
    }

    internal static string NormalizeSlug(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw.Trim().ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
            }
            else if (ch is '/' or ' ' or '\\')
            {
                sb.Append('-');
            }
        }
        var result = sb.ToString().Trim('-');
        return result.Length > 0 ? result[..Math.Min(150, result.Length)] : "default-project";
    }

    /// <summary>
    /// Normalizes common git remote URLs (including SCP-style SSH) to browsable HTTPS URLs and strips embedded credentials.
    /// </summary>
    internal static string? SanitizeRepositoryUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var trimmed = raw.Trim();

        // SCP-style git remote: git@github.com:org/repo.git
        if (!trimmed.Contains("://", StringComparison.Ordinal))
        {
            var at = trimmed.IndexOf('@', StringComparison.Ordinal);
            var colon = at >= 0 ? trimmed.IndexOf(':', at + 1) : -1;
            if (at >= 0 && colon > at + 1 && colon + 1 < trimmed.Length)
            {
                var host = trimmed[(at + 1)..colon];
                var path = trimmed[(colon + 1)..].TrimStart('/');
                if (path.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
                {
                    path = path[..^4];
                }
                return $"https://{host}/{path}";
            }

            return null;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (uri.Scheme is not ("http" or "https" or "ssh"))
        {
            return null;
        }

        var builder = new UriBuilder(uri)
        {
            UserName = string.Empty,
            Password = string.Empty,
            Query = string.Empty,
            Fragment = string.Empty,
        };

        if (string.Equals(uri.Scheme, "ssh", StringComparison.OrdinalIgnoreCase))
        {
            builder.Scheme = "https";
            builder.Port = -1;
        }

        var clean = builder.Uri.ToString().TrimEnd('/');
        if (clean.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
        {
            clean = clean[..^4];
        }

        return clean;
    }

    internal static string? ParseOriginRemoteUrl(string gitConfigText)
    {
        var inOrigin = false;
        using var reader = new StringReader(gitConfigText);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                inOrigin = string.Equals(trimmed, "[remote \"origin\"]", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (inOrigin)
            {
                var eq = trimmed.IndexOf('=', StringComparison.Ordinal);
                if (eq > 0 && string.Equals(trimmed[..eq].Trim(), "url", StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed[(eq + 1)..].Trim();
                }
            }
        }

        return null;
    }

    private static (string? Branch, string? CommitSha, string? DefaultBranch, string? RemoteUrl, string? GitRoot) ReadGitMetadata(string startDir)
    {
        try
        {
            for (var cur = Path.GetFullPath(startDir); cur is not null; cur = Path.GetDirectoryName(cur))
            {
                var dotGit = Path.Combine(cur, ".git");
                string? gitDir = null;
                if (Directory.Exists(dotGit))
                {
                    gitDir = dotGit;
                }
                else if (File.Exists(dotGit))
                {
                    var line = File.ReadAllText(dotGit).Trim();
                    if (line.StartsWith("gitdir:", StringComparison.OrdinalIgnoreCase))
                    {
                        var rel = line["gitdir:".Length..].Trim();
                        gitDir = Path.GetFullPath(rel, cur);
                    }
                }

                if (gitDir is null) continue;

                // Resolve common git dir for linked worktrees (.git/commondir) so config & remotes are found too.
                var commonGitDir = gitDir;
                var commonDirFile = Path.Combine(gitDir, "commondir");
                if (File.Exists(commonDirFile))
                {
                    var relCommon = File.ReadAllText(commonDirFile).Trim();
                    if (!string.IsNullOrWhiteSpace(relCommon))
                    {
                        commonGitDir = Path.GetFullPath(relCommon, gitDir);
                    }
                }

                string? remoteUrl = null;
                var configPath = Path.Combine(commonGitDir, "config");
                if (File.Exists(configPath))
                {
                    remoteUrl = ParseOriginRemoteUrl(File.ReadAllText(configPath));
                }

                string? defaultBranch = null;
                var originHeadPath = Path.Combine(commonGitDir, "refs", "remotes", "origin", "HEAD");
                if (File.Exists(originHeadPath))
                {
                    var originHead = File.ReadAllText(originHeadPath).Trim();
                    const string prefix = "ref: refs/remotes/origin/";
                    if (originHead.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        defaultBranch = originHead[prefix.Length..].Trim();
                    }
                }

                var headPath = Path.Combine(gitDir, "HEAD");
                if (!File.Exists(headPath)) return (null, null, defaultBranch, remoteUrl, cur);

                var head = File.ReadAllText(headPath).Trim();
                if (head.StartsWith("ref:", StringComparison.OrdinalIgnoreCase))
                {
                    var refName = head["ref:".Length..].Trim();
                    var branch = refName.StartsWith("refs/heads/", StringComparison.Ordinal)
                        ? refName["refs/heads/".Length..]
                        : refName;
                    var refFile = Path.Combine(commonGitDir, refName.Replace('/', Path.DirectorySeparatorChar));
                    string? sha = File.Exists(refFile) ? File.ReadAllText(refFile).Trim() : null;
                    return (branch, sha is { Length: >= 7 } ? sha : null, defaultBranch, remoteUrl, cur);
                }

                return (null, head.Length >= 7 ? head : null, defaultBranch, remoteUrl, cur);
            }
        }
        catch
        {
            // Best-effort git metadata discovery; never fail a scan.
        }

        return (null, null, null, null, null);
    }
}

public sealed record PortalPolicyFetchResult(
    PortalEffectivePolicy? Policy,
    bool Degraded,
    bool FromCache,
    string? Warning,
    bool ProjectMissing = false);

public sealed record PortalScanUploadResult(
    PortalScanUploadResponse? Response,
    bool Degraded,
    string? Warning,
    bool ProjectMissing = false);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(PortalEffectivePolicy))]
[JsonSerializable(typeof(PortalCachedPolicy))]
[JsonSerializable(typeof(PortalScanUploadRequest))]
[JsonSerializable(typeof(PortalScanUploadResponse))]
[JsonSerializable(typeof(PortalPackageQuestions))]
[JsonSerializable(typeof(PortalSyncRequest))]
[JsonSerializable(typeof(PortalSyncAnswer))]
[JsonSerializable(typeof(PortalSbomAnswer))]
[JsonSerializable(typeof(PrReviewConfig))]
[JsonSerializable(typeof(PrReviewUpload))]
[JsonSerializable(typeof(PrReviewAnswer))]
[JsonSerializable(typeof(PortalPackageAnswers))]
internal partial class PortalJsonContext : JsonSerializerContext;

public static partial class PortalClient
{
    private const string ApiKeyHeader = "X-Api-Key";
    private const string CacheNamespace = "portal-policy";
    internal const int GzipThresholdBytes = 16 * 1024;
    private const int MaxTransientRetries = 2;

    public static async Task<PortalPolicyFetchResult> FetchPolicyAsync(
        PortalContext context,
        HttpClient http,
        TimeSpan timeout,
        DiskCache? cache,
        Action<string> verbose,
        CancellationToken ct,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        var cacheKey = $"{context.BaseUri}::{context.ProjectSlug}";
        var cachedEntry = TryReadCachedPolicy(cache, cacheKey);
        var projectMissing = false;
        string? missingWarning = null;

        // A failed global fetch must not undo the project 404, even when a cached policy is available.
        PortalPolicyFetchResult Fallback(string warning)
        {
            if (missingWarning is not null) warning = $"{missingWarning}. {warning}";
            if (cachedEntry is not null) warning += " (using cached portal policy)";
            return new PortalPolicyFetchResult(cachedEntry?.Policy, Degraded: true, FromCache: cachedEntry is not null,
                Warning: warning, ProjectMissing: projectMissing);
        }

        try
        {
            var projectUri = new Uri(context.BaseUri, $"api/v1/policy?project={Uri.EscapeDataString(context.ProjectSlug)}");
            var (status, body, etag) = await GetWithApiKeyAsync(
                http, projectUri, context.ApiKey, cachedEntry?.ETag, timeout, delay, ct, context.UsesUserPat).ConfigureAwait(false);

            if (status == HttpStatusCode.NotFound)
            {
                projectMissing = true;
                if (context.CreateProject)
                {
                    verbose($"portal project \"{context.ProjectSlug}\" not found; it will be created on upload (--portal-create-project)");
                }
                else
                {
                    missingWarning = context.MissingProjectWarning;
                }

                // Global policy still applies to local evaluation when upload is skipped.
                var globalUri = new Uri(context.BaseUri, "api/v1/policy");
                (status, body, etag) = await GetWithApiKeyAsync(
                    http, globalUri, context.ApiKey, cachedEntry?.ETag, timeout, delay, ct, context.UsesUserPat).ConfigureAwait(false);
            }

            if (status == HttpStatusCode.NotModified && cachedEntry is not null)
            {
                verbose($"portal policy unchanged (HTTP 304 Not Modified; {cachedEntry.Policy.LicenseRules.Count} license rule(s), {cachedEntry.Policy.Suppressions.Count} active suppression(s))");
                cache?.Set(CacheNamespace, cacheKey, cachedEntry, PortalJsonContext.Default.PortalCachedPolicy); // Still current, so its age starts again.
                return new PortalPolicyFetchResult(cachedEntry.Policy, Degraded: false, FromCache: true, Warning: missingWarning, ProjectMissing: projectMissing);
            }

            if (status == HttpStatusCode.Unauthorized)
            {
                return Fallback(context.UsesUserPat
                    ? "portal authentication failed (HTTP 401 Unauthorized): check TROMBA_USER_TOKEN (token may be invalid, expired or revoked); continuing in degraded fallback mode with local policy"
                    : "portal authentication failed (HTTP 401 Unauthorized): check --api-key / TROMBA_API_KEY (key may be invalid or revoked); continuing in degraded fallback mode with local policy");
            }

            if (status == HttpStatusCode.Forbidden)
            {
                return Fallback(context.UsesUserPat
                    ? $"portal access denied (HTTP 403 Forbidden) for project \"{context.ProjectSlug}\": verify the user account has completed password setup and has policy read access; continuing in degraded fallback mode with local policy"
                    : $"portal access denied (HTTP 403 Forbidden) for project \"{context.ProjectSlug}\": API key may be scoped to a different project; continuing in degraded fallback mode with local policy");
            }

            if ((int)status < 200 || (int)status >= 300)
            {
                return Fallback($"portal policy sync failed (HTTP {(int)status}); continuing in degraded fallback mode with local policy");
            }

            var policy = JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalEffectivePolicy);
            if (policy is null)
            {
                return Fallback("portal returned an empty policy response; continuing in degraded fallback mode with local policy");
            }

            cache?.Set(CacheNamespace, cacheKey, new PortalCachedPolicy(etag, policy), PortalJsonContext.Default.PortalCachedPolicy);
            verbose($"fetched portal policy ({policy.LicenseRules.Count} license rule(s), {policy.Suppressions.Count} active suppression(s))");
            return new PortalPolicyFetchResult(policy, Degraded: false, FromCache: false, Warning: missingWarning, ProjectMissing: projectMissing);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            var reason = ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message;
            return Fallback($"portal unreachable at {context.BaseUri} ({reason}); continuing in degraded fallback mode with local policy");
        }
    }

    public static async Task<PortalProbeResult> ProbeAsync(
        PortalContext context,
        HttpClient http,
        TimeSpan timeout,
        CancellationToken ct)
    {
        try
        {
            var healthUri = new Uri(context.BaseUri, "health");
            using var healthReq = new HttpRequestMessage(HttpMethod.Get, healthUri);
            using var healthCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            healthCts.CancelAfter(timeout);

            using var healthResp = await http.SendAsync(healthReq, healthCts.Token).ConfigureAwait(false);
            if (!healthResp.IsSuccessStatusCode)
            {
                return new PortalProbeResult(
                    Configured: true,
                    Healthy: false,
                    Authenticated: false,
                    ProjectExists: false,
                    StatusCode: healthResp.StatusCode,
                    LicenseRuleCount: 0,
                    SuppressionCount: 0,
                    Status: "warn",
                    Summary: $"portal health check at {context.BaseUri} returned HTTP {(int)healthResp.StatusCode}",
                    NextStep: "Verify the Tromba Portal service and database are healthy.");
            }

            var projectUri = new Uri(context.BaseUri, $"api/v1/policy?project={Uri.EscapeDataString(context.ProjectSlug)}");
            var (status, body, _) = await GetWithApiKeyAsync(http, projectUri, context.ApiKey, null, timeout, null, ct, context.UsesUserPat).ConfigureAwait(false);

            if (status == HttpStatusCode.NotFound)
            {
                return new PortalProbeResult(
                    Configured: true,
                    Healthy: true,
                    Authenticated: true,
                    ProjectExists: false,
                    StatusCode: status,
                    LicenseRuleCount: 0,
                    SuppressionCount: 0,
                    Status: "warn",
                    Summary: context.UsesUserPat
                        ? $"project \"{context.ProjectSlug}\" not found on the portal (slug from {context.ProjectSlugSource}); global policy will be used in read-only PAT mode"
                        : $"project \"{context.ProjectSlug}\" not found on the portal (slug from {context.ProjectSlugSource}); scans will not upload until it exists",
                    NextStep: context.UsesUserPat
                        ? "Pass --portal-project <existing-slug> to match a registered project, or keep using the global policy."
                        : "Create it in the portal (Admin > Projects), pass --portal-project <existing-slug>, or run one scan with --portal-create-project using a global API key.");
            }

            if (status == HttpStatusCode.Unauthorized)
            {
                return new PortalProbeResult(
                    Configured: true,
                    Healthy: true,
                    Authenticated: false,
                    ProjectExists: false,
                    StatusCode: status,
                    LicenseRuleCount: 0,
                    SuppressionCount: 0,
                    Status: "error",
                    Summary: context.UsesUserPat
                        ? $"portal reachable at {context.BaseUri}, but personal access token was rejected (HTTP 401 Unauthorized)"
                        : $"portal reachable at {context.BaseUri}, but API key was rejected (HTTP 401 Unauthorized)",
                    NextStep: context.UsesUserPat
                        ? "Verify TROMBA_USER_TOKEN is valid, unexpired and not revoked."
                        : "Verify TROMBA_API_KEY / --api-key is valid and not revoked.");
            }

            if (status == HttpStatusCode.Forbidden)
            {
                return new PortalProbeResult(
                    Configured: true,
                    Healthy: true,
                    Authenticated: false,
                    ProjectExists: false,
                    StatusCode: status,
                    LicenseRuleCount: 0,
                    SuppressionCount: 0,
                    Status: "error",
                    Summary: context.UsesUserPat
                        ? $"portal reachable at {context.BaseUri}, but personal access token is forbidden (HTTP 403)"
                        : $"portal reachable at {context.BaseUri}, but API key is forbidden for project \"{context.ProjectSlug}\" (HTTP 403)",
                    NextStep: context.UsesUserPat
                        ? "Complete any pending password change in the portal and confirm your account is active."
                        : "Use a global API key or a key scoped to this project slug.");
            }

            if ((int)status < 200 || (int)status >= 300)
            {
                return new PortalProbeResult(
                    Configured: true,
                    Healthy: true,
                    Authenticated: false,
                    ProjectExists: false,
                    StatusCode: status,
                    LicenseRuleCount: 0,
                    SuppressionCount: 0,
                    Status: "warn",
                    Summary: $"portal policy probe returned HTTP {(int)status}",
                    NextStep: "Check Portal logs and API key configuration.");
            }

            var policy = JsonSerializer.Deserialize(body, PortalJsonContext.Default.PortalEffectivePolicy);
            var ruleCount = policy?.LicenseRules.Count ?? 0;
            var supCount = policy?.Suppressions.Count ?? 0;
            var projectNote = context.UsesUserPat
                ? $"project \"{context.ProjectSlug}\" registered, read-only PAT"
                : $"project \"{context.ProjectSlug}\" registered";

            return new PortalProbeResult(
                Configured: true,
                Healthy: true,
                Authenticated: true,
                ProjectExists: true,
                StatusCode: status,
                LicenseRuleCount: ruleCount,
                SuppressionCount: supCount,
                Status: "ok",
                Summary: $"connected to {context.BaseUri} ({projectNote}; {ruleCount} license rule(s), {supCount} active suppression(s))");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            var reason = ex is TaskCanceledException ? $"timed out after {(int)timeout.TotalSeconds}s" : ex.Message;
            return new PortalProbeResult(
                Configured: true,
                Healthy: false,
                Authenticated: false,
                ProjectExists: false,
                StatusCode: null,
                LicenseRuleCount: 0,
                SuppressionCount: 0,
                Status: "warn",
                Summary: $"portal unreachable at {context.BaseUri} ({reason})",
                NextStep: "Check TROMBA_PORTAL_URL, network/proxy access, and that the Portal is running.");
        }
    }

    /// <summary>Merges the portal's license rules into the options.</summary>
    /// <returns>The suppressions approved in the portal. They are kept apart from the repository's own rules, which are only requests.</returns>
    public static List<SuppressionRule> ApplyPolicy(ScanOptions opts, PortalEffectivePolicy policy, DateTimeOffset now)
    {
        var approved = new List<SuppressionRule>();
        foreach (var rule in policy.LicenseRules)
        {
            var spdx = rule.SpdxId?.Trim();
            if (string.IsNullOrWhiteSpace(spdx)) continue;

            if (string.Equals(rule.Decision, "Denied", StringComparison.OrdinalIgnoreCase))
            {
                if (!opts.DenyLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase))
                {
                    opts.DenyLicenses.Add(spdx);
                }
                opts.Licenses = true;
            }
            else if (string.Equals(rule.Decision, "Approved", StringComparison.OrdinalIgnoreCase))
            {
                if (!opts.DenyLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase)
                    && !opts.AllowLicenses.Contains(spdx, StringComparer.OrdinalIgnoreCase))
                {
                    opts.AllowLicenses.Add(spdx);
                }
            }
            else if (string.Equals(rule.Decision, "ReviewRequired", StringComparison.OrdinalIgnoreCase))
            {
                opts.Licenses = true;
            }
        }

        foreach (var sup in policy.Suppressions)
        {
            var target = sup.TargetValue?.Trim();
            if (string.IsNullOrWhiteSpace(target) || sup.ExpiresAt <= now) continue;

            var expiresDate = sup.ExpiresAt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var kind = VexKind(sup.VexKind);

            if (string.Equals(sup.TargetType, "Cve", StringComparison.OrdinalIgnoreCase))
            {
                approved.Add(new SuppressionRule
                {
                    Id = target,
                    Kind = kind,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });
            }
            else if (string.Equals(sup.TargetType, "License", StringComparison.OrdinalIgnoreCase))
            {
                // An approved license suppression overrides a denied license rule for this scan.
                opts.DenyLicenses.RemoveAll(id => string.Equals(id, target, StringComparison.OrdinalIgnoreCase));
                if (!opts.AllowLicenses.Contains(target, StringComparer.OrdinalIgnoreCase))
                {
                    opts.AllowLicenses.Add(target);
                }
            }
            else if (string.Equals(sup.TargetType, "Package", StringComparison.OrdinalIgnoreCase))
            {
                approved.Add(new SuppressionRule
                {
                    Id = "*",
                    Package = target,
                    Kind = kind,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });

                opts.LicenseConfig ??= new LicenseConfig();
                opts.LicenseConfig.Allow ??= [];
                var (ecosystem, name, version) = ParsePackageTarget(target);
                opts.LicenseConfig.Allow.Add(new LicenseAllowRule
                {
                    Package = ecosystem is null ? name : $"{ecosystem}:{name}",
                    Version = version,
                    Reason = sup.Justification,
                    Author = "tromba-portal",
                    Expires = expiresDate,
                });
            }
        }

        return approved;
    }

    public static PortalScanUploadRequest BuildUploadRequest(
        PortalContext context,
        IReadOnlyList<PackageOccurrence> occurrences,
        IReadOnlyList<Finding> activeFindings,
        IReadOnlyList<SuppressedFinding>? suppressedFindings,
        LicenseSummary? licenses,
        IReadOnlyList<SuppressionRule>? configuredSuppressions,
        DateTimeOffset scannedAt,
        PortalEffectivePolicy? effectivePolicy = null,
        IReadOnlyList<LicenseAllowRule>? configuredLicenseExceptions = null,
        PortalScanAssessment? assessment = null,
        IReadOnlyList<ExcludedPackageItem>? excludedPackages = null,
        IEnumerable<string>? uncheckedProjects = null)
    {
        var excludedBy = (excludedPackages ?? [])
            .GroupBy(e => (e.Ecosystem.Trim().ToLowerInvariant(), e.Name.Trim(), e.ResolvedVersion.Trim()))
            .ToDictionary(g => g.Key, g => g.First().Pattern);
        var licenseLookup = new Dictionary<(string Eco, string Name, string Ver), string>();
        if (licenses?.Packages is { Count: > 0 } licPkgs)
        {
            var portalLicenses = new PortalLicenseRules(effectivePolicy, scannedAt);
            foreach (var lp in licPkgs)
            {
                var lic = DetectedLicense(lp, portalLicenses).Trim();
                if (string.IsNullOrWhiteSpace(lic)) continue;
                var key = (lp.Ecosystem.Trim().ToLowerInvariant(), lp.Name.Trim(), lp.ResolvedVersion.Trim());
                licenseLookup.TryAdd(key, lic);
            }
        }

        var discovery = ComponentDiscovery.Build(context.RepoRoot, context.TargetDirectory, occurrences);
        var componentClassByPath = discovery.Components.ToDictionary(
            c => c.Path,
            c => c.Classification,
            StringComparer.OrdinalIgnoreCase);

        // Deduplicate SBOM packages; direct wins over transitive if a package appears in both roles.
        var packageMap = new Dictionary<(string Eco, string Name, string Ver), PackageSummary>();
        foreach (var occ in occurrences)
        {
            var eco = occ.Ecosystem.Trim().ToLowerInvariant();
            var name = occ.Name.Trim();
            var ver = occ.ResolvedVersion.Trim();
            if (eco.Length == 0 || name.Length == 0 || ver.Length == 0) continue;

            var isTransitive = !string.Equals(occ.DependencyContext, DependencyRelationships.Direct, StringComparison.OrdinalIgnoreCase);
            var key = (eco, name, ver);
            licenseLookup.TryGetValue(key, out var detectedLic);
            var lic = !string.IsNullOrWhiteSpace(detectedLic)
                ? detectedLic
                : string.IsNullOrWhiteSpace(occ.License) ? null : occ.License.Trim();

            if (!packageMap.TryGetValue(key, out var existing))
            {
                existing = new PackageSummary();
                packageMap.Add(key, existing);
            }
            existing.IsTransitive &= isTransitive;
            existing.License ??= lic;
            if (occ.Hashes is { Count: > 0 }) (existing.Hashes ??= []).UnionWith(occ.Hashes);
            var occPath = isTransitive ? NormalizeUploadDependencyPath(occ.DependencyPath) : null;
            existing.DependencyPath = existing.IsTransitive ? PickShorterPath(existing.DependencyPath, occPath) : null;

            if (discovery.TryGetComponentPath(occ, out var compPath))
            {
                if (existing.ComponentLinks.TryGetValue(compPath, out var existingLink))
                {
                    bool? mergedDev = (existingLink.IsDev, occ.IsDev) switch
                    {
                        (true, true) => true,
                        (false, _) or (_, false) => false,
                        (true, null) or (null, true) => true,
                        _ => null,
                    };
                    var mergedTrans = existingLink.IsTransitive && isTransitive;
                    var mergedPath = mergedTrans ? PickShorterPath(existingLink.DependencyPath, occPath) : null;
                    existing.ComponentLinks[compPath] = (mergedTrans, mergedDev, mergedPath);
                }
                else
                {
                    existing.ComponentLinks[compPath] = (isTransitive, occ.IsDev, occPath);
                }
            }
        }

        var packages = packageMap
            .OrderBy(kvp => kvp.Key.Eco, StringComparer.Ordinal)
            .ThenBy(kvp => kvp.Key.Name, StringComparer.Ordinal)
            .ThenBy(kvp => kvp.Key.Ver, StringComparer.Ordinal)
            .Select(kvp =>
            {
                var compLinks = kvp.Value.ComponentLinks
                    .OrderBy(c => c.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(c => new PortalScanPackageComponent(c.Key, c.Value.IsTransitive, c.Value.IsDev, c.Value.DependencyPath))
                    .ToList();

                // Derive package-level isTestProject / isDev per rule 3.3.5 for portals before COMP-01.
                var isTestProject = compLinks.Count > 0 && compLinks.All(c =>
                    componentClassByPath.TryGetValue(c.Path, out var cls) && cls == "test");
                bool? isDev = compLinks.Count == 0
                    ? null
                    : isTestProject
                        ? false
                        : compLinks.All(c =>
                            (componentClassByPath.TryGetValue(c.Path, out var cls) && cls == "dev-only")
                            || c.IsDev == true);

                return new PortalScanPackage(
                    kvp.Key.Eco,
                    kvp.Key.Name,
                    kvp.Key.Ver,
                    kvp.Value.IsTransitive,
                    kvp.Value.License,
                    IsDev: isDev,
                    IsTestProject: isTestProject,
                    Components: compLinks.Count > 0 ? compLinks : null,
                    Excluded: excludedBy.ContainsKey(kvp.Key),
                    ExcludedBy: excludedBy.GetValueOrDefault(kvp.Key),
                    Hashes: kvp.Value.UploadHashes(),
                    DependencyPath: kvp.Value.IsTransitive ? kvp.Value.DependencyPath : null);
            })
            .ToList();

        var portalComponents = discovery.Components
            .Select(c => new PortalScanComponent(
                c.Path,
                c.Kind,
                c.Ecosystem,
                c.Name,
                c.Solutions,
                c.WorkspaceRoot,
                c.Classification,
                c.ClassificationReason))
            .ToList();

        // Include active + suppressed vulnerability findings: a suppressed one is still there, and the portal decides whether
        // its suppression is approved.
        var findingMap = new Dictionary<(string Eco, string Name, string Ver, string ExternalId), PortalScanFinding>();

        void AddVulnFindings(IEnumerable<Finding> items, bool isSuppressed)
        {
            foreach (var f in items)
            {
                var eco = f.Package.Ecosystem.Trim().ToLowerInvariant();
                var name = f.Package.Name.Trim();
                var ver = f.Package.ResolvedVersion.Trim();
                var externalId = SelectExternalId(f.Advisory);
                var key = (eco, name, ver, externalId);
                var reachability = ToPortalReachability(f.Reachability);
                var summary = NormalizeUploadSummary(f.Advisory.Summary);
                decimal? cvssScore = null;
                if (f.Severity.RawScore is { } rawScore && double.IsFinite(rawScore) && rawScore is >= 0.0 and <= 10.0)
                {
                    cvssScore = Math.Round((decimal)rawScore, 1, MidpointRounding.AwayFromZero);
                }

                if (findingMap.TryGetValue(key, out var existing))
                {
                    // Two advisories can share an external id. Keep the first finding but never let the dropped one hide a
                    // more reachable verdict. Keep only the shared aliases, so a suppression of one does not hide the other.
                    findingMap[key] = existing with
                    {
                        Reachability = MergeReachability(existing.Reachability, reachability),
                        Aliases = existing.Aliases?.Intersect(OtherIds(f.Advisory, externalId), StringComparer.OrdinalIgnoreCase).ToList(),
                        Summary = existing.Summary ?? summary,
                        CvssScore = existing.CvssScore is null
                            ? cvssScore
                            : cvssScore is null
                                ? existing.CvssScore
                                : Math.Max(existing.CvssScore.Value, cvssScore.Value),
                    };

                    continue;
                }

                decimal? epss = null;
                if (f.ThreatIntel?.EpssScore is { } rawEpss && double.IsFinite(rawEpss))
                {
                    epss = Math.Clamp(Math.Round((decimal)rawEpss, 5), 0m, 1m);
                }

                findingMap[key] = new PortalScanFinding(
                    Ecosystem: eco,
                    PackageName: name,
                    PackageVersion: ver,
                    Type: "Vulnerability",
                    ExternalId: externalId,
                    Severity: MapSeverity(f.Severity.Normalized),
                    FixedVersion: f.SuggestedVersion,
                    EpssScore: epss,
                    IsKev: f.ThreatIntel?.KnownExploited == true,
                    IsSuppressed: isSuppressed,
                    Reachability: reachability,
                    Aliases: OtherIds(f.Advisory, externalId),
                    Summary: summary,
                    CvssScore: cvssScore);
            }
        }

        AddVulnFindings(activeFindings, isSuppressed: false);
        if (suppressedFindings is { Count: > 0 })
        {
            AddVulnFindings(suppressedFindings.Select(s => s.Finding), isSuppressed: true);
        }

        void AddLicenseFindings(IEnumerable<LicenseViolation> violations, bool isSuppressed)
        {
            foreach (var v in violations)
            {
                var eco = v.Ecosystem.Trim().ToLowerInvariant();
                var name = v.Package.Trim();
                var ver = v.ResolvedVersion.Trim();
                var externalId = v.Rule == LicensePolicy.RuleDenyPackage ? PackageDeniedId : (v.MatchedLicense ?? v.License).Trim();
                var key = (eco, name, ver, externalId);
                if (findingMap.ContainsKey(key)) continue;

                findingMap[key] = new PortalScanFinding(
                    Ecosystem: eco,
                    PackageName: name,
                    PackageVersion: ver,
                    Type: "License",
                    ExternalId: externalId,
                    Severity: v.Rule == LicensePolicy.RuleFailOnTier ? "Medium" : "High",
                    FixedVersion: null,
                    EpssScore: null,
                    IsKev: false,
                    IsSuppressed: isSuppressed);
            }
        }

        AddLicenseFindings(licenses?.PolicyViolations ?? [], isSuppressed: false);
        AddLicenseFindings(licenses?.SuppressedViolations ?? [], isSuppressed: true);

        // Surface Portal ReviewRequired license policies as Medium license findings for Auditor visibility.
        if (effectivePolicy is not null && licenses?.Packages is { Count: > 0 } inventoryPkgs)
        {
            var reviewSpdx = effectivePolicy.LicenseRules
                .Where(r => string.Equals(r.Decision, "ReviewRequired", StringComparison.OrdinalIgnoreCase)
                            && !string.IsNullOrWhiteSpace(r.SpdxId))
                .Select(r => r.SpdxId.Trim())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            var suppressedLicenses = effectivePolicy.Suppressions
                .Where(s => string.Equals(s.TargetType, "License", StringComparison.OrdinalIgnoreCase)
                            && !string.IsNullOrWhiteSpace(s.TargetValue))
                .Select(s => s.TargetValue.Trim())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (reviewSpdx.Count > 0)
            {
                foreach (var lp in inventoryPkgs)
                {
                    if (lp.Allowed || lp.PolicyExcluded || lp.PortalAnswer is { Decision: not "Pending" }) continue;
                    var spdx = (lp.PortalAnswer?.EffectiveLicense ?? lp.License)?.Trim();
                    if (string.IsNullOrWhiteSpace(spdx) || !reviewSpdx.Contains(spdx)) continue;

                    var eco = lp.Ecosystem.Trim().ToLowerInvariant();
                    var name = lp.Name.Trim();
                    var ver = lp.ResolvedVersion.Trim();
                    var key = (eco, name, ver, spdx);
                    if (findingMap.ContainsKey(key)) continue;

                    findingMap[key] = new PortalScanFinding(
                        Ecosystem: eco,
                        PackageName: name,
                        PackageVersion: ver,
                        Type: "License",
                        ExternalId: spdx,
                        Severity: "Medium",
                        FixedVersion: null,
                        EpssScore: null,
                        IsKev: false,
                        IsSuppressed: suppressedLicenses.Contains(spdx));
                }
            }
        }

        var localSuppressionList = new List<PortalLocalSuppression>();
        var localSuppressionSeen = new HashSet<(string Type, string Target)>();

        // The ID a rule is requested under, or null when it matches no finding of this scan and so hides nothing. The portal shows
        // a request on a finding by the one ID it stores, so a rule for another ID of it names that one. Not when a second
        // advisory is stored under the same ID: the request would then cover more than the rule.
        var allFindings = activeFindings.Concat((suppressedFindings ?? []).Select(s => s.Finding)).ToList();
        string? RequestedId(SuppressionRule rule)
        {
            var id = rule.Id.Trim();
            var stored = allFindings.Where(f => Suppressions.Matches(rule, f)).Select(f => SelectExternalId(f.Advisory))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (stored.Count == 0) return null;
            return stored.Count == 1 && allFindings
                .Where(f => string.Equals(SelectExternalId(f.Advisory), stored[0], StringComparison.OrdinalIgnoreCase))
                .All(f => f.Advisory.Aliases.Append(f.Advisory.Id).Any(a => string.Equals(a.Trim(), id, StringComparison.OrdinalIgnoreCase)))
                    ? stored[0] : id;
        }

        foreach (var (rule, _, _) in MapRules(configuredSuppressions, configuredLicenseExceptions, scannedAt, RequestedId))
        {
            if (rule is not null && localSuppressionSeen.Add((rule.TargetType, rule.TargetValue.ToLowerInvariant()))) localSuppressionList.Add(rule);
        }

        return new PortalScanUploadRequest(
            ProjectSlug: context.ProjectSlug,
            ProjectName: context.ProjectName,
            DefaultBranch: context.DefaultBranch,
            RepositoryUrl: context.RepositoryUrl,
            Branch: context.Branch,
            CommitSha: context.CommitSha,
            Source: "CI",
            ScannedAt: scannedAt,
            Packages: packages,
            Findings: findingMap.Values.ToList(),
            LocalSuppressions: localSuppressionList.Count > 0 ? localSuppressionList : null,
            CreateProject: context.CreateProject,
            ScanRoot: discovery.ScanRoot,
            Components: portalComponents,
            Assessment: assessment,
            UncheckedComponents: ComponentDiscovery.RepositoryPaths(context.RepoRoot, context.TargetDirectory, uncheckedProjects ?? []));
    }

    /// <summary>What the portal is asked for each rule of the repository, or why the rule cannot be sent.</summary>
    /// <param name="requestedId">The advisory ID to ask for, or null to leave the rule out.</param>
    internal static IEnumerable<(PortalLocalSuppression? Rule, string Label, string? WhyNot)> MapRules(
        IReadOnlyList<SuppressionRule>? suppressions, IReadOnlyList<LicenseAllowRule>? licenseExceptions, DateTimeOffset now,
        Func<SuppressionRule, string?> requestedId)
    {
        const string noExpiry = "expired, or without a valid expiry date";
        static string? Author(string? author) => string.IsNullOrWhiteSpace(author) ? null : author.Trim();

        foreach (var r in suppressions ?? [])
        {
            var id = r.Id.Trim();
            var package = r.Package?.Trim() ?? "";
            var label = id == "*" ? package : package.Length > 0 ? $"{id} ({package})" : id;
            var target = id == "*" ? package : id;
            if (target.Length == 0) continue;
            if (r.Reason.Trim().Length == 0) yield return (null, label, "without a reason");
            else if (!TryParseFutureExpiry(r.Expires, now, out var expiresAt)) yield return (null, label, noExpiry);
            else if ((id == "*" ? package : requestedId(r)) is not { } requested) yield return (null, label, "matches no finding");
            else
            {
                yield return (new PortalLocalSuppression(id == "*" ? "Package" : "Cve", requested,
                    VexKind(r.Kind), r.Reason.Trim(), expiresAt, Author(r.Author)), label, null);
            }
        }

        foreach (var allow in licenseExceptions ?? [])
        {
            var package = allow.Package?.Trim() ?? "";
            if (package.Length == 0) continue;
            if (!TryParseFutureExpiry(allow.Expires, now, out var expiresAt)) yield return (null, package, noExpiry);
            else
            {
                yield return (new PortalLocalSuppression("Package", package, "risk-accepted",
                    string.IsNullOrWhiteSpace(allow.Reason) ? "Local license exception from .tromba/config.yaml" : allow.Reason.Trim(),
                    expiresAt, Author(allow.Author)), package, null);
            }
        }
    }

    /// <summary>
    /// Describes the upload, not the report: it always carries every active finding, whatever the display filters hide. A scan
    /// that never looked for vulnerabilities must not look like one that found none.
    /// </summary>
    internal static PortalScanAssessment DescribeAssessment(AssessmentReport report, int activeFindings, bool licensesOnly) => new(
        report.Metadata.AssessmentId,
        report.Metadata.SourceRevision,
        report.Coverage.Assessed == 0 ? AssessmentStatuses.Failed : report.AssessmentStatus,
        licensesOnly ? new("filtered", activeFindings, activeFindings, ["licenses-only"]) : new("full", activeFindings, activeFindings));

    public static async Task<PortalScanUploadResult> PushScanAsync(
        PortalContext context,
        PortalScanUploadRequest payload,
        HttpClient http,
        TimeSpan timeout,
        Action<string> verbose,
        CancellationToken ct,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        if (context.UsesUserPat)
        {
            return new PortalScanUploadResult(
                Response: null,
                Degraded: true,
                Warning: "portal scan upload skipped: personal access tokens (TROMBA_USER_TOKEN) are read-only for policy sync and cannot upload scans");
        }

        try
        {
            var uri = new Uri(context.BaseUri, "api/v1/scans");
            var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload, PortalJsonContext.Default.PortalScanUploadRequest);
            var (lastStatus, lastBody, compressNote) = await PostWithApiKeyAsync(http, uri, context.ApiKey, jsonBytes, timeout, delay, ct).ConfigureAwait(false);

            if ((int)lastStatus is >= 200 and < 300)
            {
                var parsed = string.IsNullOrWhiteSpace(lastBody)
                    ? null
                    : JsonSerializer.Deserialize(lastBody, PortalJsonContext.Default.PortalScanUploadResponse);
                verbose($"uploaded scan to portal (project={context.ProjectSlug}, branch={context.Branch}, defaultBranch={context.DefaultBranch}, baselineUpdated={parsed?.DefaultBranchUpdated}, packages={payload.Packages.Count}, findings={payload.Findings.Count}, scanId={parsed?.ScanId}{compressNote})");
                return new PortalScanUploadResult(parsed, Degraded: false, Warning: null);
            }

            if (lastStatus == HttpStatusCode.NotFound && IsMissingProject(lastBody, out var detail))
            {
                var warning = context.MissingProjectWarning;
                if (!string.IsNullOrWhiteSpace(detail))
                {
                    var safeDetail = UrlRedaction.SanitizeErrorText(TerminalText.Sanitize(detail));
                    warning += ". " + safeDetail.Replace(context.ApiKey, "[redacted]", StringComparison.Ordinal);
                }
                return new PortalScanUploadResult(null, Degraded: true, Warning: warning, ProjectMissing: true);
            }

            var errorDetail = lastStatus switch
            {
                HttpStatusCode.Unauthorized => "portal scan upload rejected (HTTP 401 Unauthorized): check --api-key / TROMBA_API_KEY",
                HttpStatusCode.Forbidden => $"portal scan upload denied (HTTP 403 Forbidden) for project \"{context.ProjectSlug}\": API key may be scoped to a different project",
                _ => $"portal scan upload failed (HTTP {(int)lastStatus} {lastStatus})",
            };

            if (lastStatus == HttpStatusCode.Forbidden && context.CreateProject)
            {
                errorDetail += "; a project-scoped API key cannot create projects, use a global key or create the project in the portal";
            }

            return new PortalScanUploadResult(
                Response: null,
                Degraded: true,
                Warning: $"{errorDetail}; continuing in degraded fallback mode (local scan results unaffected)");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or TimeoutException)
        {
            var reason = ex is TaskCanceledException ? $"request timed out after {(int)timeout.TotalSeconds}s" : ex.Message;
            return new PortalScanUploadResult(
                Response: null,
                Degraded: true,
                Warning: $"portal unreachable during scan upload ({reason}); continuing in degraded fallback mode (local scan results unaffected)");
        }
    }

    /// <summary>POSTs JSON, compressed when large, and retries transient failures. Note is for the verbose log.</summary>
    private static async Task<(HttpStatusCode Status, string Body, string Note)> PostWithApiKeyAsync(
        HttpClient http, Uri uri, string apiKey, byte[] json, TimeSpan timeout, Func<TimeSpan, CancellationToken, Task>? delay, CancellationToken ct, bool usesUserPat = false)
    {
        var useGzip = json.Length >= GzipThresholdBytes;
        var bytes = useGzip ? CompressGzip(json) : json;
        var note = useGzip ? $", gzip {bytes.Length / 1024}KB/{json.Length / 1024}KB" : "";

        HttpContent Content()
        {
            var content = new ByteArrayContent(bytes);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
            if (useGzip) content.Headers.ContentEncoding.Add("gzip");
            return content;
        }

        var (status, body) = await PostAsync(http, uri, apiKey, Content, timeout, delay, ct, usesUserPat).ConfigureAwait(false);
        return (status, body, note);
    }

    /// <summary>POSTs and retries transient failures. Each attempt needs new content, because sending disposes it.</summary>
    internal static async Task<(HttpStatusCode Status, string Body)> PostAsync(
        HttpClient http, Uri uri, string apiKey, Func<HttpContent> newContent, TimeSpan timeout, Func<TimeSpan, CancellationToken, Task>? delay, CancellationToken ct, bool usesUserPat = false)
    {
        for (var attempt = 0; attempt <= MaxTransientRetries; attempt++)
        {
            using var content = newContent();
            using var req = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
            ApplyPortalAuth(req, apiKey, usesUserPat);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            try
            {
                using var resp = await http.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
                var body = await resp.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
                if (!IsTransientStatus(resp.StatusCode) || attempt == MaxTransientRetries) return (resp.StatusCode, body);
            }
            catch (HttpRequestException) when (attempt < MaxTransientRetries)
            {
                // Retry transient socket/connection errors.
            }

            if (delay is not null)
            {
                await delay(TimeSpan.FromMilliseconds(250 * (attempt + 1)), ct).ConfigureAwait(false);
            }
        }

        throw new HttpRequestException($"POST {uri} failed after retries");
    }

    private static bool IsMissingProject(string body, out string? detail)
    {
        detail = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            var problem = document.RootElement;
            if (problem.ValueKind != JsonValueKind.Object || !problem.TryGetProperty("code", out var code)
                || code.ValueKind != JsonValueKind.String || !code.ValueEquals("project_not_found"))
            {
                return false;
            }
            if (problem.TryGetProperty("detail", out var text) && text.ValueKind == JsonValueKind.String)
            {
                detail = text.GetString();
            }
            return true;
        }
        catch (JsonException)
        {
            // A proxy or older portal can return a plain HTTP 404.
            return false;
        }
    }

    private static void ApplyPortalAuth(HttpRequestMessage req, string credential, bool usesUserPat)
    {
        if (usesUserPat)
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        }
        else
        {
            req.Headers.TryAddWithoutValidation(ApiKeyHeader, credential);
        }
    }

    private static async Task<(HttpStatusCode Status, string Body, string? ETag)> GetWithApiKeyAsync(
        HttpClient http,
        Uri uri,
        string apiKey,
        string? ifNoneMatch,
        TimeSpan timeout,
        Func<TimeSpan, CancellationToken, Task>? delay,
        CancellationToken ct,
        bool usesUserPat = false)
    {
        for (var attempt = 0; attempt <= MaxTransientRetries; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            ApplyPortalAuth(req, apiKey, usesUserPat);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            // "*" matches any policy, so the portal would confirm a cached one it never sent.
            if (EntityTagHeaderValue.TryParse(ifNoneMatch, out var tag) && tag.Tag != "*")
            {
                req.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            try
            {
                using var resp = await http.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
                var body = resp.StatusCode == HttpStatusCode.NotModified
                    ? string.Empty
                    : await resp.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
                var etag = resp.Headers.ETag?.ToString();

                if (!IsTransientStatus(resp.StatusCode) || attempt == MaxTransientRetries)
                {
                    return (resp.StatusCode, body, etag);
                }
            }
            catch (HttpRequestException) when (attempt < MaxTransientRetries)
            {
                // Retry transient transport failure.
            }

            if (delay is not null)
            {
                await delay(TimeSpan.FromMilliseconds(250 * (attempt + 1)), ct).ConfigureAwait(false);
            }
        }

        throw new HttpRequestException($"GET {uri} failed after retries");
    }

    private static PortalCachedPolicy? TryReadCachedPolicy(DiskCache? cache, string cacheKey)
    {
        if (cache is null) return null;

        // A 304 would keep a pre-VEX policy in use indefinitely. Discard its content and validator together.
        static bool HasKinds(PortalEffectivePolicy policy) =>
            policy.Suppressions != null && policy.Suppressions.All(s => !string.IsNullOrWhiteSpace(s?.VexKind));

        if (cache.TryGet(CacheNamespace, cacheKey, PortalJsonContext.Default.PortalCachedPolicy, out var wrapped)
            && wrapped?.Policy is not null)
        {
            return HasKinds(wrapped.Policy) ? wrapped : null;
        }

        // Backwards compatibility with older cache entries written before ETag wrapping.
        if (cache.TryGet(CacheNamespace, cacheKey, PortalJsonContext.Default.PortalEffectivePolicy, out var legacy)
            && legacy is not null && HasKinds(legacy))
        {
            return new PortalCachedPolicy(null, legacy);
        }

        return null;
    }

    /// <summary>
    /// The finding-level rollup only (reachable &gt; package-reachable &gt; unknown &gt; unreachable). Per-location verdicts stay in
    /// the local report, since the portal has no locations. Null unless the scan ran with <c>--reachability</c>.
    /// </summary>
    internal static PortalReachability? ToPortalReachability(ReachabilityInfo? info)
    {
        if (info is null || string.IsNullOrWhiteSpace(info.Status)) return null;

        return new PortalReachability(
            info.Status,
            string.IsNullOrWhiteSpace(info.Level) ? null : info.Level,
            info.Symbols is { Count: > 0 } ? [.. info.Symbols] : null,
            info.Evidence is { Count: > 0 } ? [.. info.Evidence] : null,
            string.IsNullOrWhiteSpace(info.Reason) ? null : info.Reason);
    }

    /// <summary>
    /// Most reachable wins. A side with no verdict counts as unknown, so combining can never make a finding look safer
    /// than the more reachable of its two sources (same rule the portal applies to duplicate findings in one upload).
    /// </summary>
    internal static PortalReachability? MergeReachability(PortalReachability? a, PortalReachability? b)
    {
        if (a is null && b is null) return null;

        a ??= new PortalReachability(ReachabilityStatuses.Unknown);
        b ??= new PortalReachability(ReachabilityStatuses.Unknown);
        return ReachabilityStatuses.Rank(b.Status) > ReachabilityStatuses.Rank(a.Status) ? b : a;
    }

    private static bool TryParseFutureExpiry(string? rawDate, DateTimeOffset now, out DateTimeOffset expiresAt)
    {
        expiresAt = default;
        if (string.IsNullOrWhiteSpace(rawDate)) return false;

        if (!DateOnly.TryParseExact(rawDate.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var expDate))
        {
            return false;
        }

        var candidate = new DateTimeOffset(expDate.Year, expDate.Month, expDate.Day, 23, 59, 59, TimeSpan.Zero);
        if (candidate <= now) return false;
        expiresAt = candidate;
        return true;
    }

    private static byte[] CompressGzip(byte[] input)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
        {
            gz.Write(input, 0, input.Length);
        }
        return ms.ToArray();
    }

    private static bool IsTransientStatus(HttpStatusCode status) => status is
        HttpStatusCode.TooManyRequests or
        HttpStatusCode.BadGateway or
        HttpStatusCode.ServiceUnavailable or
        HttpStatusCode.GatewayTimeout;

    /// <summary>The advisory's IDs besides the one the finding is uploaded under, within the portal's limits.</summary>
    private static List<string> OtherIds(FindingAdvisory advisory, string externalId) => advisory.Aliases.Prepend(advisory.Id)
        .Select(a => a.Trim())
        .Where(a => a.Length is > 0 and <= 200 && !a.Equals(externalId, StringComparison.OrdinalIgnoreCase))
        .Distinct(StringComparer.OrdinalIgnoreCase).Take(50).ToList();

    private static string SelectExternalId(FindingAdvisory advisory)
    {
        var cve = advisory.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));
        return !string.IsNullOrWhiteSpace(cve) ? cve.Trim() : advisory.Id.Trim();
    }

    private static string MapSeverity(string? normalized) => normalized?.ToLowerInvariant() switch
    {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Unknown",
    };

    private static string VexKind(string? kind)
    {
        var value = kind?.Trim().ToLowerInvariant();
        return value is "false-positive" or "not-affected" or "mitigated" ? value : "risk-accepted";
    }

    private static string[]? NormalizeUploadDependencyPath(IReadOnlyList<string>? raw)
    {
        if (raw is null || raw.Count == 0) return null;
        var list = new List<string>(Math.Min(raw.Count, 16));
        foreach (var entry in raw)
        {
            if (list.Count >= 16) break;
            if (string.IsNullOrWhiteSpace(entry)) continue;
            var clean = TerminalText.Sanitize(entry).Trim();
            if (clean.Length == 0) continue;
            if (clean.Length > 200) clean = clean[..200];
            list.Add(clean);
        }
        return list.Count == 0 ? null : [.. list];
    }

    private static string[]? PickShorterPath(string[]? a, string[]? b)
    {
        if (a is null || a.Length == 0) return b is { Length: > 0 } ? b : null;
        if (b is null || b.Length == 0) return a;
        return b.Length < a.Length ? b : a;
    }

    private static string? NormalizeUploadSummary(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var clean = TerminalText.Sanitize(raw).Trim();
        if (clean.Length == 0) return null;
        return clean.Length > 500 ? clean[..500].TrimEnd() : clean;
    }

    private sealed class PackageSummary
    {
        public bool IsTransitive { get; set; } = true;
        public string? License { get; set; }
        public string[]? DependencyPath { get; set; }
        public Dictionary<string, (bool IsTransitive, bool? IsDev, string[]? DependencyPath)> ComponentLinks { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<ComponentHash>? Hashes { get; set; }

        // PackageHashes already validated these. Prefer the longest digests (SHA-512 through SHA-1)
        // before applying the portal's per-version storage limit, regardless of lockfile discovery order.
        public ComponentHash[]? UploadHashes() => Hashes?
            .OrderByDescending(h => h.Content.Length)
            .ThenBy(h => h.Content, StringComparer.Ordinal)
            .Take(8).ToArray();
    }
}
