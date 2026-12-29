using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Tromba.Scanning;

namespace Tromba.Portal;

internal sealed record PrReviewOverride(string Path, string Classification);
internal sealed record PrVulnerablePackage(string Ecosystem, string Name);
internal sealed record PrReviewConfig(bool Enabled, string ScopeMode, int MaxDiffBytes, int MaxFilesPerReview,
    PrReviewOverride[] ComponentOverrides, PrVulnerablePackage[] VulnerablePackages,
    bool SupportsReviewCoverage = false, bool CodeContextEnabled = false,
    int MaxContextBytes = 16384, int MaxContextEntries = 10);
internal sealed record PrReviewCoverage(int FilesChanged, int FilesUnavailable, int FilesFiltered, int FilesNonProduction,
    int FilesOutOfScope, int FilesEligible, int AddedPackagesOmitted,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? CodeContextOmitted = null);
internal sealed record PrReviewCodeContext(string Path, string Kind, int StartLine, int EndLine, string Content,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Symbol = null);
internal sealed record PrReviewPackage(string Ecosystem, string Name, string Version);
internal sealed record PrReviewFile(string Path, string? ComponentKind, string PriorityBucket, string DiffHunks);
internal sealed record PrReviewUpload(string Provider, string? PullRequestId, string? RepositoryId, string? RepositoryName,
    string SourceBranch, string TargetBranch, string CommitSha, int FilesSkippedByBudget,
    PrReviewPackage[] AddedPackages, PrReviewFile[] Files,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] PrReviewCoverage? Coverage,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] PrReviewCodeContext[]? CodeContext = null);
internal sealed record PrReviewAnswer(string? Status, Guid? ReviewId, string[]? Warnings);
public sealed class PrReviewException(string message) : Exception(message);

public static partial class PortalClient
{
    public static async Task<string> ReviewAsync(ScanOptions opts, ScanDependencies deps, string? pr, string? repositoryId,
        string? commit, CancellationToken ct)
    {
        string? Env(string name) => deps.GetEnvironmentVariable(name)?.Trim() is { Length: > 0 } s ? s : null;
        if (!Directory.Exists(opts.Target)) throw new PrReviewException("repository directory is unavailable");
        var portal = PortalContext.Resolve(opts, Path.GetFullPath(opts.Target), null, Env, []);
        if (portal == null || portal.BaseUri.UserInfo.Length + portal.BaseUri.Query.Length + portal.BaseUri.Fragment.Length != 0)
            throw new PrReviewException("configure a valid TROMBA_PORTAL_URL and TROMBA_API_KEY");

        // A redirect must never forward the pipeline key or PR body to a different endpoint.
        using var http = new HttpClient(deps.HttpHandler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false },
            disposeHandler: deps.HttpHandler == null)
        {
            Timeout = TimeSpan.FromSeconds(opts.TimeoutSeconds),
            MaxResponseContentBufferSize = 4 * 1024 * 1024
        };
        var route = $"api/v1/projects/{Uri.EscapeDataString(portal.ProjectSlug)}/pr-reviews";
        async Task<T> Send<T>(JsonTypeInfo<T> type, PrReviewUpload? upload = null) where T : class
        {
            using var request = new HttpRequestMessage(upload == null ? HttpMethod.Get : HttpMethod.Post,
                new Uri(portal.BaseUri, upload == null ? route + "/config" : route));
            request.Headers.Add(ApiKeyHeader, portal.ApiKey);
            if (upload != null) request.Content = JsonContent.Create(upload, PortalJsonContext.Default.PrReviewUpload);
            using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var stage = upload == null ? "configuration" : "upload";
                var reason = response.StatusCode switch
                {
                    System.Net.HttpStatusCode.BadRequest => "invalid request",
                    System.Net.HttpStatusCode.Unauthorized => "API key rejected",
                    System.Net.HttpStatusCode.Forbidden => "review disabled or access denied",
                    System.Net.HttpStatusCode.NotFound => "project or review endpoint missing",
                    System.Net.HttpStatusCode.TooManyRequests => "quota or queue limit reached",
                    _ => "portal request failed"
                };
                throw new PrReviewException($"{stage} returned HTTP {(int)response.StatusCode} ({reason})");
            }
            return await response.Content.ReadFromJsonAsync(type, ct).ConfigureAwait(false)
                ?? throw new PrReviewException("empty portal response");
        }

        var config = await Send(PortalJsonContext.Default.PrReviewConfig).ConfigureAwait(false);
        if (!config.Enabled) throw new PrReviewException("disabled for this project, no code sent");
        if (config.ScopeMode is not ("AllProdChanges" or "HotspotsAndDepsOnly") ||
            config.MaxFilesPerReview is < 1 or > 500 || config.MaxDiffBytes is < 1 or > 1048576 ||
            (config.CodeContextEnabled && (config.MaxContextBytes is < 1 or > 262144 || config.MaxContextEntries is < 1 or > 50)) ||
            config.ComponentOverrides == null || config.VulnerablePackages == null ||
            config.ComponentOverrides.Any(o => o == null || string.IsNullOrWhiteSpace(o.Path) ||
                o.Classification is not ("Production" or "Test" or "DevOnly")) ||
            config.VulnerablePackages.Any(p => p == null || string.IsNullOrWhiteSpace(p.Name)))
            throw new PrReviewException("invalid review configuration, no code sent");

        pr ??= Env("SYSTEM_PULLREQUEST_PULLREQUESTID");
        repositoryId ??= Env("BUILD_REPOSITORY_ID");
        var source = opts.PortalBranch ?? Env("SYSTEM_PULLREQUEST_SOURCEBRANCH") ?? portal.Branch;
        var target = opts.PortalDefaultBranch ?? Env("SYSTEM_PULLREQUEST_TARGETBRANCH") ?? portal.DefaultBranch;
        var azureSource = Env("SYSTEM_PULLREQUEST_SOURCECOMMITID");
        var repositoryName = Env("BUILD_REPOSITORY_NAME");
        foreach (var value in new[] { source, target, pr, repositoryId, repositoryName, commit ?? azureSource })
            if (value != null && (value.Any(char.IsControl) || ReviewFilter.Scrub(value) != value))
                throw new PrReviewException("unsafe PR metadata, no code sent");
        var git = new ReviewGit(portal.RepoRoot!, ct);
        var changes = await git.CollectAsync(target, opts.PortalDefaultBranch == null ? azureSource : null, config).ConfigureAwait(false);
        if (!config.SupportsReviewCoverage && changes.Files.Length == 0 &&
            (config.ScopeMode != "HotspotsAndDepsOnly" || changes.Skipped > 0))
            throw new PrReviewException(changes.Skipped > 0 ? "no files fit the review budget" : "no eligible changes, no code sent");

        var includeCodeContext = config.CodeContextEnabled && changes.Files.Length > 0;
        var upload = new PrReviewUpload(pr != null || Env("TF_BUILD") != null ? "AzureDevOps" : "Unknown",
            pr, repositoryId, repositoryName, source, target,
            commit ?? azureSource ?? changes.Head, changes.Skipped, changes.Files.Length == 0 ? [] : changes.Packages,
            changes.Files, config.SupportsReviewCoverage ? changes.Coverage : null,
            includeCodeContext ? changes.CodeContext : null);
        var answer = await Send(PortalJsonContext.Default.PrReviewAnswer, upload).ConfigureAwait(false);
        if (answer.Status is not ("Queued" or "CachedHit" or "Skipped"))
            throw new PrReviewException("unexpected review status from the portal");
        var warning = answer.Warnings is { Length: > 0 } ? " Portal returned a warning. Check the project's repository binding." : "";
        var c = changes.Coverage;
        var contextSummary = includeCodeContext
            ? $" Code context: {changes.CodeContext.Length} included, {c.CodeContextOmitted ?? 0} omitted."
            : "";
        return $"AI review {answer.ReviewId} {answer.Status}: {c.FilesChanged} changed, {c.FilesChanged - c.FilesEligible} excluded " +
            $"({c.FilesUnavailable} unavailable, {c.FilesFiltered} filtered, {c.FilesNonProduction} non-production, {c.FilesOutOfScope} outside scope), " +
            $"{c.FilesEligible} eligible, {changes.Files.Length} submitted, {changes.Skipped} skipped by budget. " +
            $"Added packages omitted by limit: {c.AddedPackagesOmitted}.{contextSummary}{warning}";
    }
}
