using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tromba.Advisory;
using Tromba.Inventory;

namespace Tromba.Ci;

/// <summary>Usage or environment problem for the Azure DevOps commands (exit 2, message only).</summary>
public sealed class AdoException(string message) : Exception(message);

/// <summary>
/// Where a pull request lives: collection URI (origin the token may be sent to), project, repository and PR id; plus the
/// source commit the build scanned (<c>SYSTEM_PULLREQUEST_SOURCECOMMITID</c>), which picks the iteration a status belongs to.
/// </summary>
public sealed record AdoPullRequest(Uri Collection, string Project, string RepositoryId, int PullRequestId, string? BuildUrl, string? SourceCommit = null)
{
    /// <summary><c>{collection}/{project}/_apis/git/repositories/{repo}/pullRequests/{id}</c>, every segment escaped.</summary>
    public string ApiBase =>
        $"{Collection.AbsoluteUri.TrimEnd('/')}/{Uri.EscapeDataString(Project)}/_apis/git/repositories/{Uri.EscapeDataString(RepositoryId)}/pullRequests/{PullRequestId.ToString(CultureInfo.InvariantCulture)}";
}

/// <summary>Explicit values from the command line; each falls back to the predefined pipeline variable.</summary>
public sealed record AdoOverrides(string? CollectionUri = null, string? Project = null, string? RepositoryId = null, int? PullRequestId = null);

/// <summary>Resolution outcome: a pull request to publish to, or a reason to skip (not a PR build / not Azure Repos).</summary>
public sealed record AdoResolution(AdoPullRequest? PullRequest, string? SkipReason);

/// <summary>Authorization header value. Never logged, never put in arguments; sent only to <see cref="AdoPullRequest.Collection"/>'s origin.</summary>
public sealed record AdoAuth(string Scheme, string Parameter)
{
    public const string PatVariable = "TROMBA_ADO_TOKEN";
    public const string SystemTokenVariable = "SYSTEM_ACCESSTOKEN";

    /// <summary>TROMBA_ADO_TOKEN (a PAT, Basic) wins over SYSTEM_ACCESSTOKEN (the job token, Bearer).</summary>
    public static AdoAuth? FromEnvironment(Func<string, string?> env)
    {
        if (env(PatVariable) is { Length: > 0 } pat && pat.Trim().Length > 0)
        {
            return new AdoAuth("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + pat.Trim())));
        }

        if (env(SystemTokenVariable) is { Length: > 0 } sys && sys.Trim().Length > 0)
        {
            return new AdoAuth("Bearer", sys.Trim());
        }

        return null;
    }
}

public static class AdoEnvironment
{
    /// <summary>
    /// Resolve the PR from overrides, then the predefined variables <c>SYSTEM_COLLECTIONURI</c>, <c>SYSTEM_TEAMPROJECTID</c>
    /// (or <c>SYSTEM_TEAMPROJECT</c>), <c>BUILD_REPOSITORY_ID</c> and <c>SYSTEM_PULLREQUEST_PULLREQUESTID</c>. A build that is not
    /// a PR build, or whose repository is not Azure Repos Git, is a skip, not an error, so one pipeline serves CI and PR runs.
    /// </summary>
    public static AdoResolution Resolve(Func<string, string?> env, AdoOverrides o)
    {
        string? Env(string k) => env(k) is { } v && v.Trim().Length > 0 ? v.Trim() : null;

        var provider = Env("BUILD_REPOSITORY_PROVIDER");
        if (o.RepositoryId is null && provider is not null && !string.Equals(provider, "TfsGit", StringComparison.OrdinalIgnoreCase))
        {
            return new AdoResolution(null, $"repository provider is {provider}, not Azure Repos Git (TfsGit)");
        }

        int prId;
        if (o.PullRequestId is { } explicitId)
        {
            prId = explicitId;
        }
        else if (Env("SYSTEM_PULLREQUEST_PULLREQUESTID") is { } rawId)
        {
            if (!int.TryParse(rawId, NumberStyles.None, CultureInfo.InvariantCulture, out prId) || prId <= 0)
            {
                throw new AdoException($"SYSTEM_PULLREQUEST_PULLREQUESTID \"{rawId}\" is not a pull request id");
            }
        }
        else
        {
            return new AdoResolution(null, "not a pull request build (SYSTEM_PULLREQUEST_PULLREQUESTID is not set)");
        }

        var rawCollection = o.CollectionUri ?? Env("SYSTEM_COLLECTIONURI")
            ?? throw new AdoException("Azure DevOps collection URI unknown: set --org-url or run inside a pipeline (SYSTEM_COLLECTIONURI)");
        if (!Uri.TryCreate(rawCollection, UriKind.Absolute, out var collection) || collection.Scheme != Uri.UriSchemeHttps
            || collection.UserInfo.Length > 0 || collection.Query.Length > 0 || collection.Fragment.Length > 0)
        {
            throw new AdoException($"collection URI \"{UrlRedaction.SanitizeUrl(rawCollection)}\" must be an absolute https URL without credentials, query or fragment");
        }

        var project = o.Project ?? Env("SYSTEM_TEAMPROJECTID") ?? Env("SYSTEM_TEAMPROJECT")
            ?? throw new AdoException("Azure DevOps project unknown: set --project or run inside a pipeline (SYSTEM_TEAMPROJECTID)");
        var repo = o.RepositoryId ?? Env("BUILD_REPOSITORY_ID")
            ?? throw new AdoException("repository unknown: set --repository or run inside a pipeline (BUILD_REPOSITORY_ID)");

        string? buildUrl = null;
        if (Env("BUILD_BUILDID") is { } buildId && int.TryParse(buildId, NumberStyles.None, CultureInfo.InvariantCulture, out var bid))
        {
            buildUrl = $"{collection.AbsoluteUri.TrimEnd('/')}/{Uri.EscapeDataString(project)}/_build/results?buildId={bid.ToString(CultureInfo.InvariantCulture)}";
        }

        return new AdoResolution(new AdoPullRequest(collection, project, repo, prId, buildUrl, Env("SYSTEM_PULLREQUEST_SOURCECOMMITID")), null);
    }
}

/// <summary>The gate verdict read from a Tromba/Vigil JSON report (<c>policyStatus</c>, <c>assessmentStatus</c>, finding count).</summary>
public sealed record ReportVerdict(string PolicyStatus, string AssessmentStatus, int Findings)
{
    public bool Passed => PolicyStatus == "pass" && AssessmentStatus == "complete";

    /// <summary>PR status state: <c>succeeded</c>, <c>failed</c> (policy), or <c>error</c> (partial/failed assessment wins, as exit 2 wins over 1).</summary>
    public string StatusState => AssessmentStatus != "complete" ? "error" : PolicyStatus == "fail" ? "failed" : "succeeded";

    public string Describe() => string.Create(CultureInfo.InvariantCulture,
        $"policy {PolicyStatus}, assessment {AssessmentStatus}, {Findings} finding{(Findings == 1 ? "" : "s")}");

    public static ReportVerdict Read(string path)
    {
        try
        {
            using var doc = JsonDocument.Parse(IO.FileUtil.ReadStripped(path), JsonUtil.DocOptions);
            var root = doc.RootElement;
            string Str(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : throw new AdoException($"\"{path}\" is not a Tromba JSON report (missing {name})");
            var findings = root.TryGetProperty("findings", out var f) && f.ValueKind == JsonValueKind.Array ? f.GetArrayLength() : 0;
            return new ReportVerdict(Str("policyStatus"), Str("assessmentStatus"), findings);
        }
        catch (JsonException ex)
        {
            throw new AdoException($"\"{path}\" is not valid JSON: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new AdoException($"cannot read report \"{path}\": {ex.Message}");
        }
    }
}

public enum PrCommentAction
{
    Created,
    Updated,
    Unchanged,
}

public sealed record PrCommentResult(PrCommentAction Action, int ThreadId, string ThreadStatus);

/// <summary>
/// Idempotent PR comment upsert over the Azure DevOps Git REST API (7.1): one thread per <c>key</c>, found by a hidden marker in
/// a comment authored by the calling identity, edited in place on later runs (no comment spam), re-opened when the gate fails and
/// closed when it passes. Optional PR status (genre/name context) for "require status check" branch policies.
/// </summary>
public sealed partial class AdoPullRequestPublisher(HttpClient client, HttpPolicy policy, AdoPullRequest pr, AdoAuth auth, Action<string> verbose)
{
    private readonly AdvisoryHttp http = new(client, policy);
    // Creating requests are not retried: a 503 after the server committed would duplicate the thread / status.
    private readonly AdvisoryHttp once = new(client, new HttpPolicy { Timeout = policy.Timeout, MaxRetries = 0, Delay = policy.Delay, Clock = policy.Clock, MaxBytes = policy.MaxBytes });

    public const string ApiVersion = "7.1";
    /// <summary>Guess: Azure DevOps rejects PR comments above roughly 150,000 characters; stay below with a margin.</summary>
    public const int MaxCommentChars = 140_000;

    public static string Marker(string key) => $"<!-- tromba:pr-comment key={key} -->";

    public static bool IsValidKey(string key) => KeyPattern().IsMatch(key);

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();

    /// <summary>Marker line + body, truncated at a line boundary when over the comment limit.</summary>
    public static string ComposeContent(string key, string body)
    {
        var text = body.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n');
        var marker = Marker(key);
        if (marker.Length + 1 + text.Length > MaxCommentChars)
        {
            const string note = "\n\n_Comment truncated: the full report is attached to the pipeline run._";
            var budget = MaxCommentChars - marker.Length - 1 - note.Length;
            var cut = text.LastIndexOf('\n', Math.Max(0, budget - 1));
            text = text[..(cut > 0 ? cut : budget)] + note;
        }

        return marker + "\n" + text + "\n";
    }

    private List<KeyValuePair<string, string>> Headers => [new("Authorization", $"{auth.Scheme} {auth.Parameter}"), new("Accept", "application/json")];

    private string Url(string suffix) => $"{pr.ApiBase}{suffix}{(suffix.Contains('?', StringComparison.Ordinal) ? "&" : "?")}api-version={ApiVersion}";

    public async Task<PrCommentResult> UpsertCommentAsync(string key, string body, bool gatePassed, CancellationToken ct)
    {
        var content = ComposeContent(key, body);
        var status = gatePassed ? "closed" : "active";
        var me = await AuthenticatedUserIdAsync(ct).ConfigureAwait(false);
        var existing = await FindThreadAsync(Marker(key), me, ct).ConfigureAwait(false);
        if (existing is null)
        {
            var created = await SendAsync(HttpMethod.Post, Url("/threads"), w =>
            {
                w.WriteStartArray("comments");
                w.WriteStartObject();
                w.WriteNumber("parentCommentId", 0);
                w.WriteString("content", content);
                w.WriteString("commentType", "text");
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteString("status", status);
            }, retry: false, ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(created.Body);
            var id = doc.RootElement.TryGetProperty("id", out var idEl) && idEl.TryGetInt32(out var tid) ? tid : 0;
            verbose($"created PR thread {id.ToString(CultureInfo.InvariantCulture)} ({status})");
            return new PrCommentResult(PrCommentAction.Created, id, status);
        }

        var (threadId, commentId, currentContent, currentStatus) = existing.Value;
        var changed = false;
        if (!string.Equals(currentContent.Replace("\r\n", "\n", StringComparison.Ordinal), content, StringComparison.Ordinal))
        {
            await SendAsync(new HttpMethod("PATCH"), Url($"/threads/{threadId.ToString(CultureInfo.InvariantCulture)}/comments/{commentId.ToString(CultureInfo.InvariantCulture)}"),
                w => w.WriteString("content", content), retry: true, ct).ConfigureAwait(false);
            changed = true;
        }

        if (!string.Equals(currentStatus, status, StringComparison.OrdinalIgnoreCase))
        {
            await SendAsync(new HttpMethod("PATCH"), Url($"/threads/{threadId.ToString(CultureInfo.InvariantCulture)}"),
                w => w.WriteString("status", status), retry: true, ct).ConfigureAwait(false);
            changed = true;
        }

        verbose($"PR thread {threadId.ToString(CultureInfo.InvariantCulture)}: {(changed ? "updated" : "unchanged")} ({status})");
        return new PrCommentResult(changed ? PrCommentAction.Updated : PrCommentAction.Unchanged, threadId, status);
    }

    /// <summary>
    /// POST a PR status with context <c>{genre}/{name}</c> on the scanned iteration (the one whose source commit the build
    /// scanned, else the latest), so a new push leaves the status behind instead of inheriting it. The description is capped
    /// and sanitized.
    /// </summary>
    public async Task PostStatusAsync(string state, string description, string genre, string name, CancellationToken ct)
    {
        var desc = Text.SingleLine(description, 400);
        var iteration = await IterationIdAsync(ct).ConfigureAwait(false);
        await SendAsync(HttpMethod.Post, Url("/statuses"), w =>
        {
            w.WriteNumber("iterationId", iteration);
            w.WriteString("state", state);
            w.WriteString("description", desc);
            w.WriteStartObject("context");
            w.WriteString("genre", genre);
            w.WriteString("name", name);
            w.WriteEndObject();
            if (pr.BuildUrl is { } u)
            {
                w.WriteString("targetUrl", u);
            }
        }, retry: false, ct).ConfigureAwait(false);
        verbose($"posted PR status {genre}/{name} = {state} on iteration {iteration.ToString(CultureInfo.InvariantCulture)}");
    }

    private async Task<int> IterationIdAsync(CancellationToken ct)
    {
        var r = await SendAsync(HttpMethod.Get, Url("/iterations"), null, retry: true, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(r.Body);
        int latest = 0, scanned = 0;
        if (doc.RootElement.TryGetProperty("value", out var its) && its.ValueKind == JsonValueKind.Array)
        {
            foreach (var it in its.EnumerateArray())
            {
                if (!it.TryGetProperty("id", out var idEl) || !idEl.TryGetInt32(out var id))
                {
                    continue;
                }

                latest = Math.Max(latest, id);
                if (pr.SourceCommit is { } sha && it.TryGetProperty("sourceRefCommit", out var c) && c.TryGetProperty("commitId", out var cid)
                    && string.Equals(cid.GetString(), sha, StringComparison.OrdinalIgnoreCase))
                {
                    scanned = Math.Max(scanned, id);
                }
            }
        }

        return scanned > 0 ? scanned : latest > 0 ? latest : throw new AdoException($"pull request {pr.PullRequestId.ToString(CultureInfo.InvariantCulture)} has no iterations");
    }

    /// <summary>
    /// Identity of the token (<c>_apis/connectionData</c>, guess: undocumented but stable and used by Microsoft tooling); only
    /// that identity's comments are edited. Null when unavailable, in which case the first non-deleted marker comment is used.
    /// </summary>
    private async Task<string?> AuthenticatedUserIdAsync(CancellationToken ct)
    {
        try
        {
            var r = await http.SendAsync(HttpMethod.Get, $"{pr.Collection.AbsoluteUri.TrimEnd('/')}/_apis/connectionData", null, Headers, ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(r.Body);
            return doc.RootElement.TryGetProperty("authenticatedUser", out var u) && u.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : null;
        }
        catch (Exception ex) when (ex is AdvisoryHttpException { StatusCode: not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) } or JsonException)
        {
            verbose($"connectionData unavailable ({ex.Message}); matching the comment marker only");
            return null;
        }
        catch (AdvisoryHttpException ex)
        {
            throw Explain(ex);
        }
    }

    private async Task<(int ThreadId, int CommentId, string Content, string Status)?> FindThreadAsync(string marker, string? me, CancellationToken ct)
    {
        var r = await SendAsync(HttpMethod.Get, Url("/threads"), null, retry: true, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(r.Body);
        if (!doc.RootElement.TryGetProperty("value", out var threads) || threads.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        // Lowest thread id wins, so a duplicate created by a concurrent run is ignored deterministically.
        (int, int, string, string)? best = null;
        foreach (var t in threads.EnumerateArray())
        {
            if (Bool(t, "isDeleted") || !t.TryGetProperty("id", out var tidEl) || !tidEl.TryGetInt32(out var tid)
                || !t.TryGetProperty("comments", out var comments) || comments.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var c in comments.EnumerateArray())
            {
                if (Bool(c, "isDeleted") || !c.TryGetProperty("id", out var cidEl) || !cidEl.TryGetInt32(out var cid)
                    || !c.TryGetProperty("content", out var contentEl) || contentEl.ValueKind != JsonValueKind.String)
                {
                    continue;
                }

                var text = contentEl.GetString()!;
                if (!text.StartsWith(marker, StringComparison.Ordinal))
                {
                    continue;
                }

                if (me is not null && !(c.TryGetProperty("author", out var a) && a.TryGetProperty("id", out var aid) && string.Equals(aid.GetString(), me, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var status = t.TryGetProperty("status", out var s) ? s.ValueKind == JsonValueKind.String ? s.GetString()! : s.ToString() : "unknown";
                if (best is null || tid < best.Value.Item1)
                {
                    best = (tid, cid, text, status);
                }

                break;
            }
        }

        return best;
    }

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private async Task<HttpPayload> SendAsync(HttpMethod method, string url, Action<Utf8JsonWriter>? body, bool retry, CancellationToken ct)
    {
        byte[]? bytes = null;
        if (body is not null)
        {
            using var ms = new MemoryStream();
            using (var w = new Utf8JsonWriter(ms))
            {
                w.WriteStartObject();
                body(w);
                w.WriteEndObject();
            }

            bytes = ms.ToArray();
        }

        var executor = retry ? http : once;
        try
        {
            return await executor.SendAsync(method, url, bytes, Headers, ct).ConfigureAwait(false);
        }
        catch (AdvisoryHttpException ex)
        {
            throw Explain(ex);
        }
    }

    private static AdoException Explain(AdvisoryHttpException ex) => ex.StatusCode switch
    {
        HttpStatusCode.Unauthorized => new AdoException($"{ex.Message}: token rejected. Map it explicitly in the step (env: SYSTEM_ACCESSTOKEN: $(System.AccessToken)) or set TROMBA_ADO_TOKEN to a PAT with Code (Read & write) scope"),
        HttpStatusCode.Forbidden => new AdoException($"{ex.Message}: the identity lacks 'Contribute to pull requests' on this repository (Project Settings > Repositories > Security > '<Project> Build Service')"),
        HttpStatusCode.NotFound => new AdoException($"{ex.Message}: project, repository or pull request not found (check --project / --repository / --pull-request)"),
        _ => new AdoException(ex.Message),
    };

    internal static class Text
    {
        public static string SingleLine(string s, int max)
        {
            var sb = new StringBuilder(Math.Min(s.Length, max));
            foreach (var ch in s)
            {
                if (sb.Length >= max)
                {
                    break;
                }

                sb.Append(char.IsControl(ch) ? ' ' : ch);
            }

            return sb.ToString().Trim();
        }
    }
}
