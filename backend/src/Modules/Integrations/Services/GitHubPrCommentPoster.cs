using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>The delivery is finished without posting. The message says why and is shown with the review.</summary>
internal sealed class DeliverySkippedException(string message) : Exception(message);

/// <summary>
/// Keeps one summary per project and pull request, and adds inline comments on changed lines. It writes only to the repository that
/// an Admin bound to the project, only for the commit that was reviewed, and touches only comments of the portal's own GitHub App.
/// </summary>
public sealed class GitHubPrCommentPoster(
    TrombaDbContext db,
    GitHubAppClient client,
    GitHubRepositoryAccess repositories,
    IConfiguration configuration,
    ILogger<GitHubPrCommentPoster> logger)
    : IPullRequestCommentPoster
{
    public const string ProviderName = "GitHub";
    private const int MaxPages = 30;
    private const int MaxBody = 60_000;

    public string Provider => ProviderName;

    private sealed record Context(GitHubAccess Access, long PullRequest, string Bot, IntegrationProviderSettings Settings, AiReview Review)
    {
        public string Repo => $"/repos/{Access.Repository.FullName}";
        public string Pull => $"{Repo}/pulls/{GitHubAppClient.Text(PullRequest)}";
        public string Issue => $"{Repo}/issues/{GitHubAppClient.Text(PullRequest)}";
    }

    private sealed record Comment(long Id, string Body);

    public async Task PostAsync(OutboxMessage message, CancellationToken ct)
    {
        using var payload = JsonDocument.Parse(message.PayloadJson);
        if (!payload.RootElement.TryGetProperty("reviewId", out var value) || !Guid.TryParse(value.GetString(), out var reviewId))
            throw new PermanentOutboxException("Missing review identifier.");
        var triggered = await db.Set<AiReview>().AsNoTracking().SingleOrDefaultAsync(r => r.Id == reviewId, ct);
        if (triggered is null) return;

        var binding = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == triggered.ProjectId, ct);
        if (binding is not { PostPrComments: true }) throw new DeliverySkippedException("Pull request comments were switched off.");
        if (IntegrationRouting.SourceTarget(binding) is not { } target || target.RepositoryId != IntegrationRouting.ReadInt64(message.PayloadJson, "repositoryId"))
            throw new PermanentOutboxException(IntegrationRouting.DestinationChanged);
        if (triggered.Provider != ProviderName || !IsNumber(triggered.RepositoryId, out var repositoryId) || repositoryId != target.RepositoryId
            || !IsNumber(triggered.PullRequestId, out var number))
            throw new DeliverySkippedException("The review does not belong to the bound GitHub repository.");

        // The newest finished review, so that a late or repeated delivery never brings back older results.
        var latest = await db.Set<AiReview>().AsNoTracking()
            .Where(r => r.ProjectId == triggered.ProjectId && r.PullRequestKey == triggered.PullRequestKey
                && (r.Status == "Completed" || r.Status == "CachedHit" || r.Status == "Failed"))
            .OrderByDescending(r => r.RequestedAt).ThenByDescending(r => r.Id).FirstAsync(ct);

        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var access = await repositories.OpenForWriteAsync(settings, target, GitHubOperations.PrComments, ct);
        var context = new Context(access, number, await client.BotLoginAsync(settings, ct), settings, latest);
        await VerifyPullRequestAsync(context, ct);

        var summaryMarker = $"<!-- tromba-ai-review:{Hash(settings.CompanyId, latest.ProjectId)} -->";
        var summary = (await ListOwnAsync(context, $"{context.Issue}/comments", ct))
            .Where(c => c.Body.StartsWith(summaryMarker, StringComparison.Ordinal)).MinBy(c => c.Id);
        if (summary is not null) await ConfirmAsync([ClaimKey(context, "summary", latest.ProjectId.ToString("N"))], ct);

        var active = latest.Status == "Failed" ? [] : (await AzureDevOpsPrCommentPoster.LoadReportedFindingsAsync(db, latest.Id, ct))
            .Where(f => f.TriageStatus is not ("FalsePositive" or "RiskAccepted"))
            .OrderByDescending(f => AzureDevOpsPrCommentPoster.SeverityRank(f.Severity))
            .ThenByDescending(f => AzureDevOpsPrCommentPoster.ConfidenceRank(f.Confidence))
            .ThenBy(f => f.FilePath, StringComparer.Ordinal).ThenBy(f => f.StartLine).ThenBy(f => f.Id).ToList();
        // Without findings a comment is only worth it when an earlier one would otherwise stay wrong.
        if (active.Count == 0 && summary is null) return;

        var (posted, unplaced) = active.Count == 0 ? (0, 0) : await PostInlineAsync(context, active, ct);
        var body = Cap($"{summaryMarker}\n{Summary(context, active, unplaced)}");
        if (summary is null)
        {
            await CreateAsync(context, ClaimKey(context, "summary", latest.ProjectId.ToString("N")), $"{context.Issue}/comments", new { body }, repeatable: true, ct);
        }
        else if (Normalize(summary.Body) != Normalize(body))
        {
            using var _ = await client.SendAsync(HttpMethod.Patch, $"{context.Repo}/issues/comments/{GitHubAppClient.Text(summary.Id)}", access.Token, new { body }, ct);
        }
        else if (posted == 0)
        {
            return;
        }

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = "system:outbox", Action = "GitHub.PrCommentUpdated", EntityType = "AiReview", EntityId = latest.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { latest.ProjectId, target.RepositoryId, PullRequest = number, Created = summary is null, InlineComments = posted }),
            Timestamp = DateTimeOffset.UtcNow
        });
        logger.LogInformation("Updated GitHub pull request comments for AI review {ReviewId}.", latest.Id);
    }

    private static bool IsNumber(string? text, out long number) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number) && number > 0;

    /// <summary>The review counts only for an open pull request of the bound repository whose head is still the commit that was reviewed.</summary>
    private async Task VerifyPullRequestAsync(Context context, CancellationToken ct)
    {
        using var doc = await client.SendAsync(HttpMethod.Get, context.Pull, context.Access.Token, null, ct);
        var (state, baseId, headId, headSha) = GitHubAppClient.Read(() =>
        {
            var root = doc.RootElement;
            var head = root.GetProperty("head");
            // The repository of the head is null when a fork was deleted.
            var headRepository = head.GetProperty("repo");
            return (root.GetProperty("state").GetString(), root.GetProperty("base").GetProperty("repo").GetProperty("id").GetInt64(),
                headRepository.ValueKind == JsonValueKind.Null ? 0 : headRepository.GetProperty("id").GetInt64(), head.GetProperty("sha").GetString());
        });
        if (baseId != context.Access.Repository.Id) throw new DeliverySkippedException("The pull request belongs to another repository.");
        if (state != "open") throw new DeliverySkippedException("The pull request is closed.");
        if (headId != baseId) throw new DeliverySkippedException("Pull requests from forks get no comments.");
        if (!string.Equals(headSha, context.Review.CommitSha, StringComparison.OrdinalIgnoreCase))
            throw new DeliverySkippedException("The pull request has a newer commit than the one reviewed.");
    }

    private async Task<List<Comment>> ListOwnAsync(Context context, string path, CancellationToken ct)
    {
        List<Comment> own = [];
        await foreach (var item in PagesAsync(context, path, ct))
        {
            GitHubAppClient.Read(() =>
            {
                // The user is null when an account was deleted.
                var user = item.GetProperty("user");
                if (user.ValueKind == JsonValueKind.Object && user.GetProperty("login").GetString() == context.Bot)
                    own.Add(new(item.GetProperty("id").GetInt64(), item.GetProperty("body").GetString() ?? ""));
                return true;
            });
        }
        return own;
    }

    private async IAsyncEnumerable<JsonElement> PagesAsync(Context context, string path, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        for (var page = 1; page <= MaxPages; page++)
        {
            using var doc = await client.SendAsync(HttpMethod.Get, $"{path}?per_page=100&page={GitHubAppClient.Text(page)}", context.Access.Token, null, ct);
            var items = GitHubAppClient.Read(() => doc.RootElement.EnumerateArray().ToList());
            foreach (var item in items) yield return item;
            if (items.Count < 100) yield break;
        }
        // Without the full list an earlier comment could be missed and posted twice.
        throw new GitHubException(GitHubFailure.Blocked, "The pull request is too large to comment on safely.");
    }

    private async Task<(int Posted, int Unplaced)> PostInlineAsync(Context context, List<AzureDevOpsPrCommentPoster.ReportedFinding> active, CancellationToken ct)
    {
        var options = await db.Set<ProjectAiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(s => s.ProjectId == context.Review.ProjectId, ct) ?? new();
        if (options.MaxInlineComments <= 0) return (0, 0);
        var minimum = AzureDevOpsPrCommentPoster.SeverityRank(options.MinInlineCommentSeverity);
        var candidates = active.Where(f => f.Confidence == "High" && f.TriageStatus is "Open" or "Confirmed"
            && AzureDevOpsPrCommentPoster.SeverityRank(f.Severity) >= minimum).ToList();
        if (candidates.Count == 0) return (0, 0);

        const string prefix = "<!-- tromba-ai-finding:";
        string FindingKey(Guid id) => Hash(context.Settings.CompanyId, id);
        var existing = (await ListOwnAsync(context, $"{context.Pull}/comments", ct))
            .Where(c => c.Body.StartsWith(prefix, StringComparison.Ordinal)).Select(c => c.Body[prefix.Length..].Split(" -->", 2)[0]).ToList();
        await ConfirmAsync([.. existing.Select(subject => ClaimKey(context, "inline", subject))], ct);
        var remaining = options.MaxInlineComments - existing.Count;
        var open = candidates.Where(f => !existing.Any(e => e.StartsWith(FindingKey(f.Id) + ':', StringComparison.Ordinal))).ToList();
        if (open.Count == 0) return (0, 0);

        var changed = await ChangedLinesAsync(context, ct);
        // The list of files always describes the newest commit, so the commit is checked again after reading it.
        await VerifyPullRequestAsync(context, ct);

        var (posted, unplaced) = (0, 0);
        foreach (var finding in open)
        {
            var line = changed.TryGetValue(finding.FilePath.Replace('\\', '/').TrimStart('/'), out var lines)
                ? lines.Where(l => l >= finding.StartLine && l <= Math.Max(finding.StartLine, finding.EndLine)).Order().FirstOrDefault() : 0;
            if (line == 0)
            {
                unplaced++;
                continue;
            }
            if (posted >= remaining) continue;
            var subject = $"{FindingKey(finding.Id)}:{context.Review.CommitSha}";
            var body = Cap($"{prefix}{subject} -->\n{Inline(context, finding)}");
            try
            {
                if (await CreateAsync(context, ClaimKey(context, "inline", subject), $"{context.Pull}/comments",
                    new { body, commit_id = context.Review.CommitSha, path = finding.FilePath.Replace('\\', '/').TrimStart('/'), line, side = "RIGHT" },
                    repeatable: false, ct)) posted++;
            }
            catch (GitHubException ex) when (ex.StatusCode == 422)
            {
                unplaced++;
            }
        }
        return (posted, unplaced);
    }

    /// <summary>The lines that the pull request adds or changes, by path. A file without a patch, such as a very large one, has none.</summary>
    private async Task<Dictionary<string, HashSet<int>>> ChangedLinesAsync(Context context, CancellationToken ct)
    {
        Dictionary<string, HashSet<int>> files = new(StringComparer.Ordinal);
        await foreach (var item in PagesAsync(context, $"{context.Pull}/files", ct))
        {
            GitHubAppClient.Read(() =>
            {
                if (item.GetProperty("status").GetString() != "removed" && item.TryGetProperty("patch", out var patch) && patch.GetString() is { } text)
                    files[item.GetProperty("filename").GetString() ?? ""] = AddedLines(text);
                return true;
            });
        }
        return files;
    }

    public static HashSet<int> AddedLines(string patch)
    {
        HashSet<int> added = [];
        var line = 0;
        foreach (var row in patch.Split('\n'))
        {
            if (row.StartsWith("@@", StringComparison.Ordinal))
            {
                // @@ -12,3 +14,9 @@
                var plus = row.IndexOf('+', StringComparison.Ordinal);
                var digits = plus < 0 ? "" : new string(row[(plus + 1)..].TakeWhile(char.IsAsciiDigit).ToArray());
                line = int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var start) ? start : 0;
            }
            else if (line > 0 && row.Length > 0 && row[0] is '+' or ' ')
            {
                if (row[0] == '+') added.Add(line);
                line++;
            }
        }
        return added;
    }

    private static string ClaimKey(Context context, string kind, string subject) =>
        "pr:" + HashText($"{context.Settings.CompanyId:N}\n{context.Access.Repository.Id}\n{context.PullRequest}\n{kind}\n{subject}");

    /// <summary>Settles claims whose comment turned out to exist.</summary>
    private Task ConfirmAsync(string[] keys, CancellationToken ct) => db.Database.ExecuteSqlAsync($"""
        UPDATE github_deliveries SET "State" = {GitHubDeliveryStates.Sent}, "UpdatedAt" = now()
        WHERE "DeliveryKey" = ANY({keys}) AND "State" = {GitHubDeliveryStates.Claimed}
        """, ct);

    /// <summary>
    /// Posts a comment after saving a claim. The lists read before did not contain it, so a claim without a result means that nobody
    /// knows whether it was posted. False when it was posted before and somebody deleted it since.
    /// </summary>
    private async Task<bool> CreateAsync(Context context, string key, string path, object body, bool repeatable, CancellationToken ct)
    {
        var repositoryId = context.Access.Repository.Id;
        var earlier = await db.GitHubDeliveries.AsNoTracking().SingleOrDefaultAsync(d => d.DeliveryKey == key, ct);
        if (earlier?.State == GitHubDeliveryStates.Claimed)
            throw new GitHubException(GitHubFailure.Uncertain,
                $"An earlier request may already have commented on pull request {context.PullRequest} in {context.Access.Repository.FullName}. An Admin has to check it and settle it in Integrations.");
        if (earlier is not null && !repeatable) return false;

        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO github_deliveries ("DeliveryKey", "RepositoryId", "State", "SubjectIds", "UpdatedAt")
            VALUES ({key}, {repositoryId}, {GitHubDeliveryStates.Claimed}, {Array.Empty<Guid>()}, now())
            ON CONFLICT ("DeliveryKey") DO UPDATE SET "State" = EXCLUDED."State", "RemoteId" = NULL, "UpdatedAt" = now()
            """, ct);
        long id;
        try
        {
            using var doc = await client.SendAsync(HttpMethod.Post, path, context.Access.Token, body, ct);
            id = GitHubAppClient.Read(() => doc.RootElement.GetProperty("id").GetInt64());
        }
        catch (GitHubException ex) when (ex.Failure is GitHubFailure.Rejected or GitHubFailure.RateLimited)
        {
            await db.Database.ExecuteSqlAsync($"""DELETE FROM github_deliveries WHERE "DeliveryKey" = {key}""", CancellationToken.None);
            throw;
        }
        await db.Database.ExecuteSqlAsync($"""
            UPDATE github_deliveries SET "State" = {GitHubDeliveryStates.Sent}, "RemoteId" = {id}, "UpdatedAt" = now() WHERE "DeliveryKey" = {key}
            """, CancellationToken.None);
        return true;
    }

    // ---- Text. Explanations, suggested fixes and code never leave the portal. In a public repository neither do titles and links. ----

    private string Summary(Context context, List<AzureDevOpsPrCommentPoster.ReportedFinding> findings, int unplaced)
    {
        var review = context.Review;
        var isPublic = context.Access.IsPublic;
        var sha = AzureDevOpsPrCommentPoster.ShortSha(review.CommitSha);
        var sb = new StringBuilder().AppendLine("### Tromba AI Security Review").AppendLine();
        if (review.Status == "Failed")
        {
            sb.AppendLine($"The review of {sha} failed ({Safe(review.SkipOrErrorReason ?? "provider_error", 100)}). Earlier results may be outdated.");
            AzureDevOpsPrCommentPoster.AppendCoverage(sb, review);
        }
        else if (findings.Count == 0)
        {
            sb.AppendLine($"No findings in the review of {sha}.");
            AzureDevOpsPrCommentPoster.AppendCoverage(sb, review);
            sb.AppendLine().AppendLine("_Advisory review only; absence of findings does not confirm earlier issues are fixed._");
        }
        else
        {
            var counts = findings.GroupBy(f => f.Severity).OrderByDescending(g => AzureDevOpsPrCommentPoster.SeverityRank(g.Key)).Select(g => $"{g.Count()} {Safe(g.Key, 20)}");
            sb.AppendLine($"Review of {sha}: **{findings.Count}** finding{(findings.Count == 1 ? "" : "s")} ({string.Join(", ", counts)}).");
            if (unplaced > 0) sb.AppendLine().AppendLine($"{unplaced} of them could not be shown on a changed line.");
            AzureDevOpsPrCommentPoster.AppendCoverage(sb, review);
            sb.AppendLine().AppendLine(isPublic ? "| Severity | Category | Location |" : "| Severity | Confidence | Category | Location | Finding |")
                .AppendLine(isPublic ? "| :--- | :--- | :--- |" : "| :--- | :--- | :--- | :--- | :--- |");
            foreach (var f in findings)
            {
                sb.AppendLine(isPublic
                    ? $"| {Safe(f.Severity, 20)} | {Safe(f.Category, 60)} | {Location(f)} |"
                    : $"| {Safe(f.Severity, 20)} | {Safe(f.Confidence, 20)} | {Safe(string.IsNullOrEmpty(f.CweId) ? f.Category : $"{f.Category} ({f.CweId})", 60)} | {Location(f)} | {Safe(f.Title, 200)} |");
            }
            sb.AppendLine().AppendLine("_Advisory AI review. Verify against the source code. It does not affect build gates._");
        }
        AppendPortalLink(sb, context);
        return sb.ToString();
    }

    private string Inline(Context context, AzureDevOpsPrCommentPoster.ReportedFinding f)
    {
        if (context.Access.IsPublic) return $"**{Safe(f.Severity, 20)}** · {Safe(f.Category, 60)} · {Location(f)}\n";
        var sb = new StringBuilder().AppendLine($"**{Safe(f.Severity, 20)}: {Safe(f.Title, 200)}**").AppendLine()
            .AppendLine(string.Join(" · ", new[] { Safe(f.Category, 60), $"{Safe(f.Confidence, 20)} confidence", Safe(f.CweId, 32),
                Safe(f.RelatedPackage, 200), Safe(f.RelatedAdvisoryId, 64), Location(f) }.Where(t => t.Length > 0)));
        AppendPortalLink(sb, context);
        return sb.ToString();
    }

    private void AppendPortalLink(StringBuilder sb, Context context)
    {
        if (!context.Access.IsPublic && WorkItemText.PortalBaseUrl(configuration) is { } portal)
            sb.AppendLine().AppendLine($"[View review in Tromba Portal]({portal}/projects/{context.Review.ProjectId:D}/ai-reviews/{context.Review.Id:D})");
    }

    private static string Location(AzureDevOpsPrCommentPoster.ReportedFinding f) => $"{Safe(f.FilePath, 1000)}:{f.StartLine}-{f.EndLine}";

    private static string Safe(string? text, int max) => PrCommentSanitizer.SanitizeInline(text, max);

    private static string Normalize(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal).Trim();

    private static string Cap(string text)
    {
        text = Normalize(text) + "\n";
        return text.Length <= MaxBody ? text
            : text[..text.LastIndexOf('\n', MaxBody)] + "\n\n_More findings than a comment can hold. Tromba Portal has all of them._\n";
    }

    private static string Hash(Guid company, Guid id) => HashText($"{company:N}\n{id:N}")[..32];
    private static string HashText(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
}
