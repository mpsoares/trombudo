using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// Posts and updates advisory AI PR review summary and inline threads on Azure DevOps Git pull requests.
/// Always renders the PR's newest finished review at delivery time, targets only the admin-bound repository,
/// edits only comments authored by the configured PAT's identity, and escapes all untrusted model text.
/// </summary>
public sealed class AzureDevOpsPrCommentPoster(
    TrombaDbContext db,
    AzureDevOpsCredentials credentials,
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    ILogger<AzureDevOpsPrCommentPoster> logger)
    : IPullRequestCommentPoster
{
    public const string ProviderName = "AzureDevOps";
    public const string SummaryMarker = "<!-- tromba-ai-review -->";
    public const string FindingMarkerPrefix = "<!-- tromba-ai-finding:";
    public const string ApiVersion = "7.1";
    public const int MaxCommentChars = 140_000;

    public string Provider => ProviderName;

    public static string FindingMarker(Guid findingId) => $"{FindingMarkerPrefix}{findingId:D} -->";

    public async Task PostAsync(OutboxMessage message, CancellationToken ct)
    {
        var reviewId = ParseReviewId(message.PayloadJson);
        var triggered = await db.Set<AiReview>().AsNoTracking()
            .SingleOrDefaultAsync(r => r.Id == reviewId, ct);
        if (triggered is null) return;

        var settings = await db.Set<ProjectAiReviewSettings>().AsNoTracking()
            .SingleOrDefaultAsync(s => s.ProjectId == triggered.ProjectId, ct);
        if (settings is not { PostPrComments: true }) return;

        if (string.IsNullOrWhiteSpace(settings.AzureRepositoryProject)
            || string.IsNullOrWhiteSpace(settings.AzureRepositoryId))
        {
            throw new PermanentOutboxException("Azure DevOps repository binding is not configured.");
        }

        if (!string.Equals(triggered.Provider, ProviderName, StringComparison.Ordinal)
            || !int.TryParse(triggered.PullRequestId, NumberStyles.None, CultureInfo.InvariantCulture, out var prId)
            || prId <= 0)
        {
            return;
        }

        if (!string.Equals(triggered.RepositoryId?.Trim(), settings.AzureRepositoryId.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Always render the PR's newest finished review so a late or retried delivery never reverts to older results.
        var latest = await db.Set<AiReview>().AsNoTracking()
            .Where(r => r.ProjectId == triggered.ProjectId
                && r.PullRequestKey == triggered.PullRequestKey
                && (r.Status == "Completed" || r.Status == "CachedHit" || r.Status == "Failed"))
            .OrderByDescending(r => r.RequestedAt)
            .ThenByDescending(r => r.Id)
            .FirstOrDefaultAsync(ct);
        if (latest is null) return;

        var integration = await ResolveIntegrationAsync(latest.ProjectId, ct);
        if (integration is not { Enabled: true })
        {
            throw new PermanentOutboxException("Azure DevOps integration is not enabled for this project.");
        }

        if (!AzureDevOpsCredentials.IsSecure(integration.OrganizationUrl))
        {
            throw new PermanentOutboxException("Azure DevOps organization URL must use HTTPS.");
        }

        var pat = credentials.ReadPrComment(integration);
        if (string.IsNullOrWhiteSpace(pat))
        {
            throw new PermanentOutboxException("Azure DevOps personal access token is not configured.");
        }

        using var client = httpClientFactory.CreateClient(AzureDevOpsConnector.HttpClientName);
        var authValue = Convert.ToBase64String(Encoding.UTF8.GetBytes($":{pat}"));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", authValue);
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        var orgUrl = integration.OrganizationUrl.TrimEnd('/');
        // Build PR API URLs exclusively from the admin-bound repository settings and integration OrganizationUrl.
        var apiBase = $"{orgUrl}/{Uri.EscapeDataString(settings.AzureRepositoryProject.Trim())}" +
                      $"/_apis/git/repositories/{Uri.EscapeDataString(settings.AzureRepositoryId.Trim())}" +
                      $"/pullRequests/{prId.ToString(CultureInfo.InvariantCulture)}";

        var myUserId = await AuthenticatedUserIdAsync(client, orgUrl, ct);
        var existingThreads = await FetchOwnThreadsAsync(client, apiBase, myUserId, ct);
        var publicUrl = ValidPublicUrl(configuration["Portal:PublicUrl"]);

        if (latest.Status == "Failed")
        {
            if (existingThreads.Summary is null) return;
            var failedBody = BuildFailedSummary(latest, publicUrl);
            await UpdateCommentIfChangedAsync(client, apiBase, existingThreads.Summary, failedBody, ct);
            logger.LogInformation("Updated Azure DevOps PR summary for failed AI review {ReviewId}.", latest.Id);
            return;
        }

        var global = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(g => g.Id == 1, ct);
        var contentAllowed = global?.SnippetRetentionMode == "FlaggedSnippets" && settings.StoreFlaggedSnippets;
        var now = DateTimeOffset.UtcNow;

        var findings = await LoadReportedFindingsAsync(db, latest.Id, ct);
        var active = findings
            .Where(f => f.TriageStatus is not ("FalsePositive" or "RiskAccepted"))
            .OrderByDescending(f => SeverityRank(f.Severity))
            .ThenByDescending(f => ConfidenceRank(f.Confidence))
            .ThenBy(f => f.FilePath, StringComparer.Ordinal)
            .ThenBy(f => f.StartLine)
            .ThenBy(f => f.Id)
            .ToList();

        if (active.Count == 0)
        {
            if (existingThreads.Summary is null) return;
            var emptyBody = BuildNoFindingsSummary(latest, publicUrl);
            await UpdateCommentIfChangedAsync(client, apiBase, existingThreads.Summary, emptyBody, ct);
            logger.LogInformation("Updated Azure DevOps PR summary with no findings for AI review {ReviewId}.", latest.Id);
            return;
        }

        var summaryBody = BuildFindingsSummary(latest, active, publicUrl);
        if (existingThreads.Summary is null)
        {
            await CreateThreadAsync(client, apiBase, summaryBody, threadContext: null, ct);
        }
        else
        {
            await UpdateCommentIfChangedAsync(client, apiBase, existingThreads.Summary, summaryBody, ct);
        }

        var remainingInline = Math.Max(0, settings.MaxInlineComments - existingThreads.InlineFindingIds.Count);
        if (remainingInline > 0)
        {
            var minRank = SeverityRank(settings.MinInlineCommentSeverity);
            var inlineCandidates = active
                .Where(f => f.Confidence == "High"
                    && SeverityRank(f.Severity) >= minRank
                    && f.TriageStatus is "Open" or "Confirmed"
                    && !existingThreads.InlineFindingIds.Contains(f.Id))
                .Take(remainingInline);

            foreach (var finding in inlineCandidates)
            {
                var includeContent = contentAllowed && finding.ContentExpiresAt > now && finding.SameInput;
                var inlineBody = BuildInlineComment(latest, finding, includeContent, publicUrl);
                var startLine = Math.Max(1, finding.StartLine);
                var endLine = Math.Max(startLine, finding.EndLine);
                var adoPath = "/" + finding.FilePath.Replace('\\', '/').TrimStart('/');
                var context = new
                {
                    filePath = adoPath,
                    rightFileStart = new { line = startLine, offset = 1 },
                    rightFileEnd = new { line = endLine, offset = 1 }
                };
                await CreateThreadAsync(client, apiBase, inlineBody, context, ct);
            }
        }

        logger.LogInformation("Posted Azure DevOps PR review comments for AI review {ReviewId} ({Count} active findings).", latest.Id, active.Count);
    }

    internal sealed record ReportedFinding(
        Guid Id,
        string Title,
        string Category,
        string Severity,
        string Confidence,
        string? CweId,
        string? RelatedPackage,
        string? RelatedAdvisoryId,
        string FilePath,
        int StartLine,
        int EndLine,
        string TriageStatus,
        string? Explanation,
        string? SuggestedFix,
        DateTimeOffset? ContentExpiresAt,
        bool SameInput);

    private sealed record ExistingComment(int ThreadId, int CommentId, string Content);
    private sealed record ExistingThreads(ExistingComment? Summary, HashSet<Guid> InlineFindingIds);

    internal static async Task<List<ReportedFinding>> LoadReportedFindingsAsync(TrombaDbContext db, Guid reviewId, CancellationToken ct) =>
        await (from s in db.Set<AiReviewFindingSighting>().AsNoTracking()
               join f in db.Set<AiReviewFinding>().AsNoTracking() on s.FindingId equals f.Id
               join source in db.Set<AiReview>().AsNoTracking() on s.ReviewId equals source.Id
               join latest in db.Set<AiReview>().AsNoTracking() on f.LastReviewId equals latest.Id
               where s.ReviewId == reviewId
               select new ReportedFinding(
                   f.Id, f.Title, f.Category, s.Severity, s.Confidence, f.CweId,
                   f.RelatedPackage, f.RelatedAdvisoryId, f.FilePath, s.StartLine, s.EndLine,
                   f.TriageStatus, f.Explanation, f.SuggestedFix, f.ContentExpiresAt,
                   source.CacheKey == latest.CacheKey))
            .ToListAsync(ct);

    private async Task<ProjectAzureDevOpsIntegration?> ResolveIntegrationAsync(Guid projectId, CancellationToken ct)
    {
        var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Where(c => c.ProjectId == null || c.ProjectId == projectId)
            .ToListAsync(ct);
        return configs.FirstOrDefault(c => c.ProjectId == projectId)
            ?? configs.FirstOrDefault(c => c.ProjectId == null);
    }

    private static Guid ParseReviewId(string payloadJson)
    {
        using var doc = JsonDocument.Parse(payloadJson);
        if (!doc.RootElement.TryGetProperty("reviewId", out var prop)
            || !Guid.TryParse(prop.GetString(), out var id))
        {
            throw new PermanentOutboxException("Missing review identifier.");
        }
        return id;
    }

    private static async Task<string?> AuthenticatedUserIdAsync(HttpClient client, string orgUrl, CancellationToken ct)
    {
        using var resp = await client.GetAsync($"{orgUrl}/_apis/connectionData", ct);
        ThrowForPermanentStatus(resp);
        resp.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        if (doc.RootElement.TryGetProperty("authenticatedUser", out var user)
            && user.TryGetProperty("id", out var id)
            && id.ValueKind == JsonValueKind.String)
        {
            return id.GetString();
        }
        return null;
    }

    private static async Task<ExistingThreads> FetchOwnThreadsAsync(HttpClient client, string apiBase, string? myUserId, CancellationToken ct)
    {
        using var resp = await client.GetAsync($"{apiBase}/threads?api-version={ApiVersion}", ct);
        ThrowForPermanentStatus(resp);
        resp.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

        ExistingComment? summary = null;
        var inlineIds = new HashSet<Guid>();

        if (string.IsNullOrEmpty(myUserId)
            || !doc.RootElement.TryGetProperty("value", out var threads)
            || threads.ValueKind != JsonValueKind.Array)
        {
            return new ExistingThreads(null, inlineIds);
        }

        foreach (var thread in threads.EnumerateArray())
        {
            if (IsTrue(thread, "isDeleted")
                || !thread.TryGetProperty("id", out var tidEl) || !tidEl.TryGetInt32(out var threadId)
                || !thread.TryGetProperty("comments", out var comments) || comments.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var comment in comments.EnumerateArray())
            {
                if (IsTrue(comment, "isDeleted")
                    || !comment.TryGetProperty("id", out var cidEl) || !cidEl.TryGetInt32(out var commentId)
                    || !comment.TryGetProperty("content", out var contentEl) || contentEl.ValueKind != JsonValueKind.String)
                {
                    continue;
                }

                // Own comments only: never edit or match threads authored by another identity.
                if (!comment.TryGetProperty("author", out var author)
                    || !author.TryGetProperty("id", out var authorIdEl)
                    || !string.Equals(authorIdEl.GetString(), myUserId, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var content = contentEl.GetString()!;
                if (content.StartsWith(SummaryMarker, StringComparison.Ordinal))
                {
                    if (summary is null || threadId < summary.ThreadId)
                    {
                        summary = new ExistingComment(threadId, commentId, content);
                    }
                    break;
                }

                if (TryParseFindingMarker(content, out var findingId))
                {
                    inlineIds.Add(findingId);
                    break;
                }
            }
        }

        return new ExistingThreads(summary, inlineIds);
    }

    private static bool TryParseFindingMarker(string content, out Guid findingId)
    {
        findingId = Guid.Empty;
        if (!content.StartsWith(FindingMarkerPrefix, StringComparison.Ordinal)) return false;
        var close = content.IndexOf(" -->", FindingMarkerPrefix.Length, StringComparison.Ordinal);
        if (close <= FindingMarkerPrefix.Length) return false;
        var slice = content[FindingMarkerPrefix.Length..close];
        return Guid.TryParseExact(slice, "D", out findingId);
    }

    private static async Task CreateThreadAsync(HttpClient client, string apiBase, string content, object? threadContext, CancellationToken ct)
    {
        object payload = threadContext is null
            ? new
            {
                comments = new[] { new { parentCommentId = 0, content, commentType = "text" } },
                status = "active"
            }
            : new
            {
                comments = new[] { new { parentCommentId = 0, content, commentType = "text" } },
                status = "active",
                threadContext
            };

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{apiBase}/threads?api-version={ApiVersion}")
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };
        using var resp = await client.SendAsync(req, ct);
        ThrowForPermanentStatus(resp);
        resp.EnsureSuccessStatusCode();
    }

    private static async Task UpdateCommentIfChangedAsync(HttpClient client, string apiBase, ExistingComment existing, string content, CancellationToken ct)
    {
        var currentNorm = existing.Content.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n');
        var nextNorm = content.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n');
        if (string.Equals(currentNorm, nextNorm, StringComparison.Ordinal)) return;

        var url = $"{apiBase}/threads/{existing.ThreadId.ToString(CultureInfo.InvariantCulture)}" +
                  $"/comments/{existing.CommentId.ToString(CultureInfo.InvariantCulture)}?api-version={ApiVersion}";
        using var req = new HttpRequestMessage(HttpMethod.Patch, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(new { content }), Encoding.UTF8, "application/json")
        };
        using var resp = await client.SendAsync(req, ct);
        ThrowForPermanentStatus(resp);
        resp.EnsureSuccessStatusCode();
    }

    private static void ThrowForPermanentStatus(HttpResponseMessage resp)
    {
        if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
        {
            throw new PermanentOutboxException(resp.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Azure DevOps rejected the PR comment token (HTTP 401).",
                HttpStatusCode.Forbidden => "Azure DevOps token lacks PR comment permissions (HTTP 403; requires Code Read & write).",
                HttpStatusCode.NotFound => "Azure DevOps pull request or bound repository was not found (HTTP 404).",
                _ => $"Azure DevOps rejected the PR comment request (HTTP {(int)resp.StatusCode})."
            });
        }
    }

    internal static void AppendCoverage(StringBuilder sb, AiReview review)
    {
        static string Count(int? value) => value?.ToString(CultureInfo.InvariantCulture) ?? "unknown";
        var label = review.CoverageStatus switch
        {
            "Partial" => "Partial coverage",
            "Scoped" => "All eligible files reviewed within scope",
            "Complete" => "All changed files reviewed",
            "NotReviewed" => "No completed review",
            _ => "Coverage unknown"
        };
        sb.AppendLine();
        sb.AppendLine($"**{label}** · Files reviewed: {Count(review.FilesReviewed)} · Eligible: {Count(review.FilesEligible)} · Excluded before budget: {Count(review.FilesExcluded)}.");
        sb.AppendLine($"Files submitted: {Count(review.FilesSubmitted)} · Files skipped by budget: {Count(review.FilesSkippedByBudget)}.");
        if (review.FilesIncluded < review.FilesSubmitted)
            sb.AppendLine($"Outside portal scope: {Count(review.FilesSubmitted - review.FilesIncluded)}.");
        if (review.ContextEntriesOmitted > 0 || review.AddedPackagesOmitted > 0)
            sb.AppendLine($"Package context entries omitted: {Count(review.ContextEntriesOmitted)} · Added packages omitted by CLI: {Count(review.AddedPackagesOmitted)}.");
        if (review.CodeContextEntriesIncluded > 0 || review.CodeContextEntriesOmitted > 0)
            sb.AppendLine($"Code context snippets: {Count(review.CodeContextEntriesIncluded)} included · {Count(review.CodeContextEntriesOmitted)} omitted.");
    }

    private static string BuildFailedSummary(AiReview review, string? publicUrl)
    {
        var sha = ShortSha(review.CommitSha);
        var reason = PrCommentSanitizer.SanitizeInline(review.SkipOrErrorReason ?? "provider_error", 100);
        var sb = new StringBuilder();
        sb.AppendLine(SummaryMarker);
        sb.AppendLine("### Tromba AI Security Review");
        sb.AppendLine();
        sb.AppendLine($"The review of `{sha}` failed (`{reason}`). Earlier results may be outdated.");
        AppendCoverage(sb, review);
        AppendPortalLink(sb, review, publicUrl);
        return CapComment(sb.ToString());
    }

    private static string BuildNoFindingsSummary(AiReview review, string? publicUrl)
    {
        var sha = ShortSha(review.CommitSha);
        var sb = new StringBuilder();
        sb.AppendLine(SummaryMarker);
        sb.AppendLine("### Tromba AI Security Review");
        sb.AppendLine();
        sb.AppendLine($"No findings in the review of `{sha}`.");
        AppendCoverage(sb, review);
        sb.AppendLine();
        sb.AppendLine("_Advisory review only; absence of findings does not confirm earlier issues are fixed._");
        AppendPortalLink(sb, review, publicUrl);
        return CapComment(sb.ToString());
    }

    private static string BuildFindingsSummary(AiReview review, List<ReportedFinding> findings, string? publicUrl)
    {
        var sha = ShortSha(review.CommitSha);
        var counts = new[] { "Critical", "High", "Medium", "Low", "Info" }
            .Select(sev => (sev, count: findings.Count(f => f.Severity == sev)))
            .Where(x => x.count > 0)
            .Select(x => $"{x.count.ToString(CultureInfo.InvariantCulture)} {x.sev}");

        var sb = new StringBuilder();
        sb.AppendLine(SummaryMarker);
        sb.AppendLine("### Tromba AI Security Review");
        sb.AppendLine();
        sb.AppendLine($"Review of `{sha}`: **{findings.Count.ToString(CultureInfo.InvariantCulture)}** finding{(findings.Count == 1 ? "" : "s")} ({string.Join(", ", counts)}).");
        AppendCoverage(sb, review);
        sb.AppendLine();
        sb.AppendLine("| Severity | Confidence | Category | Location | Finding |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");

        foreach (var f in findings)
        {
            var sev = PrCommentSanitizer.SanitizeInline(f.Severity, 20);
            var conf = PrCommentSanitizer.SanitizeInline(f.Confidence, 20);
            var cat = PrCommentSanitizer.SanitizeInline(
                string.IsNullOrEmpty(f.CweId) ? f.Category : $"{f.Category} ({f.CweId})", 60);
            var loc = $"{PrCommentSanitizer.SanitizeInline(f.FilePath, 200)}:{f.StartLine.ToString(CultureInfo.InvariantCulture)}-{f.EndLine.ToString(CultureInfo.InvariantCulture)}";
            var title = PrCommentSanitizer.SanitizeInline(f.Title, 200);
            sb.AppendLine($"| {sev} | {conf} | {cat} | {loc} | {title} |");
        }

        AppendPortalLink(sb, review, publicUrl);
        sb.AppendLine();
        sb.AppendLine("_Advisory AI review — verify against source code. Does not affect build gates._");
        return CapComment(sb.ToString());
    }

    private static string BuildInlineComment(AiReview review, ReportedFinding finding, bool includeContent, string? publicUrl)
    {
        var sb = new StringBuilder();
        sb.AppendLine(FindingMarker(finding.Id));
        var sev = PrCommentSanitizer.SanitizeInline(finding.Severity, 20);
        var conf = PrCommentSanitizer.SanitizeInline(finding.Confidence, 20);
        var title = PrCommentSanitizer.SanitizeInline(finding.Title, 200);
        sb.AppendLine($"**[{sev}] {title}**");
        sb.AppendLine();

        var meta = new List<string>
        {
            PrCommentSanitizer.SanitizeInline(finding.Category, 32),
            $"{conf} confidence"
        };
        if (!string.IsNullOrEmpty(finding.CweId)) meta.Add(PrCommentSanitizer.SanitizeInline(finding.CweId, 32));
        if (!string.IsNullOrEmpty(finding.RelatedPackage)) meta.Add(PrCommentSanitizer.SanitizeInline(finding.RelatedPackage, 200));
        if (!string.IsNullOrEmpty(finding.RelatedAdvisoryId)) meta.Add(PrCommentSanitizer.SanitizeInline(finding.RelatedAdvisoryId, 64));

        var location = $"{PrCommentSanitizer.SanitizeInline(finding.FilePath, 300)}:{finding.StartLine.ToString(CultureInfo.InvariantCulture)}-{finding.EndLine.ToString(CultureInfo.InvariantCulture)}";
        sb.AppendLine($"{string.Join(" · ", meta)} · {location}");

        if (includeContent)
        {
            if (!string.IsNullOrWhiteSpace(finding.Explanation))
            {
                sb.AppendLine();
                sb.AppendLine(PrCommentSanitizer.SanitizeBlock(finding.Explanation, 4000));
            }
            if (!string.IsNullOrWhiteSpace(finding.SuggestedFix))
            {
                sb.AppendLine();
                sb.AppendLine("**Suggested fix:** " + PrCommentSanitizer.SanitizeBlock(finding.SuggestedFix, 2000));
            }
        }

        AppendPortalLink(sb, review, publicUrl);
        return CapComment(sb.ToString());
    }

    private static void AppendPortalLink(StringBuilder sb, AiReview review, string? publicUrl)
    {
        if (publicUrl is null) return;
        var url = $"{publicUrl}/projects/{review.ProjectId:D}/ai-reviews/{review.Id:D}";
        sb.AppendLine();
        sb.AppendLine($"[View review in Tromba Portal]({url})");
    }

    private static string? ValidPublicUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var trimmed = raw.Trim().TrimEnd('/');
        return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0
            ? trimmed : null;
    }

    internal static string ShortSha(string sha)
    {
        var clean = PrCommentSanitizer.SanitizeInline(sha, 64);
        return clean.Length > 8 ? clean[..8] : clean;
    }

    private static string CapComment(string text)
    {
        var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n') + "\n";
        if (normalized.Length <= MaxCommentChars) return normalized;
        const string note = "\n\n_Comment truncated._\n";
        var budget = MaxCommentChars - note.Length;
        var cut = normalized.LastIndexOf('\n', Math.Max(0, budget - 1));
        return normalized[..(cut > 0 ? cut : budget)] + note;
    }

    internal static int SeverityRank(string severity) => severity switch
    {
        "Critical" => 5,
        "High" => 4,
        "Medium" => 3,
        "Low" => 2,
        _ => 1
    };

    internal static int ConfidenceRank(string confidence) => confidence switch
    {
        "High" => 3,
        "Medium" => 2,
        _ => 1
    };

    private static bool IsTrue(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var value) && value.ValueKind == JsonValueKind.True;
}
