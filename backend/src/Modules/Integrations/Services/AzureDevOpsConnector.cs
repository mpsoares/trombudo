using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using NuGet.Versioning;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class AzureDevOpsConnector(
    TrombaDbContext db,
    AzureDevOpsCredentials credentials,
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    ILogger<AzureDevOpsConnector> logger)
    : IIntegrationEventHandler
{
    public const string HttpClientName = "AzureDevOps";

    // Pin automatic work to the approved organization and project, allowing PAT rotation.
    // Only the route fingerprint is copied into the outbox.
    private static string RouteKey(Guid id, string url, string project) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{id:N}\n{url.TrimEnd('/')}\n{project}")));

    public static async Task<Dictionary<Guid, string?>> RoutesAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var routes = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Where(c => c.ProjectId == null || projectIds.Contains(c.ProjectId.Value))
            .Select(c => new { c.ProjectId, c.Id, c.Enabled, c.AutoCreateEnabled, c.OrganizationUrl, c.AzureProject })
            .ToListAsync(ct);
        var fallback = routes.SingleOrDefault(r => r.ProjectId == null);
        return projectIds.ToDictionary(id => id, id =>
        {
            var route = routes.SingleOrDefault(r => r.ProjectId == id) ?? fallback;
            return route is { Enabled: true, AutoCreateEnabled: true }
                ? RouteKey(route.Id, route.OrganizationUrl, route.AzureProject) : null;
        });
    }

    public const long AdvisoryLockKey = AdvisoryLockKeys.AzureDevOpsWorkItem;

    // Keep manual and queued creation serialized through local persistence, including incidents
    // that can attach a single remote ticket to multiple findings.
    internal async Task<SessionLock> AcquireAsync(CancellationToken ct) =>
        await SessionLock.TryAcquireAsync(db, AdvisoryLockKey, ct)
            ?? throw new InvalidOperationException("Another Azure DevOps operation is in progress.");

    public async Task HandleAsync(OutboxMessage message, CancellationToken ct)
    {
        if (message.EventType == DomainEventTypes.IncidentTicket)
        {
            await CreateIncidentTicketAsync(message, ct);
            return;
        }
        if (message.EventType == DomainEventTypes.SystemAdvisoryMatched)
        {
            await CreateAdvisoryTicketFromOutboxAsync(message, ct);
            return;
        }
        if (message.EventType == DomainEventTypes.AiReviewFindingTicket)
        {
            await CreateAiFindingTicketFromOutboxAsync(message, ct);
            return;
        }
        if (message.EventType is not (DomainEventTypes.NewCriticalFinding or DomainEventTypes.EpssSpike or DomainEventTypes.KnownExploited))
        {
            return;
        }

        using var doc = JsonDocument.Parse(message.PayloadJson);
        var root = doc.RootElement;
        if (!root.TryGetProperty("findingId", out var findingIdProp)
            || !Guid.TryParse(findingIdProp.GetString(), out var findingId))
        {
            throw new InvalidOperationException("Missing finding identifier.");
        }

        var finding = await db.Findings
            .Include(f => f.Project)
            .Include(f => f.Package)
            .FirstOrDefaultAsync(f => f.Id == findingId, ct);

        if (finding is null || finding.ProjectId != message.ProjectId || !string.IsNullOrWhiteSpace(finding.WorkItemId))
        {
            return;
        }

        var config = await ResolveConfigAsync(finding.ProjectId, ct);
        if (root.TryGetProperty("azureRoute", out var route) &&
            (config is not { Enabled: true, AutoCreateEnabled: true }
                || route.GetString() != RouteKey(config.Id, config.OrganizationUrl, config.AzureProject)))
            throw new InvalidOperationException("The Azure DevOps destination changed after enqueue.");
        if (config is null || !config.Enabled || !config.AutoCreateEnabled)
        {
            return;
        }

        var qualifies = finding.Severity >= config.AutoCreateMinSeverity
            || (config.AutoCreateOnKev && (finding.IsKev || message.EventType == DomainEventTypes.KnownExploited))
            || (finding.EpssScore is not null && finding.EpssScore.Value >= config.AutoCreateEpssThreshold);

        if (!qualifies)
        {
            return;
        }

        await CreateAndAttachWorkItemAsync(finding, config, actor: "system:auto-create", ct);
    }

    public async Task<WorkItemTriggerResult> CreateWorkItemForFindingAsync(
        Guid findingId,
        string actor,
        CancellationToken ct)
    {
        await using var gate = await AcquireAsync(ct);
        var finding = await db.Findings
            .Include(f => f.Project)
            .Include(f => f.Package)
            .FirstOrDefaultAsync(f => f.Id == findingId, ct);

        if (finding is null)
        {
            return WorkItemTriggerResult.NotFound($"Finding '{findingId}' was not found.");
        }

        if (!string.IsNullOrWhiteSpace(finding.WorkItemId))
        {
            var existingConfig = await ResolveConfigAsync(finding.ProjectId, ct);
            var existingUrl = existingConfig is null
                ? null
                : BuildWorkItemWebUrl(existingConfig, finding.WorkItemId);
            return WorkItemTriggerResult.Succeeded(
                new CreateWorkItemResponse(finding.Id, finding.WorkItemId, existingUrl, AlreadyExisted: true));
        }

        var config = await ResolveConfigAsync(finding.ProjectId, ct);
        if (config is null || !config.Enabled)
        {
            return WorkItemTriggerResult.NotConfigured("Azure DevOps integration is not configured or enabled for this project.");
        }

        var response = await CreateAndAttachWorkItemAsync(finding, config, actor, ct);
        await db.SaveChangesAsync(ct);
        return WorkItemTriggerResult.Succeeded(response);
    }

    public async Task<AdvisoryWorkItemTriggerResult> CreateWorkItemForAdvisoryAsync(
        Guid advisoryId,
        string actor,
        CancellationToken ct)
    {
        await using var gate = await AcquireAsync(ct);
        var advisory = await db.SystemAdvisories
            .Include(a => a.MatchedRule)
            .FirstOrDefaultAsync(a => a.Id == advisoryId, ct);

        if (advisory is null)
        {
            return AdvisoryWorkItemTriggerResult.NotFound($"System advisory '{advisoryId}' was not found.");
        }

        if (!string.IsNullOrWhiteSpace(advisory.WorkItemId))
        {
            return AdvisoryWorkItemTriggerResult.Succeeded(
                new CreateAdvisoryWorkItemResponse(advisory.Id, advisory.WorkItemId, advisory.WorkItemUrl, AlreadyExisted: true));
        }

        var config = await db.ProjectAzureDevOpsIntegrations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.ProjectId == null, ct);

        if (config is null || !config.Enabled)
        {
            return AdvisoryWorkItemTriggerResult.NotConfigured("Global Azure DevOps integration is not configured or enabled.");
        }

        var areaPath = advisory.MatchedRule?.TargetAreaPath;
        var extraTags = WatchlistTags.Parse(advisory.MatchedRule?.TargetTags);
        var response = await CreateAndAttachAdvisoryWorkItemAsync(advisory, config, areaPath, extraTags, actor, ct);
        await db.SaveChangesAsync(ct);
        return AdvisoryWorkItemTriggerResult.Succeeded(response);
    }

    private async Task CreateAdvisoryTicketFromOutboxAsync(OutboxMessage message, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(message.PayloadJson);
        var root = doc.RootElement;
        if (!root.TryGetProperty("advisoryId", out var advisoryIdProp)
            || !Guid.TryParse(advisoryIdProp.GetString(), out var advisoryId))
        {
            throw new PermanentOutboxException("Missing system advisory identifier.");
        }

        var advisory = await db.SystemAdvisories
            .Include(a => a.MatchedRule)
            .FirstOrDefaultAsync(a => a.Id == advisoryId, ct);

        if (advisory is null || !string.IsNullOrWhiteSpace(advisory.WorkItemId))
        {
            return;
        }

        var config = await db.ProjectAzureDevOpsIntegrations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.ProjectId == null, ct);

        if (config is null || !config.Enabled)
        {
            throw new PermanentOutboxException("Global Azure DevOps integration is not configured or enabled.");
        }

        var areaPath = root.TryGetProperty("areaPath", out var ap) && ap.ValueKind == JsonValueKind.String
            ? ap.GetString()
            : advisory.MatchedRule?.TargetAreaPath;
        var rawTags = root.TryGetProperty("tags", out var tg) && tg.ValueKind == JsonValueKind.String
            ? tg.GetString()
            : advisory.MatchedRule?.TargetTags;

        await CreateAndAttachAdvisoryWorkItemAsync(advisory, config, areaPath, WatchlistTags.Parse(rawTags), "system:watchlist-auto", ct);
    }

    private async Task CreateAiFindingTicketFromOutboxAsync(OutboxMessage message, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(message.PayloadJson);
        var root = doc.RootElement;
        if (!root.TryGetProperty("findingId", out var findingIdProp)
            || !Guid.TryParse(findingIdProp.GetString(), out var findingId))
        {
            throw new PermanentOutboxException("Missing AI review finding identifier.");
        }

        var finding = await db.Set<AiReviewFinding>()
            .FirstOrDefaultAsync(f => f.Id == findingId, ct);

        if (finding is null || !string.IsNullOrWhiteSpace(finding.WorkItemId))
        {
            return;
        }

        var config = await ResolveConfigAsync(finding.ProjectId, ct);
        if (config is null || !config.Enabled)
        {
            throw new PermanentOutboxException("Azure DevOps integration is not configured or enabled for this project.");
        }

        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == finding.ProjectId)
            .Select(p => new { p.Name, p.Slug })
            .FirstOrDefaultAsync(ct);

        var latestReview = await db.Set<AiReview>().AsNoTracking()
            .Where(r => r.Id == finding.LastReviewId)
            .Select(r => new { r.PullRequestId, r.SourceBranch, r.TargetBranch, r.CommitSha })
            .FirstOrDefaultAsync(ct);

        var actor = root.TryGetProperty("actor", out var actorProp) && actorProp.ValueKind == JsonValueKind.String
            ? actorProp.GetString() ?? "system:ai-review"
            : "system:ai-review";

        var rawTitle = $"[Tromba AI Review] {finding.Severity}: {finding.Title}";
        var title = rawTitle.Length <= 255 ? rawTitle : rawTitle[..255];

        var portalLink = PortalBaseUrl() is { } portal
            ? $"<p><a href=\"{Html($"{portal}/projects/{finding.ProjectId:D}/ai-reviews/{finding.LastReviewId:D}")}\">Inspect finding in Tromba Portal</a></p>\n"
            : "";

        // Never include FlaggedSnippet, Explanation or SuggestedFix in Azure DevOps tickets (spec §3.6.3).
        var description = new StringBuilder();
        if (project is not null)
            description.AppendLine($"<p><strong>Project:</strong> {Html(project.Name)} ({Html(project.Slug)})</p>");
        if (latestReview is not null)
        {
            var prLabel = string.IsNullOrWhiteSpace(latestReview.PullRequestId)
                ? $"Branch {Html(latestReview.SourceBranch)}"
                : $"PR #{Html(latestReview.PullRequestId)} ({Html(latestReview.SourceBranch)} &rarr; {Html(latestReview.TargetBranch)})";
            var shortSha = latestReview.CommitSha.Length > 8 ? latestReview.CommitSha[..8] : latestReview.CommitSha;
            description.AppendLine($"<p><strong>Pull Request:</strong> {prLabel} &middot; Commit <code>{Html(shortSha)}</code></p>");
        }
        description.AppendLine($"<p><strong>Severity:</strong> {Html(finding.Severity)} &middot; <strong>Confidence:</strong> {Html(finding.Confidence)} &middot; <strong>Category:</strong> {Html(finding.Category)}</p>");
        if (!string.IsNullOrWhiteSpace(finding.CweId))
            description.AppendLine($"<p><strong>CWE:</strong> {Html(finding.CweId)}</p>");
        if (!string.IsNullOrWhiteSpace(finding.RelatedPackage))
            description.AppendLine($"<p><strong>Related Package:</strong> {Html(finding.RelatedPackage)}</p>");
        if (!string.IsNullOrWhiteSpace(finding.RelatedAdvisoryId))
            description.AppendLine($"<p><strong>Related Advisory:</strong> {Html(finding.RelatedAdvisoryId)}</p>");
        description.AppendLine($"<p><strong>Location:</strong> <code>{Html(finding.FilePath)}:{finding.StartLine}-{finding.EndLine}</code></p>");
        description.AppendLine($"<p><strong>Title:</strong> {Html(finding.Title)}</p>");
        if (!string.IsNullOrWhiteSpace(finding.TriagedBy))
            description.AppendLine($"<p><strong>Confirmed by:</strong> {Html(finding.TriagedBy)}</p>");
        if (!string.IsNullOrWhiteSpace(finding.TriageNote))
            description.AppendLine($"<p><strong>AppSec Note:</strong> {Html(finding.TriageNote)}</p>");
        description.AppendLine("<p><em>Advisory AI PR review finding confirmed by AppSec. Code snippets and model explanations are omitted from tickets; open Tromba Portal for full context.</em></p>");
        description.Append(portalLink);

        var (workItemId, workItemUrl) = await PostWorkItemAsync(
            config,
            title,
            description.ToString(),
            "ai-review",
            $"tromba-ai-finding-{finding.Id:N}",
            ct);

        finding.WorkItemId = workItemId;
        finding.WorkItemUrl = workItemUrl;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "AiReviewFinding.WorkItemCreated",
            EntityType = "AiReviewFinding",
            EntityId = finding.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                finding.ProjectId,
                WorkItemId = workItemId,
                WorkItemUrl = workItemUrl
            }),
            Timestamp = DateTimeOffset.UtcNow
        });
    }

    private async Task<CreateAdvisoryWorkItemResponse> CreateAndAttachAdvisoryWorkItemAsync(
        SystemAdvisory advisory,
        ProjectAzureDevOpsIntegration config,
        string? areaPathOverride,
        IReadOnlyList<string> extraTags,
        string actor,
        CancellationToken ct)
    {
        var rawTitle = $"[Tromba Watchlist] {advisory.Severity}: {advisory.ExternalId} ({advisory.MatchedKeyword})";
        var title = rawTitle.Length <= 255 ? rawTitle : rawTitle[..255];

        var links = advisory.Aliases.Prepend(advisory.ExternalId)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(id => (Source: SystemAdvisoryIds.ReferenceSourceName(id), Url: SystemAdvisoryIds.ReferenceUrl(id)))
            .Where(l => l.Source is not null && l.Url is not null && l.Url.StartsWith("https://", StringComparison.Ordinal))
            .ToList();

        var linksHtml = string.Concat(links.Select(l => $" · <a href=\"{Html(l.Url!)}\">{Html(l.Source!)}</a>"));
        var portalLink = PortalBaseUrl() is { } portal ? $"<p><a href=\"{Html(portal + "/watchlist")}\">Open Product Watchlist in Tromba Portal</a></p>\n" : "";

        var description = new StringBuilder()
            .AppendLine($"<p><strong>Advisory:</strong> {Html(advisory.ExternalId)}{linksHtml}</p>")
            .AppendLine($"<p><strong>Matched Watchlist Keyword:</strong> {Html(advisory.MatchedKeyword)}</p>")
            .AppendLine($"<p><strong>Severity:</strong> {advisory.Severity}{(advisory.CvssScore.HasValue ? $" (CVSS {advisory.CvssScore.Value:0.0})" : "")}{(advisory.IsKev ? " — Known Exploited" : "")}</p>")
            .AppendLine($"<p><strong>Sources:</strong> {Html(string.Join(", ", advisory.Sources))}</p>")
            .AppendLine(string.IsNullOrWhiteSpace(advisory.Vendor) ? "" : $"<p><strong>Vendor:</strong> {Html(advisory.Vendor)}</p>")
            .AppendLine(string.IsNullOrWhiteSpace(advisory.Product) ? "" : $"<p><strong>Product:</strong> {Html(advisory.Product)}</p>")
            .AppendLine(string.IsNullOrWhiteSpace(advisory.AffectedVersions) ? "" : $"<p><strong>Affected versions:</strong> {Html(advisory.AffectedVersions)}</p>")
            .AppendLine($"<p><strong>Title:</strong> {Html(advisory.Title)}</p>")
            .AppendLine(string.IsNullOrWhiteSpace(advisory.Summary) ? "" : $"<p>{Html(advisory.Summary)}</p>")
            .AppendLine(advisory.VersionMatch == SystemAdvisoryVersionMatch.Confirmed
                ? "<p><em>Note: Affected versions overlapped the configured watchlist version scope; verify your exact deployment before remediation.</em></p>"
                : "<p><em>Note: Watchlist advisories are matched by product name, so verify whether the version in use is affected.</em></p>")
            .Append(portalLink)
            .ToString();

        var marker = $"tromba-advisory-{advisory.Id:N}";
        var (workItemId, webUrl) = await PostWorkItemAsync(
            config,
            title,
            description,
            advisory.Severity.ToString().ToLowerInvariant(),
            marker,
            ct,
            areaPathOverride: areaPathOverride,
            extraTags: extraTags);

        var now = DateTimeOffset.UtcNow;
        advisory.WorkItemId = workItemId;
        advisory.WorkItemUrl = webUrl;
        advisory.Status = SystemAdvisoryStatus.TicketCreated;
        advisory.UpdatedBy = actor;
        advisory.UpdatedAt = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "SystemAdvisory.WorkItemCreated",
            EntityType = "SystemAdvisory",
            EntityId = advisory.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                advisory.ExternalId,
                advisory.MatchedKeyword,
                WorkItemId = workItemId,
                WorkItemUrl = webUrl,
                config.AzureProject,
                config.WorkItemType,
                AreaPath = !string.IsNullOrWhiteSpace(areaPathOverride) ? areaPathOverride.Trim() : config.AreaPath
            }),
            Timestamp = now
        });

        return new CreateAdvisoryWorkItemResponse(advisory.Id, workItemId, webUrl, AlreadyExisted: false);
    }

    /// <summary>Includes disabled entries: a ticket that already exists should still open.</summary>
    public async Task<WorkItemLinkBases> GetWorkItemLinkBasesAsync(CancellationToken ct)
    {
        var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Select(c => new { c.ProjectId, c.OrganizationUrl, c.AzureProject })
            .ToListAsync(ct);
        var shared = configs.FirstOrDefault(c => c.ProjectId == null);
        return new WorkItemLinkBases(
            shared is null ? null : BuildWorkItemWebBase(shared.OrganizationUrl, shared.AzureProject),
            configs.Where(c => c.ProjectId != null)
                .ToDictionary(c => c.ProjectId!.Value, c => BuildWorkItemWebBase(c.OrganizationUrl, c.AzureProject)));
    }

    /// <summary>Says where work items for these findings would go, without contacting Azure DevOps or creating anything.</summary>
    public async Task<WorkItemPreviewResponse> PreviewWorkItemsAsync(IReadOnlyCollection<Guid> findingIds, CancellationToken ct)
    {
        var findings = await db.Findings.AsNoTracking()
            .Where(f => findingIds.Contains(f.Id))
            .OrderBy(f => f.Project.Name).ThenBy(f => f.Id)
            .Select(f => new { f.Id, f.ProjectId, ProjectName = f.Project.Name, f.WorkItemId })
            .ToListAsync(ct);
        var open = findings.Where(f => string.IsNullOrWhiteSpace(f.WorkItemId)).ToList();
        var projectIds = open.Select(f => f.ProjectId).Distinct().ToArray();
        var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Where(c => c.ProjectId == null || projectIds.Contains(c.ProjectId.Value))
            .ToListAsync(ct);

        var routed = open.Select(f => (Finding: f, Config: SelectConfig(configs, f.ProjectId))).ToList();
        var destinations = routed.Where(r => r.Config is { Enabled: true })
            .GroupBy(r => r.Finding.ProjectId)
            .Select(g => new WorkItemDestination(
                g.First().Config!.OrganizationUrl, g.First().Config!.AzureProject, g.First().Config!.WorkItemType,
                g.First().Config!.AreaPath, g.First().Config!.IterationPath,
                g.First().Finding.ProjectName,
                g.Select(r => r.Finding.Id).ToList()))
            .OrderBy(d => d.ProjectName, StringComparer.Ordinal)
            .ToList();
        var unrouted = routed.Where(r => r.Config is not { Enabled: true }).Select(r => r.Finding.ProjectName).ToList();

        return new WorkItemPreviewResponse(destinations, unrouted.Distinct().ToList(), unrouted.Count, findings.Count - open.Count);
    }

    private async Task<CreateWorkItemResponse> CreateAndAttachWorkItemAsync(
        Finding finding,
        ProjectAzureDevOpsIntegration config,
        string actor,
        CancellationToken ct)
    {
        var title = $"[Tromba] {finding.Severity}: {finding.ExternalId} in {finding.Package.Name}@{finding.Package.Version} ({finding.Project.Slug})";
        var description = new StringBuilder()
            .AppendLine($"<p><strong>Project:</strong> {System.Net.WebUtility.HtmlEncode(finding.Project.Name)} ({System.Net.WebUtility.HtmlEncode(finding.Project.Slug)})</p>")
            .AppendLine($"<p><strong>Package:</strong> {System.Net.WebUtility.HtmlEncode(finding.Package.Ecosystem)}: {System.Net.WebUtility.HtmlEncode(finding.Package.Name)}@{System.Net.WebUtility.HtmlEncode(finding.Package.Version)}</p>")
            .AppendLine($"<p><strong>Finding:</strong> {System.Net.WebUtility.HtmlEncode(finding.ExternalId)} ({finding.Type}){AdvisoryLinks(finding.ExternalId)}</p>")
            .AppendLine($"<p><strong>Severity:</strong> {finding.Severity}{(finding.IsKev ? " (CISA KEV)" : "")}</p>")
            .AppendLine($"<p><strong>EPSS:</strong> {(finding.EpssScore is not null ? $"{finding.EpssScore.Value * 100m:F2}%" : "N/A")}</p>")
            .AppendLine($"<p><strong>Fixed Version:</strong> {System.Net.WebUtility.HtmlEncode(finding.FixedVersion ?? "None reported")}</p>")
            .Append(DescribeSla(await LoadSlasAsync([finding], ct)))
            .Append(DescribeComponents(await LoadComponentsAsync([finding.Id], ct)))
            .Append(PortalUrl(finding.Id) is { } url ? $"<p><a href=\"{Html(url)}\">Open this finding in Tromba Portal</a></p>\n" : "")
            .ToString();

        var (workItemId, webUrl) = await PostWorkItemAsync(config, title, description,
            finding.Severity.ToString().ToLowerInvariant(), $"tromba-finding-{finding.Id:N}", ct);

        Attach(finding, config, workItemId, webUrl, actor);
        return new CreateWorkItemResponse(finding.Id, workItemId, webUrl, AlreadyExisted: false);
    }

    private void Attach(Finding finding, ProjectAzureDevOpsIntegration config, string workItemId, string webUrl, string actor)
    {
        finding.WorkItemId = workItemId;
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "WorkItem.Created",
            EntityType = "Finding",
            EntityId = finding.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                finding.ProjectId,
                finding.ExternalId,
                WorkItemId = workItemId,
                WorkItemUrl = webUrl,
                config.AzureProject,
                config.WorkItemType
            }),
            Timestamp = DateTimeOffset.UtcNow
        });
    }

    /// <summary>One work item for several findings of one project. Findings that already have one keep it.</summary>
    public async Task<SharedWorkItemResult> CreateSharedWorkItemAsync(IReadOnlyCollection<Guid> findingIds, string actor, CancellationToken ct)
    {
        await using var gate = await AcquireAsync(ct);
        var findings = await db.Findings.Include(f => f.Project).Include(f => f.Package)
            .Where(f => findingIds.Contains(f.Id)).ToListAsync(ct);
        if (findings.Count == 0) return new(null, 404, "None of these findings exist.");
        if (findings.Select(f => f.ProjectId).Distinct().Count() > 1)
            return new(null, 400, "A work item covers one project. Send the findings of each project separately.");

        findings.RemoveAll(f => !string.IsNullOrWhiteSpace(f.WorkItemId));
        if (findings.Count == 0) return new(null, 409, "All of these findings already have a work item.");
        var config = await ResolveConfigAsync(findings[0].ProjectId, ct);
        if (config is not { Enabled: true })
            return new(null, 400, "Azure DevOps integration is not configured or enabled for this project.");

        string id, url;
        if (findings.Count == 1)
        {
            // Same text and marker as a ticket created from the finding itself.
            var single = await CreateAndAttachWorkItemAsync(findings[0], config, actor, ct);
            (id, url) = (single.WorkItemId, single.WorkItemUrl!);
        }
        else
        {
            var (title, description) = await DescribeSharedAsync(findings, ct);
            // The same set of findings gives the same marker, so repeating a request whose response was lost finds its ticket.
            var set = string.Join('\n', findings.Select(f => f.Id.ToString("N")).Order(StringComparer.Ordinal));
            var marker = "tromba-group-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(set)))[..32];
            (id, url) = await PostWorkItemAsync(config, title[..Math.Min(title.Length, 255)], description,
                findings.Max(f => f.Severity).ToString().ToLowerInvariant(), marker, ct);
            foreach (var finding in findings) Attach(finding, config, id, url, actor);
        }
        await db.SaveChangesAsync(ct);
        return new(new CreateSharedWorkItemResponse(id, url, [.. findings.Select(f => f.Id)]), 201, null);
    }

    private async Task<(string Title, string Description)> DescribeSharedAsync(List<Finding> findings, CancellationToken ct)
    {
        var project = findings[0].Project;
        var slas = findings.Zip(await LoadSlasAsync(findings, ct)).ToDictionary(p => p.First.Id, p => p.Second);
        var components = (await LoadComponentsAsync([.. findings.Select(f => f.Id)], ct)).ToLookup(c => c.FindingId);
        var packages = findings.GroupBy(f => f.PackageId)
            .Select(g => g.OrderByDescending(f => f.IsKev).ThenByDescending(f => f.Severity).ThenByDescending(f => f.EpssScore ?? 0)
                .ThenBy(f => f.ExternalId, StringComparer.Ordinal).ToList())
            .OrderByDescending(g => g[0].IsKev).ThenByDescending(g => g.Max(f => f.Severity)).ThenBy(g => g[0].Package.Name, StringComparer.Ordinal)
            .ToList();

        var scope = $"{findings.Count} findings in {packages.Count} package{(packages.Count == 1 ? "" : "s")}";
        var text = new StringBuilder()
            .AppendLine($"<p><strong>Project:</strong> {Html(project.Name)} ({Html(project.Slug)})</p>")
            .AppendLine($"<p>{scope}. Close this ticket when all of them are fixed.</p>");
        foreach (var group in packages)
        {
            var package = group[0].Package;
            text.AppendLine($"<h3>{Html(package.Ecosystem)}: {Html(package.Name)}@{Html(package.Version)}</h3>")
                .Append(DescribeFix(group))
                .Append(DescribeSla(group.Select(f => slas[f.Id])))
                .Append(DescribeComponents(group.SelectMany(f => components[f.Id])))
                .AppendLine("<ul>");
            foreach (var f in group)
            {
                var portal = PortalUrl(f.Id) is { } url ? $" · <a href=\"{Html(url)}\">Open in Tromba Portal</a>" : "";
                var epss = f.EpssScore is { } score ? $", EPSS {score * 100m:F2}%" : "";
                text.AppendLine($"<li><strong>{Html(f.ExternalId)}</strong> ({f.Type}): {f.Severity}{(f.IsKev ? " (CISA KEV)" : "")}{epss}{AdvisoryLinks(f.ExternalId)}{portal}</li>");
            }
            text.AppendLine("</ul>");
        }
        return ($"[Tromba] {findings.Max(f => f.Severity)}: {scope} ({project.Slug})", text.ToString());
    }

    private async Task<List<FindingSla?>> LoadSlasAsync(IReadOnlyCollection<Finding> findings, CancellationToken ct)
    {
        var history = await SlaHistory.LoadAsync(db, ct, [.. findings.Select(f => f.Id)]);
        var now = DateTimeOffset.UtcNow;
        return [.. findings.Select(f => history.Evaluate(f.Id, f.ProjectId, f.Project.CriticalityTier, f.Severity, f.IsKev,
            f.Reachability, f.Status, f.FirstSeenAt, now))];
    }

    /// <summary>The earliest deadline as the portal shows it now. It can move later, so the text says when it was read.</summary>
    private static string DescribeSla(IEnumerable<FindingSla?> slas)
    {
        var all = slas.ToList();
        var next = all.Where(s => s is { DueAt: not null, Status: SlaStatus.OnTrack or SlaStatus.AtRisk or SlaStatus.Breached })
            .MinBy(s => s!.DueAt);
        var due = next?.DueAt?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        var text = next is not null
            ? $"{due}{(next.Status == SlaStatus.Breached ? ", already overdue" : "")} (SLA when this ticket was created)"
            : all.Any(s => s?.Status == SlaStatus.Paused) ? "SLA paused by a suppression when this ticket was created" : null;
        return text is null ? "" : $"<p><strong>Fix by:</strong> {text}</p>\n";
    }

    private sealed record AffectedComponent(Guid FindingId, Guid ComponentId, string Path, string Name, bool IsDirect);

    private Task<List<AffectedComponent>> LoadComponentsAsync(Guid[] findingIds, CancellationToken ct) =>
        db.FindingComponents.AsNoTracking()
            .Where(c => findingIds.Contains(c.FindingId) && c.Component.Status == ComponentStatus.Active)
            .Select(c => new AffectedComponent(c.FindingId, c.ComponentId, c.Component.Path, c.Component.Name, c.IsDirect))
            .ToListAsync(ct);

    private static string DescribeComponents(IEnumerable<AffectedComponent> affected)
    {
        const int shown = 10;
        var components = affected.GroupBy(c => c.ComponentId)
            .Select(g => g.OrderByDescending(c => c.IsDirect).First())
            .OrderByDescending(c => c.IsDirect).ThenBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (components.Count == 0) return "";

        var names = components.Take(shown).Select(c => Html(c.Path.Length > 0 ? c.Path : c.Name) + (c.IsDirect ? " (direct)" : ""));
        var more = components.Count > shown ? $" and {components.Count - shown} more" : "";
        return $"<p><strong>Components:</strong> {string.Join(", ", names)}{more}</p>\n";
    }

    /// <summary>Names one version only when it is known to cover every finding that has a fix.</summary>
    private static string DescribeFix(IReadOnlyCollection<Finding> findings)
    {
        var fixes = findings.Select(f => f.FixedVersion?.Trim()).OfType<string>().Where(v => v.Length > 0).ToList();
        if (fixes.Count == 0) return "<p><strong>Fix:</strong> No fixed version reported</p>\n";

        var parsed = fixes.Select(v => (Text: v, Version: NuGetVersion.TryParse(v, out var version) ? version : null)).ToList();
        var text = parsed.All(v => v.Version is not null)
            ? "Upgrade to " + parsed.MaxBy(v => v.Version!, VersionComparer.VersionRelease).Text
            : "Fixed versions reported: " + string.Join(", ", fixes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        var open = findings.Count - fixes.Count;
        var rest = open > 0 ? $". {open} of {findings.Count} findings {(open == 1 ? "has" : "have")} no fixed version yet" : "";
        return $"<p><strong>Fix:</strong> {Html(text)}{rest}</p>\n";
    }

    // Identifiers come from uploaded scans, so only a complete, known shape becomes part of a link.
    private static string AdvisoryLinks(string id)
    {
        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        (string Label, string Url)[] links = [];
        if (Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z", options))
        {
            var cve = id.ToUpperInvariant();
            links = [("NVD", $"https://nvd.nist.gov/vuln/detail/{cve}"), ("GitHub", $"https://github.com/advisories?query={cve}"),
                ("OSV", $"https://osv.dev/vulnerability/{cve}")];
        }
        else if (Regex.IsMatch(id, @"\AGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\z", options))
        {
            var ghsa = "GHSA-" + id[5..].ToLowerInvariant();
            links = [("GitHub", $"https://github.com/advisories/{ghsa}"), ("OSV", $"https://osv.dev/vulnerability/{ghsa}")];
        }
        return string.Concat(links.Select(l => $" · <a href=\"{Html(l.Url)}\">{l.Label}</a>"));
    }

    private static string Html(string text) => System.Net.WebUtility.HtmlEncode(text);

    // Tickets are also created by background jobs, which have no request to take the portal's address from.
    private string? PortalBaseUrl()
    {
        var configured = configuration["Portal:PublicUrl"];
        if (string.IsNullOrWhiteSpace(configured)) return null;
        if (PortalAddress.From(configuration) is not { } address)
        {
            logger.LogWarning("Portal:PublicUrl is not an http or https address without credentials, so work items carry no portal link.");
            return null;
        }
        return address;
    }

    private string? PortalUrl(Guid findingId) =>
        PortalBaseUrl() is { } address ? $"{address}/findings?finding={findingId}" : null;

    private async Task CreateIncidentTicketAsync(OutboxMessage message, CancellationToken ct)
    {
        var notice = await IncidentService.ReadCurrentNoticeAsync(db, message, ct);
        var config = await ResolveConfigAsync(message.ProjectId!.Value, ct);
        if (config is not { Enabled: true } || config.Id != notice.ConfigId || config.UpdatedAt != notice.ConfigUpdatedAt)
            throw new InvalidOperationException("The Azure DevOps destination changed after incident approval.");

        var findings = await db.Findings
            .Include(f => f.Project)
            .Where(f => f.ProjectId == message.ProjectId && notice.FindingIds.Contains(f.Id))
            .ToListAsync(ct);
        if (findings.Any(f => !string.IsNullOrEmpty(f.WorkItemId)))
            throw new InvalidOperationException("A matching finding already received a ticket after incident approval.");

        var sla = findings.Count > 0 ? DescribeSla(await LoadSlasAsync(findings, ct)) : "";
        var title = $"[Tromba] Investigate {notice.Subject} ({notice.ProjectSlug})";
        var description = $"<p>Verify exposure to {System.Net.WebUtility.HtmlEncode(notice.Subject)} and review mitigations.</p>" +
            $"<p>{System.Net.WebUtility.HtmlEncode(notice.ProjectSlug)} · {System.Net.WebUtility.HtmlEncode(notice.Owner)} · {notice.Tier}</p>" +
            sla +
            "<ul>" + string.Concat(notice.Packages.Select(p => $"<li>{System.Net.WebUtility.HtmlEncode(p)}</li>")) + "</ul>";
        var (id, _) = await PostWorkItemAsync(config, title[..Math.Min(title.Length, 255)], description, "incident", $"tromba-incident-{message.Id:N}", ct);
        foreach (var finding in findings) finding.WorkItemId = id;
        message.PayloadJson = JsonSerializer.Serialize(notice with { WorkItemId = id });
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = "system:outbox", Action = "Incident.WorkItemCreated",
            EntityType = "Incident", EntityId = message.Id.ToString(), Timestamp = DateTimeOffset.UtcNow,
            DetailsJson = JsonSerializer.Serialize(new { message.ProjectId, notice.Subject, WorkItemId = id })
        });
    }

    private async Task<(string Id, string Url)> PostWorkItemAsync(ProjectAzureDevOpsIntegration config,
        string title, string description, string tag, string marker, CancellationToken ct,
        string? areaPathOverride = null, IReadOnlyList<string>? extraTags = null)
    {
        var pat = credentials.Read(config);
        using var client = httpClientFactory.CreateClient(HttpClientName);
        if (pat is not null)
        {
            var token = Convert.ToBase64String(Encoding.UTF8.GetBytes($":{pat}"));
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", token);
        }

        // Reconcile after a lost response or a crash between POST and SaveChanges. Fail closed
        // if the lookup fails. Only an internal GUID-based tag is interpolated into WIQL.
        var orgUrl = config.OrganizationUrl.TrimEnd('/');
        var projectSegment = Uri.EscapeDataString(config.AzureProject.Trim());
        var wit = $"{orgUrl}/{projectSegment}/_apis/wit";
        using var lookup = await client.PostAsJsonAsync($"{wit}/wiql?api-version=7.1", new
        {
            query = $"SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.Tags] CONTAINS '{marker}'"
        }, ct);
        lookup.EnsureSuccessStatusCode();
        using var results = await lookup.Content.ReadFromJsonAsync<JsonDocument>(ct);
        var matches = results!.RootElement.GetProperty("workItems");
        if (matches.GetArrayLength() > 0)
        {
            var existing = ReadId(matches.EnumerateArray().Single());
            return (existing, BuildWorkItemWebUrl(config, existing));
        }

        var allTags = new List<string> { "tromba", "security", tag, marker };
        if (extraTags is { Count: > 0 })
        {
            allTags.AddRange(extraTags);
        }

        var tagValue = string.Join(';', allTags.Distinct(StringComparer.OrdinalIgnoreCase));
        var ops = new List<object>
        {
            new { op = "add", path = "/fields/System.Title", value = title },
            new { op = "add", path = "/fields/System.Description", value = description },
            new { op = "add", path = "/fields/System.Tags", value = tagValue }
        };

        var effectiveAreaPath = !string.IsNullOrWhiteSpace(areaPathOverride) ? areaPathOverride.Trim() : config.AreaPath;
        if (!string.IsNullOrWhiteSpace(effectiveAreaPath))
        {
            ops.Add(new { op = "add", path = "/fields/System.AreaPath", value = effectiveAreaPath });
        }

        if (!string.IsNullOrWhiteSpace(config.IterationPath))
        {
            ops.Add(new { op = "add", path = "/fields/System.IterationPath", value = config.IterationPath });
        }

        var typeSegment = Uri.EscapeDataString(config.WorkItemType.Trim());
        var endpoint = $"{wit}/workitems/${typeSegment}?api-version=7.1";

        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(JsonSerializer.Serialize(ops), Encoding.UTF8, "application/json-patch+json")
        };

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();

        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = doc.RootElement;
        var workItemId = ReadId(root);
        return (workItemId, BuildWorkItemWebUrl(config, workItemId));
    }

    private static string ReadId(JsonElement item) =>
        item.GetProperty("id").TryGetInt32(out var id) && id > 0
            ? id.ToString(System.Globalization.CultureInfo.InvariantCulture)
            : throw new InvalidOperationException("Invalid Azure DevOps work item ID.");

    private async Task<ProjectAzureDevOpsIntegration?> ResolveConfigAsync(Guid projectId, CancellationToken ct)
    {
        var configs = await db.ProjectAzureDevOpsIntegrations
            .AsNoTracking()
            .Where(c => c.ProjectId == null || c.ProjectId == projectId)
            .ToListAsync(ct);

        return SelectConfig(configs, projectId);
    }

    // A project entry wins even when it is disabled.
    private static ProjectAzureDevOpsIntegration? SelectConfig(List<ProjectAzureDevOpsIntegration> configs, Guid projectId) =>
        configs.FirstOrDefault(c => c.ProjectId == projectId)
            ?? configs.FirstOrDefault(c => c.ProjectId == null);

    private static string BuildWorkItemWebUrl(ProjectAzureDevOpsIntegration config, string workItemId) =>
        BuildWorkItemWebBase(config.OrganizationUrl, config.AzureProject) + workItemId;

    private static string BuildWorkItemWebBase(string organizationUrl, string azureProject) =>
        $"{organizationUrl.TrimEnd('/')}/{Uri.EscapeDataString(azureProject.Trim())}/_workitems/edit/";
}

/// <summary><c>Detail</c> says why when there is no <c>Response</c>.</summary>
public sealed record SharedWorkItemResult(CreateSharedWorkItemResponse? Response, int StatusCode, string? Detail);

public sealed class WorkItemTriggerResult
{
    public CreateWorkItemResponse? Response { get; private init; }
    public string? NotFoundDetail { get; private init; }
    public string? NotConfiguredDetail { get; private init; }

    public static WorkItemTriggerResult Succeeded(CreateWorkItemResponse response) => new() { Response = response };
    public static WorkItemTriggerResult NotFound(string detail) => new() { NotFoundDetail = detail };
    public static WorkItemTriggerResult NotConfigured(string detail) => new() { NotConfiguredDetail = detail };
}

public sealed class AdvisoryWorkItemTriggerResult
{
    public CreateAdvisoryWorkItemResponse? Response { get; private init; }
    public string? NotFoundDetail { get; private init; }
    public string? NotConfiguredDetail { get; private init; }

    public static AdvisoryWorkItemTriggerResult Succeeded(CreateAdvisoryWorkItemResponse response) => new() { Response = response };
    public static AdvisoryWorkItemTriggerResult NotFound(string detail) => new() { NotFoundDetail = detail };
    public static AdvisoryWorkItemTriggerResult NotConfigured(string detail) => new() { NotConfiguredDetail = detail };
}
