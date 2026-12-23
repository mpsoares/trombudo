using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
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
        if (message.EventType is not (DomainEventTypes.NewCriticalFinding or DomainEventTypes.EpssSpike))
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
            || (config.AutoCreateOnKev && finding.IsKev)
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
            .GroupBy(r => r.Config!.Id)
            .Select(g => new WorkItemDestination(
                g.First().Config!.OrganizationUrl, g.First().Config!.AzureProject, g.First().Config!.WorkItemType,
                g.First().Config!.AreaPath, g.First().Config!.IterationPath,
                g.Select(r => r.Finding.ProjectName).Distinct().ToList(),
                g.Select(r => r.Finding.Id).ToList()))
            .OrderBy(d => d.AzureProject, StringComparer.Ordinal)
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
            .AppendLine($"<p><strong>Finding:</strong> {System.Net.WebUtility.HtmlEncode(finding.ExternalId)} ({finding.Type})</p>")
            .AppendLine($"<p><strong>Severity:</strong> {finding.Severity}{(finding.IsKev ? " (CISA KEV)" : "")}</p>")
            .AppendLine($"<p><strong>EPSS:</strong> {(finding.EpssScore is not null ? $"{finding.EpssScore.Value * 100m:F2}%" : "N/A")}</p>")
            .AppendLine($"<p><strong>Fixed Version:</strong> {System.Net.WebUtility.HtmlEncode(finding.FixedVersion ?? "None reported")}</p>")
            .Append(await DescribeSlaAsync(finding, ct))
            .Append(await DescribeComponentsAsync(finding.Id, ct))
            .Append(PortalLink(finding.Id))
            .ToString();

        var (workItemId, webUrl) = await PostWorkItemAsync(config, title, description,
            finding.Severity.ToString().ToLowerInvariant(), $"tromba-finding-{finding.Id:N}", ct);

        var now = DateTimeOffset.UtcNow;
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
            Timestamp = now
        });

        return new CreateWorkItemResponse(finding.Id, workItemId, webUrl, AlreadyExisted: false);
    }

    /// <summary>The deadline as the portal shows it now. It can move later, so the text says when it was read.</summary>
    private async Task<string> DescribeSlaAsync(Finding finding, CancellationToken ct)
    {
        var history = await SlaHistory.LoadAsync(db, ct, [finding.Id]);
        var sla = history.Evaluate(finding.Id, finding.ProjectId, finding.Project.CriticalityTier, finding.Severity, finding.IsKev,
            finding.Reachability, finding.Status, finding.FirstSeenAt, DateTimeOffset.UtcNow);
        var due = sla?.DueAt?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        var text = sla?.Status switch
        {
            SlaStatus.Paused => "SLA paused by a suppression when this ticket was created",
            SlaStatus.OnTrack or SlaStatus.AtRisk when due is not null => $"{due} (SLA when this ticket was created)",
            SlaStatus.Breached when due is not null => $"{due}, already overdue (SLA when this ticket was created)",
            _ => null
        };
        return text is null ? "" : $"<p><strong>Fix by:</strong> {text}</p>\n";
    }

    private async Task<string> DescribeComponentsAsync(Guid findingId, CancellationToken ct)
    {
        const int shown = 10;
        var components = await db.FindingComponents.AsNoTracking()
            .Where(c => c.FindingId == findingId && c.Component.Status == ComponentStatus.Active)
            .Select(c => new { c.Component.Path, c.Component.Name, c.IsDirect })
            .ToListAsync(ct);
        if (components.Count == 0) return "";

        var names = components
            .OrderByDescending(c => c.IsDirect).ThenBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .Take(shown)
            .Select(c => System.Net.WebUtility.HtmlEncode(c.Path.Length > 0 ? c.Path : c.Name) + (c.IsDirect ? " (direct)" : ""));
        var more = components.Count > shown ? $" and {components.Count - shown} more" : "";
        return $"<p><strong>Components:</strong> {string.Join(", ", names)}{more}</p>\n";
    }

    // Tickets are also created by background jobs, which have no request to take the portal's address from.
    private string PortalLink(Guid findingId)
    {
        var configured = configuration["Portal:PublicUrl"];
        if (string.IsNullOrWhiteSpace(configured)) return "";
        if (ObservabilityLinksOptions.SanitizeHttpUrl(configured) is not { } url)
        {
            logger.LogWarning("Portal:PublicUrl is not an http or https address without credentials, so work items carry no portal link.");
            return "";
        }
        var href = $"{new Uri(url).GetLeftPart(UriPartial.Path).TrimEnd('/')}/findings?finding={findingId}";
        return $"<p><a href=\"{System.Net.WebUtility.HtmlEncode(href)}\">Open this finding in Tromba Portal</a></p>\n";
    }

    private async Task CreateIncidentTicketAsync(OutboxMessage message, CancellationToken ct)
    {
        var notice = await IncidentService.ReadCurrentNoticeAsync(db, message, ct);
        var config = await ResolveConfigAsync(message.ProjectId!.Value, ct);
        if (config is not { Enabled: true } || config.Id != notice.ConfigId || config.UpdatedAt != notice.ConfigUpdatedAt)
            throw new InvalidOperationException("The Azure DevOps destination changed after incident approval.");

        var findings = await db.Findings.Where(f => f.ProjectId == message.ProjectId && notice.FindingIds.Contains(f.Id))
            .ToListAsync(ct);
        if (findings.Any(f => !string.IsNullOrEmpty(f.WorkItemId)))
            throw new InvalidOperationException("A matching finding already received a ticket after incident approval.");

        var title = $"[Tromba] Investigate {notice.Subject} ({notice.ProjectSlug})";
        var description = $"<p>Verify exposure to {System.Net.WebUtility.HtmlEncode(notice.Subject)} and review mitigations.</p>" +
            $"<p>{System.Net.WebUtility.HtmlEncode(notice.ProjectSlug)} · {System.Net.WebUtility.HtmlEncode(notice.Owner)} · {notice.Tier}</p>" +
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
        string title, string description, string tag, string marker, CancellationToken ct)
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

        var ops = new List<object>
        {
            new { op = "add", path = "/fields/System.Title", value = title },
            new { op = "add", path = "/fields/System.Description", value = description },
            new { op = "add", path = "/fields/System.Tags", value = $"tromba;security;{tag};{marker}" }
        };

        if (!string.IsNullOrWhiteSpace(config.AreaPath))
        {
            ops.Add(new { op = "add", path = "/fields/System.AreaPath", value = config.AreaPath });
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

public sealed class WorkItemTriggerResult
{
    public CreateWorkItemResponse? Response { get; private init; }
    public string? NotFoundDetail { get; private init; }
    public string? NotConfiguredDetail { get; private init; }

    public static WorkItemTriggerResult Succeeded(CreateWorkItemResponse response) => new() { Response = response };
    public static WorkItemTriggerResult NotFound(string detail) => new() { NotFoundDetail = detail };
    public static WorkItemTriggerResult NotConfigured(string detail) => new() { NotConfiguredDetail = detail };
}
