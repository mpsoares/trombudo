using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class AzureDevOpsConnector(
    TrombaDbContext db,
    IHttpClientFactory httpClientFactory)
    : IIntegrationEventHandler
{
    public const string HttpClientName = "AzureDevOps";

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
            return;
        }

        var finding = await db.Findings
            .Include(f => f.Project)
            .Include(f => f.Package)
            .FirstOrDefaultAsync(f => f.Id == findingId, ct);

        if (finding is null || !string.IsNullOrWhiteSpace(finding.WorkItemId))
        {
            return;
        }

        var config = await ResolveConfigAsync(finding.ProjectId, ct);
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
        return WorkItemTriggerResult.Succeeded(response);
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
            .ToString();

        var (workItemId, webUrl) = await PostWorkItemAsync(config, title, description,
            finding.Severity.ToString().ToLowerInvariant(), ct);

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

        await db.SaveChangesAsync(ct);

        return new CreateWorkItemResponse(finding.Id, workItemId, webUrl, AlreadyExisted: false);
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
        var (id, _) = await PostWorkItemAsync(config, title[..Math.Min(title.Length, 255)], description, "incident", ct);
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
        string title, string description, string tag, CancellationToken ct)
    {
        var ops = new List<object>
        {
            new { op = "add", path = "/fields/System.Title", value = title },
            new { op = "add", path = "/fields/System.Description", value = description },
            new { op = "add", path = "/fields/System.Tags", value = $"tromba;security;{tag}" }
        };

        if (!string.IsNullOrWhiteSpace(config.AreaPath))
        {
            ops.Add(new { op = "add", path = "/fields/System.AreaPath", value = config.AreaPath });
        }

        if (!string.IsNullOrWhiteSpace(config.IterationPath))
        {
            ops.Add(new { op = "add", path = "/fields/System.IterationPath", value = config.IterationPath });
        }

        var orgUrl = config.OrganizationUrl.TrimEnd('/');
        var projectSegment = Uri.EscapeDataString(config.AzureProject.Trim());
        var typeSegment = Uri.EscapeDataString(config.WorkItemType.Trim());
        var endpoint = $"{orgUrl}/{projectSegment}/_apis/wit/workitems/${typeSegment}?api-version=7.1";

        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(JsonSerializer.Serialize(ops), Encoding.UTF8, "application/json-patch+json")
        };

        if (!string.IsNullOrWhiteSpace(config.PersonalAccessToken))
        {
            var token = Convert.ToBase64String(Encoding.ASCII.GetBytes($":{config.PersonalAccessToken}"));
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", token);
        }

        var client = httpClientFactory.CreateClient(HttpClientName);
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();

        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = doc.RootElement;
        var workItemId = root.TryGetProperty("id", out var idProp)
            ? idProp.ToString()
            : throw new InvalidOperationException("Azure DevOps response did not contain a work item 'id'.");

        string? webUrl = null;
        if (root.TryGetProperty("_links", out var links)
            && links.TryGetProperty("html", out var html)
            && html.TryGetProperty("href", out var href))
        {
            webUrl = href.GetString();
        }
        webUrl ??= BuildWorkItemWebUrl(config, workItemId);

        return (workItemId, webUrl);
    }

    private async Task<ProjectAzureDevOpsIntegration?> ResolveConfigAsync(Guid projectId, CancellationToken ct)
    {
        var configs = await db.ProjectAzureDevOpsIntegrations
            .AsNoTracking()
            .Where(c => c.ProjectId == null || c.ProjectId == projectId)
            .ToListAsync(ct);

        return configs.FirstOrDefault(c => c.ProjectId == projectId)
            ?? configs.FirstOrDefault(c => c.ProjectId == null);
    }

    private static string BuildWorkItemWebUrl(ProjectAzureDevOpsIntegration config, string workItemId) =>
        $"{config.OrganizationUrl.TrimEnd('/')}/{Uri.EscapeDataString(config.AzureProject.Trim())}/_workitems/edit/{workItemId}";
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
