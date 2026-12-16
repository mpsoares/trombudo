using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

public sealed class TeamsWebhookConnector(
    TrombaDbContext db,
    IHttpClientFactory httpClientFactory)
    : IIntegrationEventHandler
{
    public const string HttpClientName = "TeamsWebhook";

    public async Task HandleAsync(OutboxMessage message, CancellationToken ct)
    {
        var config = await ResolveConfigAsync(message.ProjectId, ct);
        if (config is null || !config.Enabled || string.IsNullOrWhiteSpace(config.WebhookUrl))
        {
            return;
        }

        using var doc = JsonDocument.Parse(message.PayloadJson);
        var root = doc.RootElement;

        if (!ShouldNotify(config, message.EventType, root))
        {
            return;
        }

        var (title, summary, facts) = BuildCardContent(message.EventType, root);
        await PostCardAsync(config.WebhookUrl, title, summary, facts, ct);
    }

    public async Task SendTestAsync(string webhookUrl, string scopeLabel, CancellationToken ct)
    {
        var facts = new Dictionary<string, string>
        {
            ["Scope"] = scopeLabel,
            ["Timestamp"] = DateTimeOffset.UtcNow.ToString("u"),
            ["Status"] = "Connectivity verified"
        };

        await PostCardAsync(
            webhookUrl,
            "Tromba Portal — Teams Webhook Test",
            "This is a test notification from Tromba Portal.",
            facts,
            ct);
    }

    private async Task<ProjectTeamsIntegration?> ResolveConfigAsync(Guid? projectId, CancellationToken ct)
    {
        var configs = await db.ProjectTeamsIntegrations
            .AsNoTracking()
            .Where(c => c.ProjectId == null || (projectId != null && c.ProjectId == projectId.Value))
            .ToListAsync(ct);

        return configs.FirstOrDefault(c => c.ProjectId == projectId && projectId != null)
            ?? configs.FirstOrDefault(c => c.ProjectId == null);
    }

    private static bool ShouldNotify(ProjectTeamsIntegration config, string eventType, JsonElement root)
    {
        switch (eventType)
        {
            case DomainEventTypes.NewCriticalFinding:
            {
                var isKev = root.TryGetProperty("isKev", out var kevProp) && kevProp.ValueKind == JsonValueKind.True;
                var severity = ParseSeverity(root);
                return isKev || severity >= config.MinimumSeverity;
            }
            case DomainEventTypes.EpssSpike:
            {
                var newEpss = TryGetDecimal(root, "newEpss");
                return newEpss is not null && newEpss.Value >= config.EpssThreshold;
            }
            case DomainEventTypes.SuppressionRequested:
                return config.NotifyOnSuppressionRequested;
            case DomainEventTypes.SuppressionExpiringSoon:
                return config.NotifyOnSuppressionExpiringSoon;
            default:
                return false;
        }
    }

    private static (string Title, string Summary, Dictionary<string, string> Facts) BuildCardContent(
        string eventType,
        JsonElement root)
    {
        var project = GetString(root, "projectSlug") ?? "Global";
        var facts = new Dictionary<string, string> { ["Project"] = project };

        switch (eventType)
        {
            case DomainEventTypes.NewCriticalFinding:
            {
                var extId = GetString(root, "externalId") ?? "Unknown";
                var pkg = $"{GetString(root, "packageName")}@{GetString(root, "packageVersion")}";
                var sev = GetString(root, "severity") ?? "Critical";
                var isKev = root.TryGetProperty("isKev", out var k) && k.ValueKind == JsonValueKind.True;
                facts["Advisory"] = extId;
                facts["Package"] = pkg;
                facts["Severity"] = isKev ? $"{sev} (CISA KEV)" : sev;
                if (GetString(root, "fixedVersion") is { Length: > 0 } fix)
                {
                    facts["Fixed Version"] = fix;
                }
                return ($"[Tromba] New {sev} Finding: {extId}", $"New finding detected in {project} on {pkg}.", facts);
            }
            case DomainEventTypes.EpssSpike:
            {
                var extId = GetString(root, "externalId") ?? "Unknown";
                var newEpss = TryGetDecimal(root, "newEpss");
                var prevEpss = TryGetDecimal(root, "previousEpss");
                facts["Advisory"] = extId;
                facts["Package"] = $"{GetString(root, "packageName")}@{GetString(root, "packageVersion")}";
                facts["EPSS"] = $"{(prevEpss ?? 0m) * 100m:F1}% -> {(newEpss ?? 0m) * 100m:F1}%";
                return ($"[Tromba] EPSS Spike Detected: {extId}", $"Exploit probability spiked in {project}.", facts);
            }
            case DomainEventTypes.SuppressionRequested:
            {
                var target = GetString(root, "targetValue") ?? "Unknown";
                facts["Target"] = $"{GetString(root, "targetType")}: {target}";
                facts["Requested By"] = GetString(root, "requestedBy") ?? "unknown";
                facts["Reason"] = GetString(root, "reasonType") ?? "Unknown";
                return ($"[Tromba] Suppression Requested: {target}", $"A suppression request requires Auditor review.", facts);
            }
            case DomainEventTypes.SuppressionExpiringSoon:
            {
                var target = GetString(root, "targetValue") ?? "Unknown";
                facts["Target"] = $"{GetString(root, "targetType")}: {target}";
                facts["Expires At"] = GetString(root, "expiresAt") ?? "Soon";
                return ($"[Tromba] Suppression Expiring Soon: {target}", $"An approved suppression is approaching expiration.", facts);
            }
            default:
                return ($"[Tromba] Event: {eventType}", "Tromba Portal notification.", facts);
        }
    }

    private async Task PostCardAsync(
        string webhookUrl,
        string title,
        string summary,
        Dictionary<string, string> facts,
        CancellationToken ct)
    {
        var payload = new
        {
            type = "message",
            attachments = new[]
            {
                new
                {
                    contentType = "application/vnd.microsoft.card.adaptive",
                    content = new
                    {
                        type = "AdaptiveCard",
                        version = "1.4",
                        body = new object[]
                        {
                            new { type = "TextBlock", size = "Medium", weight = "Bolder", text = title },
                            new { type = "TextBlock", wrap = true, text = summary },
                            new
                            {
                                type = "FactSet",
                                facts = facts.Select(kvp => new { title = kvp.Key, value = kvp.Value }).ToArray()
                            }
                        }
                    }
                }
            }
        };

        var client = httpClientFactory.CreateClient(HttpClientName);
        using var response = await client.PostAsJsonAsync(webhookUrl, payload, ct);
        response.EnsureSuccessStatusCode();
    }

    private static FindingSeverity ParseSeverity(JsonElement root)
    {
        var raw = GetString(root, "severity");
        return Enum.TryParse<FindingSeverity>(raw, ignoreCase: true, out var parsed)
            ? parsed
            : FindingSeverity.Unknown;
    }

    private static string? GetString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;

    private static decimal? TryGetDecimal(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var prop)) return null;
        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetDecimal(out var d)) return d;
        if (prop.ValueKind == JsonValueKind.String && decimal.TryParse(prop.GetString(), System.Globalization.CultureInfo.InvariantCulture, out var s)) return s;
        return null;
    }
}
