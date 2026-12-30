using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

public sealed record IncidentRequest(string Query, string? PreviewId = null);
public sealed record IncidentPreview(string Query, string PreviewId, string[] Aliases, string[] Warnings,
    IncidentProject[] Projects, int TicketsToQueue, int AlertsToQueue);
public sealed record IncidentProject(Guid ProjectId, string ProjectSlug, string? OwnerTeam, ProjectCriticalityTier Tier,
    IncidentPackage[] Packages, string TicketStatus, string? IncidentTicket, string TeamsStatus,
    string? IncidentTicketUrl = null, string? Destination = null, string? BlockedReason = null);
public sealed record IncidentPackage(Guid PackageId, string Ecosystem, string Name, string Version,
    bool IsTransitive, IncidentFinding[] Findings);
public sealed record IncidentFinding(Guid Id, string ExternalId, FindingStatus Status, string? WorkItemId,
    string? WorkItemUrl = null);
public sealed record IncidentQueued(int TicketsQueued, int AlertsQueued);

internal sealed record IncidentNotice(string Subject, string ProjectSlug, string Owner, string Tier,
    string[] Packages, Guid[] PackageIds, Guid[] FindingIds, Guid ConfigId, DateTimeOffset ConfigUpdatedAt,
    string? WorkItemId = null,
    // BackgroundJobs.sql and IntegrationRouting read these three by name.
    [property: JsonPropertyName("destination")] string? Destination = null,
    [property: JsonPropertyName("routingRevision")] long? RoutingRevision = null,
    [property: JsonPropertyName("repositoryId")] long? RepositoryId = null,
    string? WorkItemUrl = null);
