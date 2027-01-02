using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Contracts;

/// <param name="Vendor">Part of the vendor name.</param>
/// <param name="IncludeReleases">Also lists affected releases. Only for those who may see compliance records.</param>
public sealed record IncidentRequest(string Query, string? PreviewId = null, ProjectOrigin? Origin = null, string? Vendor = null, bool IncludeReleases = false);
/// <param name="Format">csv, json or openvex.</param>
public sealed record IncidentExportRequest(string Query, string Format, ProjectOrigin? Origin = null, string? Vendor = null);
public sealed record IncidentExport(DateTimeOffset GeneratedAt, string Query, ProjectOrigin? Origin, string? Vendor,
    string[] Aliases, string[] Warnings, IncidentProject[] Projects);
public sealed record IncidentPreview(string Query, string PreviewId, string[] Aliases, string[] Warnings,
    IncidentProject[] Projects, int TicketsToQueue, int AlertsToQueue,
    IncidentRelease[]? AffectedReleases = null);
/// <param name="IsDevOnly">True when the package only builds or tests the product. Null when that is not known.</param>
public sealed record IncidentRelease(Guid ReleaseId, string ProductName, string ReleaseVersion, bool IsWithdrawn, string ProjectSlug,
    string Ecosystem, string PackageName, string PackageVersion, bool? IsDevOnly);
public sealed record IncidentProject(Guid ProjectId, string ProjectSlug, string? OwnerTeam, ProjectCriticalityTier Tier,
    IncidentPackage[] Packages, string TicketStatus, string? IncidentTicket, string TeamsStatus,
    string? IncidentTicketUrl = null, string? Destination = null, string? BlockedReason = null,
    ProjectOrigin Origin = ProjectOrigin.FirstParty, string? VendorName = null, string? VendorContactEmail = null, string? VendorProductVersion = null);
public sealed record IncidentPackage(Guid PackageId, string Ecosystem, string Name, string Version,
    bool IsTransitive, IncidentFinding[] Findings);
public sealed record IncidentFinding(Guid Id, string ExternalId, FindingStatus Status, string? WorkItemId,
    string? WorkItemUrl = null, ReachabilityStatus? Reachability = null, string? VexStatus = null, string? VexJustification = null);
public sealed record IncidentQueued(int TicketsQueued, int AlertsQueued);

internal sealed record IncidentNotice(string Subject, string ProjectSlug, string Owner, string Tier,
    string[] Packages, Guid[] PackageIds, Guid[] FindingIds, Guid ConfigId, DateTimeOffset ConfigUpdatedAt,
    string? WorkItemId = null,
    // BackgroundJobs.sql and IntegrationRouting read these three by name.
    [property: JsonPropertyName("destination")] string? Destination = null,
    [property: JsonPropertyName("routingRevision")] long? RoutingRevision = null,
    [property: JsonPropertyName("repositoryId")] long? RepositoryId = null,
    string? WorkItemUrl = null);
