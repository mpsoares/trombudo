using Microsoft.AspNetCore.Mvc;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>The triage inbox filters, shared by the list and its CSV export so both select the same findings.</summary>
internal sealed class TriageFilter
{
    [FromQuery(Name = "status")] public FindingStatus? Status { get; init; }
    [FromQuery(Name = "severity")] public FindingSeverity? Severity { get; init; }
    [FromQuery(Name = "type")] public FindingType? Type { get; init; }
    [FromQuery(Name = "isKev")] public bool? IsKev { get; init; }
    [FromQuery(Name = "minEpss")] public decimal? MinEpss { get; init; }
    [FromQuery(Name = "fixableOnly")] public bool? FixableOnly { get; init; }
    [FromQuery(Name = "hasWorkItem")] public bool? HasWorkItem { get; init; }
    [FromQuery(Name = "overdueSlaOnly")] public bool? OverdueSlaOnly { get; init; }
    [FromQuery(Name = "groupId")] public Guid? GroupId { get; init; }
    [FromQuery(Name = "team")] public string? Team { get; init; }
    [FromQuery(Name = "tier")] public ProjectCriticalityTier? Tier { get; init; }
    [FromQuery(Name = "origin")] public string? Origin { get; init; }
    [FromQuery(Name = "vendor")] public string? Vendor { get; init; }
    [FromQuery(Name = "projectId")] public Guid? ProjectId { get; init; }
    [FromQuery(Name = "search")] public string? Search { get; init; }
    [FromQuery(Name = "reachability")] public string? Reachability { get; init; }
    [FromQuery(Name = "scope")] public string? Scope { get; init; }
    [FromQuery(Name = "unconfirmed")] public bool? Unconfirmed { get; init; }
    [FromQuery(Name = "componentId")] public string? ComponentId { get; init; }
    [FromQuery(Name = "solution")] public string? Solution { get; init; }
    [FromQuery(Name = "nonProduction")] public string? NonProduction { get; init; }
}
