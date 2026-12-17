using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class IncidentEndpoints
{
    internal static void MapIncidents(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/incidents").WithTags("Incidents");
        group.MapPost("/preview", Preview).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("PreviewIncident").Produces<IncidentPreview>().ProducesProblem(400).ProducesProblem(403);
        group.MapPost("/respond", Respond).RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("RespondToIncident").Produces<IncidentQueued>(202).ProducesProblem(400)
            .ProducesProblem(403).ProducesProblem(409);
    }

    private static async Task<IResult> Preview(IncidentRequest request, IncidentService service, CancellationToken ct)
    {
        var query = IncidentQuery.Parse(request.Query);
        if (query is null) return InvalidQuery();
        return Results.Ok((await service.PrepareAsync(query, ct)).Preview);
    }

    private static async Task<IResult> Respond(IncidentRequest request, ClaimsPrincipal user, IncidentService service,
        TrombaDbContext db, CancellationToken ct)
    {
        var query = IncidentQuery.Parse(request.Query);
        if (query is null) return InvalidQuery();
        var (preview, pending) = await service.PrepareAsync(query, ct);
        if (preview.PreviewId != request.PreviewId || pending.Count == 0) return Refresh();

        db.OutboxMessages.AddRange(pending);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown",
            Action = "Incident.ResponseQueued", EntityType = "Incident", EntityId = preview.PreviewId,
            DetailsJson = JsonSerializer.Serialize(new { preview.Query, preview.TicketsToQueue, preview.AlertsToQueue,
                Projects = pending.Select(m => m.ProjectId).Distinct() }), Timestamp = DateTimeOffset.UtcNow
        });
        try
        {
            // The unique outbox keys and this audit record are committed together.
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException e) when (e.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Refresh();
        }
        return Results.Accepted(value: new IncidentQueued(preview.TicketsToQueue, preview.AlertsToQueue));
    }

    private static IResult InvalidQuery() => Results.Problem(statusCode: 400,
        title: "Enter a CVE, GHSA or package with a version or range, such as lodash@<4.17.21.");
    private static IResult Refresh() => Results.Problem(statusCode: 409,
        title: "The impact changed or no new actions are available. Refresh and review the current results.");
}
