using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

internal static class AuditLogEndpoints
{
    public static IEndpointRouteBuilder MapAuditLogEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/audit-logs", ListAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithName("GetAuditLogs")
            .WithTags("Governance")
            .Produces<GovernancePagedResponse<AuditLogResponse>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> ListAsync(
        TrombaDbContext db,
        ClaimsPrincipal user,
        string? actor = null,
        string? entityType = null,
        string? entityId = null,
        string? action = null,
        DateTimeOffset? from = null,
        DateTimeOffset? to = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        if (from is not null && to is not null && from.Value > to.Value)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["from"] = ["'from' timestamp must be earlier than or equal to 'to' timestamp."]
            });
        }

        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.AuditLogs.AsNoTracking();
        if (!user.CanDecideAppSec())
        {
            // Who may not open a case or its signals must not find them here either.
            query = query.Where(a => a.EntityType != nameof(CraCase) && a.EntityType != nameof(ExploitationSignal));
        }

        if (!string.IsNullOrWhiteSpace(actor))
        {
            var pattern = $"%{AuditLogger.EscapeLike(actor.Trim())}%";
            query = query.Where(a => EF.Functions.ILike(a.Actor, pattern, "\\"));
        }

        if (!string.IsNullOrWhiteSpace(entityType))
        {
            var pattern = AuditLogger.EscapeLike(entityType.Trim());
            query = query.Where(a => EF.Functions.ILike(a.EntityType, pattern, "\\"));
        }

        if (!string.IsNullOrWhiteSpace(entityId))
        {
            var trimmedId = entityId.Trim();
            query = query.Where(a => a.EntityId == trimmedId);
        }

        if (!string.IsNullOrWhiteSpace(action))
        {
            var pattern = $"%{AuditLogger.EscapeLike(action.Trim())}%";
            query = query.Where(a => EF.Functions.ILike(a.Action, pattern, "\\"));
        }

        if (from is not null)
        {
            query = query.Where(a => a.Timestamp >= from.Value);
        }

        if (to is not null)
        {
            query = query.Where(a => a.Timestamp <= to.Value);
        }

        var totalCount = await query.CountAsync(ct);

        var items = await query
            .OrderByDescending(a => a.Timestamp)
            .ThenByDescending(a => a.Id)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(a => new AuditLogResponse(
                a.Id,
                a.Actor,
                a.Action,
                a.EntityType,
                a.EntityId,
                a.DetailsJson,
                a.Timestamp))
            .ToListAsync(ct);

        return Results.Ok(new GovernancePagedResponse<AuditLogResponse>(items, totalCount, currentPage, currentPageSize));
    }
}
