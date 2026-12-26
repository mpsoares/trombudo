using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

internal static class LicensePolicyEndpoints
{
    private const string EntityType = "LicensePolicy";

    public static IEndpointRouteBuilder MapLicensePolicyEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/license-policies", ListAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicensePolicies")
            .WithTags("Governance")
            .Produces<GovernancePagedResponse<LicensePolicyResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/license-policies/{id:guid}", GetByIdAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicensePolicyById")
            .WithTags("Governance")
            .Produces<LicensePolicyResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/license-policies/simulate", LicensePolicySimulationEndpoint.SimulateAsync)
            .RequireAuthorization(AuthPolicies.RequireAuditor)
            .WithName("SimulateLicensePolicy")
            .WithTags("Governance")
            .Produces<LicensePolicySimulation>()
            .ProducesValidationProblem()
            .ProducesProblem(401)
            .ProducesProblem(403)
            .ProducesProblem(409);

        endpoints.MapPost("/api/v1/license-policies", CreateAsync)
            .RequireAuthorization(AuthPolicies.RequireAuditor)
            .WithName("CreateLicensePolicy")
            .WithTags("Governance")
            .Produces<LicensePolicyResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPut("/api/v1/license-policies/{id:guid}", UpdateAsync)
            .RequireAuthorization(AuthPolicies.RequireAuditor)
            .WithName("UpdateLicensePolicy")
            .WithTags("Governance")
            .Produces<LicensePolicyResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapDelete("/api/v1/license-policies/{id:guid}", DeleteAsync)
            .RequireAuthorization(AuthPolicies.RequireAuditor)
            .WithName("DeleteLicensePolicy")
            .WithTags("Governance")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> ListAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        bool? globalOnly = null,
        LicenseDecision? decision = null,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var currentPage = Math.Max(1, page ?? 1);
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);

        var query = db.LicensePolicies.AsNoTracking();

        if (globalOnly == true)
        {
            query = query.Where(p => p.ProjectId == null);
        }
        else if (projectId is not null)
        {
            query = query.Where(p => p.ProjectId == projectId.Value);
        }

        if (decision is not null)
        {
            query = query.Where(p => p.Decision == decision.Value);
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{AuditLogger.EscapeLike(search.Trim())}%";
            query = query.Where(p => EF.Functions.ILike(p.SpdxId, pattern, "\\"));
        }

        var totalCount = await query.CountAsync(ct);

        var items = await query
            .OrderBy(p => p.ProjectId.HasValue)
            .ThenBy(p => p.SpdxId)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(p => new LicensePolicyResponse(
                p.Id,
                p.SpdxId,
                p.ProjectId,
                p.Project != null ? p.Project.Slug : null,
                p.Decision,
                p.UpdatedBy,
                p.UpdatedAt))
            .ToListAsync(ct);

        return Results.Ok(new GovernancePagedResponse<LicensePolicyResponse>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetByIdAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var item = await db.LicensePolicies
            .AsNoTracking()
            .Where(p => p.Id == id)
            .Select(p => new LicensePolicyResponse(
                p.Id,
                p.SpdxId,
                p.ProjectId,
                p.Project != null ? p.Project.Slug : null,
                p.Decision,
                p.UpdatedBy,
                p.UpdatedAt))
            .FirstOrDefaultAsync(ct);

        return item is null
            ? NotFound(id)
            : Results.Ok(item);
    }

    private const string DecisionError = "Decision must be Approved, ReviewRequired or Denied.";

    // Approved is the enum's default, so a request without a decision must not pass as one.
    private static bool IsDecision(LicenseDecision? decision) => decision is { } value && Enum.IsDefined(value);

    private static async Task<IResult> CreateAsync(
        CreateLicensePolicyRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.SpdxId))
        {
            errors[nameof(request.SpdxId)] = ["SpdxId is required."];
        }
        else if (request.SpdxId.Trim().Length > 100)
        {
            errors[nameof(request.SpdxId)] = ["SpdxId must be 100 characters or fewer."];
        }

        if (!IsDecision(request.Decision))
        {
            errors[nameof(request.Decision)] = [DecisionError];
        }

        string? projectSlug = null;
        if (request.ProjectId is not null)
        {
            var project = await db.Projects
                .AsNoTracking()
                .Where(p => p.Id == request.ProjectId.Value)
                .Select(p => new { p.Id, p.Slug })
                .FirstOrDefaultAsync(ct);

            if (project is null)
            {
                errors[nameof(request.ProjectId)] = [$"Project '{request.ProjectId}' does not exist."];
            }
            else
            {
                projectSlug = project.Slug;
            }
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var spdxId = request.SpdxId.Trim();
        var duplicateExists = await db.LicensePolicies
            .AsNoTracking()
            .AnyAsync(p => p.ProjectId == request.ProjectId && p.SpdxId == spdxId, ct);

        if (duplicateExists)
        {
            return Results.Problem(
                title: "Duplicate license policy",
                detail: $"A license policy for '{spdxId}' already exists for this scope.",
                statusCode: StatusCodes.Status409Conflict);
        }

        var now = DateTimeOffset.UtcNow;
        var actor = AuditLogger.GetActor(user);

        var entity = new LicensePolicy
        {
            Id = Guid.NewGuid(),
            SpdxId = spdxId,
            ProjectId = request.ProjectId,
            Decision = request.Decision!.Value,
            UpdatedBy = actor,
            UpdatedAt = now
        };

        db.LicensePolicies.Add(entity);
        AuditLogger.AddEntry(
            db,
            user,
            action: "LicensePolicy.Created",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.SpdxId,
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.Decision
            },
            timestamp: now);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(
                title: "Duplicate license policy",
                detail: $"A license policy for '{spdxId}' already exists for this scope.",
                statusCode: StatusCodes.Status409Conflict);
        }

        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        var response = new LicensePolicyResponse(
            entity.Id,
            entity.SpdxId,
            entity.ProjectId,
            projectSlug,
            entity.Decision,
            entity.UpdatedBy,
            entity.UpdatedAt);

        return Results.Created($"/api/v1/license-policies/{entity.Id}", response);
    }

    private static async Task<IResult> UpdateAsync(
        Guid id,
        UpdateLicensePolicyRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        if (!IsDecision(request.Decision))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { [nameof(request.Decision)] = [DecisionError] });
        }

        var entity = await db.LicensePolicies
            .Include(p => p.Project)
            .FirstOrDefaultAsync(p => p.Id == id, ct);

        if (entity is null)
        {
            return NotFound(id);
        }

        var previousDecision = entity.Decision;
        var now = DateTimeOffset.UtcNow;

        entity.Decision = request.Decision!.Value;
        entity.UpdatedBy = AuditLogger.GetActor(user);
        entity.UpdatedAt = now;

        AuditLogger.AddEntry(
            db,
            user,
            action: "LicensePolicy.Updated",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.SpdxId,
                entity.ProjectId,
                ProjectSlug = entity.Project?.Slug,
                PreviousDecision = previousDecision,
                NewDecision = entity.Decision
            },
            timestamp: now);

        await db.SaveChangesAsync(ct);
        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        return Results.Ok(new LicensePolicyResponse(
            entity.Id,
            entity.SpdxId,
            entity.ProjectId,
            entity.Project?.Slug,
            entity.Decision,
            entity.UpdatedBy,
            entity.UpdatedAt));
    }

    private static async Task<IResult> DeleteAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var entity = await db.LicensePolicies
            .Include(p => p.Project)
            .FirstOrDefaultAsync(p => p.Id == id, ct);

        if (entity is null)
        {
            return NotFound(id);
        }

        var now = DateTimeOffset.UtcNow;
        db.LicensePolicies.Remove(entity);

        AuditLogger.AddEntry(
            db,
            user,
            action: "LicensePolicy.Deleted",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.SpdxId,
                entity.ProjectId,
                ProjectSlug = entity.Project?.Slug,
                entity.Decision
            },
            timestamp: now);

        await db.SaveChangesAsync(ct);
        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        return Results.NoContent();
    }

    private static IResult NotFound(Guid id) =>
        Results.Problem(
            title: "License policy not found",
            detail: $"License policy '{id}' was not found.",
            statusCode: StatusCodes.Status404NotFound);
}
