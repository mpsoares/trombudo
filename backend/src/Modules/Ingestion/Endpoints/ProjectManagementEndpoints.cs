using TrombaPortal.Infrastructure.Governance;
using System.Net.Mail;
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
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class ProjectManagementEndpoints
{
    public static IEndpointRouteBuilder MapProjectManagementEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // Project Groups
        endpoints.MapGet("/api/v1/project-groups", GetGroupsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectGroups")
            .WithTags("Projects")
            .Produces<IReadOnlyList<ProjectGroupResponse>>(StatusCodes.Status200OK);

        endpoints.MapPost("/api/v1/project-groups", CreateGroupAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("CreateProjectGroup")
            .WithTags("Projects")
            .Produces<ProjectGroupResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPut("/api/v1/project-groups/{id:guid}", UpdateGroupAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdateProjectGroup")
            .WithTags("Projects")
            .Produces<ProjectGroupResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapDelete("/api/v1/project-groups/{id:guid}", DeleteGroupAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("DeleteProjectGroup")
            .WithTags("Projects")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        // Project CRUD & Archive
        endpoints.MapPost("/api/v1/projects", CreateProjectAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("CreateProject")
            .WithTags("Projects")
            .Produces<ProjectDetailResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPut("/api/v1/projects/{id:guid}", UpdateProjectAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdateProject")
            .WithTags("Projects")
            .Produces<ProjectDetailResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/projects/{id:guid}/archive", ArchiveProjectAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("ArchiveProject")
            .WithTags("Projects")
            .Produces<ProjectDetailResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapDelete("/api/v1/projects/{id:guid}", DeleteProjectAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("DeleteProject")
            .WithTags("Projects")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        return endpoints;
    }

    private static async Task<IResult> GetGroupsAsync(TrombaDbContext db, CancellationToken ct = default)
    {
        var items = await db.ProjectGroups
            .AsNoTracking()
            .OrderBy(g => g.Name)
            .Select(g => new ProjectGroupResponse(
                g.Id,
                g.Slug,
                g.Name,
                g.Description,
                g.Projects.Count(p => !p.IsArchived),
                g.CreatedAt))
            .ToListAsync(ct);

        return Results.Ok(items);
    }

    private static async Task<IResult> CreateGroupAsync(
        CreateProjectGroupRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.Slug) || request.Slug.Trim().Length > 150)
        {
            errors[nameof(request.Slug)] = ["Slug is required and must be 150 characters or fewer."];
        }
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 200)
        {
            errors[nameof(request.Name)] = ["Name is required and must be 200 characters or fewer."];
        }
        if (request.Description is not null && request.Description.Trim().Length > 1000)
        {
            errors[nameof(request.Description)] = ["Description must be 1000 characters or fewer."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var slug = request.Slug.Trim().ToLowerInvariant();
        if (await db.ProjectGroups.AsNoTracking().AnyAsync(g => g.Slug == slug, ct))
        {
            return Results.Problem(title: "Duplicate project group", detail: $"Group '{slug}' already exists.", statusCode: StatusCodes.Status409Conflict);
        }

        var now = DateTimeOffset.UtcNow;
        var entity = new ProjectGroup
        {
            Id = Guid.NewGuid(),
            Slug = slug,
            Name = request.Name.Trim(),
            Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim(),
            CreatedAt = now
        };

        db.ProjectGroups.Add(entity);
        AddAudit(db, user, "ProjectGroup.Created", "ProjectGroup", entity.Id, new { entity.Slug, entity.Name }, now);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(title: "Duplicate project group", detail: $"Group '{slug}' already exists.", statusCode: StatusCodes.Status409Conflict);
        }

        return Results.Created($"/api/v1/project-groups/{entity.Id}", new ProjectGroupResponse(
            entity.Id, entity.Slug, entity.Name, entity.Description, 0, entity.CreatedAt));
    }

    private static void CheckLength(Dictionary<string, string[]> errors, string field, string? value, int max)
    {
        if (value?.Trim().Length > max)
        {
            errors[field] = [$"{field} must be {max} characters or fewer."];
        }
    }

    private static async Task<IResult> UpdateGroupAsync(
        Guid id,
        UpdateProjectGroupRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ProjectGroups.Include(g => g.Projects).FirstOrDefaultAsync(g => g.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Project group not found", detail: $"Group '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 200)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(request.Name)] = ["Name is required and must be 200 characters or fewer."]
            });
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        CheckLength(errors, nameof(request.Description), request.Description, 1000);
        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var now = DateTimeOffset.UtcNow;
        entity.Name = request.Name.Trim();
        entity.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        AddAudit(db, user, "ProjectGroup.Updated", "ProjectGroup", entity.Id, new { entity.Slug, entity.Name, entity.Description }, now);
        await db.SaveChangesAsync(ct);

        return Results.Ok(new ProjectGroupResponse(
            entity.Id, entity.Slug, entity.Name, entity.Description, entity.Projects.Count(p => !p.IsArchived), entity.CreatedAt));
    }

    private static async Task<IResult> DeleteGroupAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ProjectGroups.FirstOrDefaultAsync(g => g.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Project group not found", detail: $"Group '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var now = DateTimeOffset.UtcNow;
        db.ProjectGroups.Remove(entity);
        AddAudit(db, user, "ProjectGroup.Deleted", "ProjectGroup", entity.Id, new { entity.Slug, entity.Name }, now);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> CreateProjectAsync(
        CreateProjectRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.Slug) || request.Slug.Trim().Length > 150)
        {
            errors[nameof(request.Slug)] = ["Slug is required and must be 150 characters or fewer."];
        }
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 200)
        {
            errors[nameof(request.Name)] = ["Name is required and must be 200 characters or fewer."];
        }
        if (string.IsNullOrWhiteSpace(request.DefaultBranch) || request.DefaultBranch.Trim().Length > 200)
        {
            errors[nameof(request.DefaultBranch)] = ["DefaultBranch is required and must be 200 characters or fewer."];
        }
        CheckLength(errors, nameof(request.RepositoryUrl), request.RepositoryUrl, 500);
        CheckLength(errors, nameof(request.OwnerTeam), request.OwnerTeam, 150);
        CheckLength(errors, nameof(request.OwnerEmail), request.OwnerEmail, 200);
        CheckVendor(errors, request.Origin, request.VendorName, request.VendorContactEmail, request.VendorProductVersion);
        if (!Enum.IsDefined(request.CriticalityTier)) errors[nameof(request.CriticalityTier)] = ["Choose a criticality tier."];
        if (ProtectedBranches.Validate(request.ProtectedBranches) is { } protectedBranchesError)
        {
            errors[nameof(request.ProtectedBranches)] = [protectedBranchesError];
        }

        string? groupName = null;
        if (request.GroupId is not null)
        {
            var group = await db.ProjectGroups.AsNoTracking()
                .Where(g => g.Id == request.GroupId.Value)
                .Select(g => new { g.Id, g.Name })
                .FirstOrDefaultAsync(ct);
            if (group is null)
            {
                errors[nameof(request.GroupId)] = [$"Project group '{request.GroupId}' does not exist."];
            }
            else
            {
                groupName = group.Name;
            }
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var slug = request.Slug.Trim().ToLowerInvariant();
        if (await db.Projects.AsNoTracking().AnyAsync(p => p.Slug == slug, ct))
        {
            return Results.Problem(title: "Duplicate project", detail: $"Project '{slug}' already exists.", statusCode: StatusCodes.Status409Conflict);
        }

        var tags = NormalizeTags(request.Tags);
        var now = DateTimeOffset.UtcNow;

        var entity = new Project
        {
            Id = Guid.NewGuid(),
            Slug = slug,
            Name = request.Name.Trim(),
            DefaultBranch = request.DefaultBranch.Trim(),
            ProtectedBranches = ProtectedBranches.Normalize(request.DefaultBranch, request.ProtectedBranches),
            RepositoryUrl = string.IsNullOrWhiteSpace(request.RepositoryUrl) ? null : request.RepositoryUrl.Trim(),
            GroupId = request.GroupId,
            OwnerTeam = string.IsNullOrWhiteSpace(request.OwnerTeam) ? null : request.OwnerTeam.Trim(),
            OwnerEmail = string.IsNullOrWhiteSpace(request.OwnerEmail) ? null : request.OwnerEmail.Trim(),
            CriticalityTier = request.CriticalityTier,
            TagsJson = JsonSerializer.Serialize(tags),
            CreatedAt = now
        };
        SetVendor(entity, request.Origin, request.VendorName, request.VendorContactEmail, request.VendorProductVersion);

        db.Projects.Add(entity);
        AddAudit(db, user, "Project.Created", "Project", entity.Id, new
        {
            entity.Slug,
            entity.Name,
            entity.DefaultBranch,
            entity.ProtectedBranches,
            entity.GroupId,
            entity.OwnerTeam,
            entity.CriticalityTier,
            Tags = tags,
            Origin = entity.Origin.ToString(),
            entity.VendorName
        }, now);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(title: "Duplicate project", detail: $"Project '{slug}' already exists.", statusCode: StatusCodes.Status409Conflict);
        }

        return Results.Created($"/api/v1/projects/{entity.Id}", new ProjectDetailResponse(
            Id: entity.Id,
            Slug: entity.Slug,
            Name: entity.Name,
            DefaultBranch: entity.DefaultBranch,
            RepositoryUrl: entity.RepositoryUrl,
            GroupId: entity.GroupId,
            GroupName: groupName,
            OwnerTeam: entity.OwnerTeam,
            OwnerEmail: entity.OwnerEmail,
            CriticalityTier: entity.CriticalityTier,
            Tags: tags,
            IsArchived: false,
            ArchivedAt: null,
            LastScanAt: null,
            CreatedAt: entity.CreatedAt,
            DependencyCount: 0,
            OpenFindings: FindingSeverityCounts.Empty,
            LatestScan: null,
            LicenseBreakdown: [],
            ProtectedBranches: entity.EffectiveProtectedBranches(),
            Origin: entity.Origin,
            VendorName: entity.VendorName,
            VendorContactEmail: entity.VendorContactEmail,
            VendorProductVersion: entity.VendorProductVersion));
    }

    private static async Task<IResult> UpdateProjectAsync(
        Guid id,
        UpdateProjectRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.Projects.FirstOrDefaultAsync(p => p.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Project not found", detail: $"Project '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 200)
        {
            errors[nameof(request.Name)] = ["Name is required and must be 200 characters or fewer."];
        }
        if (string.IsNullOrWhiteSpace(request.DefaultBranch) || request.DefaultBranch.Trim().Length > 200)
        {
            errors[nameof(request.DefaultBranch)] = ["DefaultBranch is required and must be 200 characters or fewer."];
        }
        CheckLength(errors, nameof(request.RepositoryUrl), request.RepositoryUrl, 500);
        CheckLength(errors, nameof(request.OwnerTeam), request.OwnerTeam, 150);
        CheckLength(errors, nameof(request.OwnerEmail), request.OwnerEmail, 200);
        CheckVendor(errors, request.Origin, request.VendorName, request.VendorContactEmail, request.VendorProductVersion);
        if (request.Origin is null && (request.VendorName ?? request.VendorContactEmail ?? request.VendorProductVersion) is not null)
        {
            errors[nameof(request.Origin)] = ["Send the origin together with the vendor data."];
        }
        if (!Enum.IsDefined(request.CriticalityTier)) errors[nameof(request.CriticalityTier)] = ["Choose a criticality tier."];
        if (ProtectedBranches.Validate(request.ProtectedBranches) is { } protectedBranchesError)
        {
            errors[nameof(request.ProtectedBranches)] = [protectedBranchesError];
        }
        if (request.GroupId is not null && !await db.ProjectGroups.AsNoTracking().AnyAsync(g => g.Id == request.GroupId.Value, ct))
        {
            errors[nameof(request.GroupId)] = [$"Project group '{request.GroupId}' does not exist."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var tags = NormalizeTags(request.Tags);
        var now = DateTimeOffset.UtcNow;
        if (entity.Origin == ProjectOrigin.ThirdParty && request.Origin == ProjectOrigin.FirstParty && await db.ApiKeys.AnyAsync(k =>
                k.ProjectId == id && k.Scope == ApiKeyScope.VendorIngest && k.RevokedAt == null && (k.ExpiresAt == null || k.ExpiresAt > now), ct))
        {
            return Results.Problem(title: "A vendor can still send SBOMs", statusCode: StatusCodes.Status409Conflict,
                detail: "This project has active VendorIngest keys. Revoke them before you make it a first-party project.");
        }

        if (request.Origin is { } origin) SetVendor(entity, origin, request.VendorName, request.VendorContactEmail, request.VendorProductVersion);
        entity.Name = request.Name.Trim();
        entity.DefaultBranch = request.DefaultBranch.Trim();
        // Not sent keeps the current list; the default branch is always part of it.
        entity.ProtectedBranches = ProtectedBranches.Normalize(entity.DefaultBranch, request.ProtectedBranches ?? entity.ProtectedBranches);
        entity.RepositoryUrl = string.IsNullOrWhiteSpace(request.RepositoryUrl) ? null : request.RepositoryUrl.Trim();
        entity.GroupId = request.GroupId;
        entity.OwnerTeam = string.IsNullOrWhiteSpace(request.OwnerTeam) ? null : request.OwnerTeam.Trim();
        entity.OwnerEmail = string.IsNullOrWhiteSpace(request.OwnerEmail) ? null : request.OwnerEmail.Trim();
        var tierChanged = entity.CriticalityTier != request.CriticalityTier;
        entity.CriticalityTier = request.CriticalityTier;
        entity.TagsJson = JsonSerializer.Serialize(tags);

        var oldSlaIncludes = entity.SlaIncludesNonProduction;
        var slaSettingChanged = request.SlaIncludesNonProduction.HasValue
            && request.SlaIncludesNonProduction.Value != oldSlaIncludes;
        var affectedOpenFindings = 0;

        if (slaSettingChanged)
        {
            entity.SlaIncludesNonProduction = request.SlaIncludesNonProduction!.Value;
            var openNonProd = await db.Findings
                .Where(f => f.ProjectId == id && f.Status != FindingStatus.Resolved && f.IsNonProduction)
                .ToListAsync(ct);
            affectedOpenFindings = openNonProd.Count;

            if (entity.SlaIncludesNonProduction)
            {
                // Excluded → counted: start a fresh SLA clock at the change (§3.5.3, §3.5.4).
                foreach (var finding in openNonProd)
                {
                    finding.SlaCountedSince = now;
                }
            }
        }

        AddAudit(db, user, "Project.Updated", "Project", entity.Id, new
        {
            entity.Slug,
            entity.Name,
            entity.DefaultBranch,
            entity.ProtectedBranches,
            entity.GroupId,
            entity.OwnerTeam,
            entity.OwnerEmail,
            entity.CriticalityTier,
            Tags = tags,
            Origin = entity.Origin.ToString(),
            entity.VendorName,
            SlaIncludesNonProduction = slaSettingChanged
                ? new { From = oldSlaIncludes, To = entity.SlaIncludesNonProduction }
                : null,
            AffectedOpenFindings = slaSettingChanged ? (int?)affectedOpenFindings : null
        }, now);

        await SlaRecorder.SaveAsync(db, now, ct, refresh: tierChanged || slaSettingChanged, projectId: id);

        return await IngestionReadEndpoints.GetProjectDetailResultAsync(id, db, ct);
    }

    private static void CheckVendor(Dictionary<string, string[]> errors, ProjectOrigin? origin, string? name, string? email, string? version)
    {
        if (origin is { } value && !Enum.IsDefined(value)) errors["Origin"] = ["Origin must be FirstParty or ThirdParty."];
        CheckLength(errors, "VendorName", name, 200);
        CheckLength(errors, "VendorProductVersion", version, 128);
        if (email?.Trim() is { Length: > 0 } text
            && (text.Length > 256 || text.Any(char.IsWhiteSpace) || !MailAddress.TryCreate(text, out var mail) || mail.Address != text))
        {
            errors["VendorContactEmail"] = ["VendorContactEmail must be one e-mail address of 256 characters or fewer."];
        }
    }

    private static void SetVendor(Project project, ProjectOrigin origin, string? name, string? email, string? version)
    {
        string? Text(string? value) => origin == ProjectOrigin.FirstParty || string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        project.Origin = origin;
        (project.VendorName, project.VendorContactEmail, project.VendorProductVersion) = (Text(name), Text(email), Text(version));
    }

    private static async Task<IResult> ArchiveProjectAsync(
        Guid id,
        ArchiveProjectRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.Projects.FirstOrDefaultAsync(p => p.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Project not found", detail: $"Project '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var now = DateTimeOffset.UtcNow;
        entity.IsArchived = request.Archived;
        entity.ArchivedAt = request.Archived ? now : null;

        AddAudit(db, user, request.Archived ? "Project.Archived" : "Project.Restored", "Project", entity.Id, new
        {
            entity.Slug,
            entity.IsArchived
        }, now);

        await db.SaveChangesAsync(ct);
        return await IngestionReadEndpoints.GetProjectDetailResultAsync(id, db, ct);
    }

    private static async Task<IResult> DeleteProjectAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        // All or nothing: ExecuteDelete commits on its own, so a failed delete would otherwise leave a project without inventory.
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Waits for an in-flight scan ingest and blocks new ones: inserting a scan takes a key share lock on this row.
        await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM projects WHERE "Id" = {id} FOR UPDATE""", ct);

        var entity = await db.Projects.FirstOrDefaultAsync(p => p.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Project not found", detail: $"Project '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        // Checked before anything is removed. The lock above keeps a product or a release from taking the project in the meantime.
        var releases = await db.ReleaseProjects.Where(p => p.ProjectId == id).OrderBy(p => p.Release.Product.Name).ThenBy(p => p.Release.CreatedAt)
            .Select(p => p.Release.Product.Name + " " + p.Release.Version).Take(4).ToListAsync(ct);
        if (releases.Count > 0)
        {
            return Results.Problem(title: "This project is part of a release", statusCode: StatusCodes.Status409Conflict,
                detail: $"It is in {string.Join(", ", releases.Take(3))}{(releases.Count > 3 ? " and others" : "")}. What was released has to be kept, so archive the project instead.");
        }

        var products = await db.ProductProjects.Where(p => p.ProjectId == id).OrderBy(p => p.Product.Name).Select(p => p.Product.Name).ToListAsync(ct);
        if (products.Count > 0)
        {
            return Results.Problem(title: "This project belongs to a product", statusCode: StatusCodes.Status409Conflict,
                detail: $"It is part of {string.Join(", ", products)}. Remove it there first (Compliance, Products), or archive it.");
        }

        var now = DateTimeOffset.UtcNow;
        // Both tables reference scans through LastSeenScanId with Restrict, so clear them before the cascade reaches scans.
        await db.ComponentDependencies.Where(d => d.Component.ProjectId == id).ExecuteDeleteAsync(ct);
        await db.ProjectDependencies.Where(d => d.ProjectId == id).ExecuteDeleteAsync(ct);
        db.Projects.Remove(entity);
        AddAudit(db, user, "Project.Deleted", "Project", entity.Id, new { entity.Slug, entity.Name }, now);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Results.NoContent();
    }

    internal static IReadOnlyList<string> ParseTags(string? tagsJson)
    {
        if (string.IsNullOrWhiteSpace(tagsJson)) return [];
        try
        {
            return JsonSerializer.Deserialize<string[]>(tagsJson) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string[] NormalizeTags(IReadOnlyList<string>? tags)
    {
        if (tags is null || tags.Count == 0) return [];
        return tags
            .Select(t => t.Trim().ToLowerInvariant())
            .Where(t => t.Length > 0 && t.Length <= 50)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(20)
            .ToArray();
    }

    internal static void AddAudit(
        TrombaDbContext db,
        ClaimsPrincipal user,
        string action,
        string entityType,
        Guid entityId,
        object details,
        DateTimeOffset timestamp)
    {
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = action,
            EntityType = entityType,
            EntityId = entityId.ToString(),
            DetailsJson = JsonSerializer.Serialize(details),
            Timestamp = timestamp
        });
    }
}
