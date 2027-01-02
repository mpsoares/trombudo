using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public sealed record ApiKeyListItem(
    Guid Id,
    string Name,
    string KeyPrefix,
    Guid? ProjectId,
    string? ProjectSlug,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset? LastUsedAt,
    bool IsActive,
    ApiKeyScope Scope = ApiKeyScope.Full);

public sealed record CreateApiKeyRequest(
    string Name,
    Guid? ProjectId = null,
    DateTimeOffset? ExpiresAt = null,
    ApiKeyScope Scope = ApiKeyScope.Full);

public sealed record CreateApiKeyResponse(
    Guid Id,
    string Name,
    string KeyPrefix,
    string RawKey,
    Guid? ProjectId,
    string? ProjectSlug,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    ApiKeyScope Scope = ApiKeyScope.Full);

public sealed record RotateApiKeyRequest(
    DateTimeOffset? ExpiresAt = null);

public sealed record RotateApiKeyResponse(
    Guid Id,
    string Name,
    string KeyPrefix,
    string RawKey,
    Guid? ProjectId,
    string? ProjectSlug,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    ApiKeyScope Scope = ApiKeyScope.Full);

public sealed record ProjectOnboardingResponse(
    Guid ProjectId,
    string ProjectSlug,
    string DefaultBranch,
    string PortalUrl,
    string CliCommand,
    string AzurePipelinesYaml,
    string GitHubActionsYaml,
    VendorPushSnippets? VendorPush = null);

/// <summary>What a vendor runs to send an SBOM. Only for third-party projects.</summary>
public sealed record VendorPushSnippets(string File, string Generate);

public static class ApiKeyEndpoints
{
    private const string VendorKeysNeedThirdParty = "VendorIngest keys may only be scoped to ThirdParty projects.";

    public static IEndpointRouteBuilder MapApiKeyEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/api-keys", ListApiKeysAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetApiKeys")
            .WithTags("Auth")
            .Produces<IReadOnlyList<ApiKeyListItem>>(StatusCodes.Status200OK);

        endpoints.MapPost("/api/v1/api-keys", CreateApiKeyAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("CreateApiKey")
            .WithTags("Auth")
            .Produces<CreateApiKeyResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest);

        endpoints.MapPost("/api/v1/api-keys/{id:guid}/rotate", RotateApiKeyAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("RotateApiKey")
            .WithTags("Auth")
            .Produces<RotateApiKeyResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPost("/api/v1/api-keys/{id:guid}/revoke", RevokeApiKeyAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("RevokeApiKey")
            .WithTags("Auth")
            .Produces<ApiKeyListItem>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/onboarding", GetProjectOnboardingAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectOnboarding")
            .WithTags("Projects")
            .Produces<ProjectOnboardingResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> ListApiKeysAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var query = db.ApiKeys.AsNoTracking();
        if (projectId is not null)
        {
            query = query.Where(k => k.ProjectId == projectId.Value);
        }

        var rows = await query
            .OrderByDescending(k => k.CreatedAt)
            .Select(k => new
            {
                k.Id,
                k.Name,
                k.KeyPrefix,
                k.ProjectId,
                ProjectSlug = k.Project != null ? k.Project.Slug : null,
                k.CreatedBy,
                k.CreatedAt,
                k.ExpiresAt,
                k.RevokedAt,
                k.LastUsedAt,
                k.Scope
            })
            .ToListAsync(ct);

        var items = rows.Select(k => new ApiKeyListItem(
            k.Id,
            k.Name,
            k.KeyPrefix,
            k.ProjectId,
            k.ProjectSlug,
            k.CreatedBy,
            k.CreatedAt,
            k.ExpiresAt,
            k.RevokedAt,
            k.LastUsedAt,
            IsActive: k.RevokedAt is null && (k.ExpiresAt is null || k.ExpiresAt > now),
            Scope: k.Scope)).ToList();

        return Results.Ok(items);
    }

    private static async Task<IResult> CreateApiKeyAsync(
        CreateApiKeyRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 150)
        {
            errors[nameof(request.Name)] = ["Name is required and must be 150 characters or fewer."];
        }
        if (request.ExpiresAt is not null && request.ExpiresAt.Value <= now)
        {
            errors[nameof(request.ExpiresAt)] = ["ExpiresAt must be a future UTC timestamp when provided."];
        }

        if (!Enum.IsDefined(request.Scope))
        {
            errors[nameof(request.Scope)] = ["Scope must be Full or VendorIngest."];
        }
        if (request.Scope == ApiKeyScope.VendorIngest && request.ProjectId is null)
        {
            errors[nameof(request.ProjectId)] = ["A VendorIngest key needs a project."];
        }

        string? projectSlug = null;
        if (request.ProjectId is not null)
        {
            var project = await db.Projects.AsNoTracking()
                .Where(p => p.Id == request.ProjectId.Value)
                .Select(p => new { p.Id, p.Slug, p.Origin })
                .FirstOrDefaultAsync(ct);
            if (project is null)
            {
                errors[nameof(request.ProjectId)] = [$"Project '{request.ProjectId}' does not exist."];
            }
            else if (request.Scope == ApiKeyScope.VendorIngest && project.Origin != ProjectOrigin.ThirdParty)
            {
                errors[nameof(request.Scope)] = [VendorKeysNeedThirdParty];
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

        var (rawKey, prefix, hash) = ApiKeyHasher.Generate();
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

        var entity = new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = request.Name.Trim(),
            KeyPrefix = prefix,
            KeyHash = hash,
            Scope = request.Scope,
            ProjectId = request.ProjectId,
            CreatedBy = actor,
            CreatedAt = now,
            ExpiresAt = request.ExpiresAt
        };

        db.ApiKeys.Add(entity);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "ApiKey.Created",
            EntityType = "ApiKey",
            EntityId = entity.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                entity.Name,
                entity.KeyPrefix,
                entity.ProjectId,
                Scope = entity.Scope.ToString(),
                ProjectSlug = projectSlug,
                entity.ExpiresAt
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return Results.Created($"/api/v1/api-keys/{entity.Id}", new CreateApiKeyResponse(
            entity.Id,
            entity.Name,
            entity.KeyPrefix,
            rawKey,
            entity.ProjectId,
            projectSlug,
            entity.CreatedAt,
            entity.ExpiresAt,
            entity.Scope));
    }

    private static async Task<IResult> RotateApiKeyAsync(
        Guid id,
        RotateApiKeyRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ApiKeys.Include(k => k.Project).FirstOrDefaultAsync(k => k.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(
                title: "API key not found",
                detail: $"API key '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        if (entity.RevokedAt is not null)
        {
            return Results.Problem(
                title: "API key is revoked",
                detail: "Revoked API keys cannot be rotated. Create a new API key instead.",
                statusCode: StatusCodes.Status409Conflict);
        }

        // An expired key does not stop a change of origin, and rotating would bring it back.
        if (entity.Scope == ApiKeyScope.VendorIngest && entity.Project?.Origin != ProjectOrigin.ThirdParty)
        {
            return Results.Problem(title: "Project is not third-party", detail: VendorKeysNeedThirdParty, statusCode: StatusCodes.Status409Conflict);
        }

        var now = DateTimeOffset.UtcNow;
        if (request.ExpiresAt is not null && request.ExpiresAt.Value <= now)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>(StringComparer.Ordinal)
            {
                [nameof(request.ExpiresAt)] = ["ExpiresAt must be a future UTC timestamp when provided."]
            });
        }

        var (rawKey, prefix, hash) = ApiKeyHasher.Generate();
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        var previousPrefix = entity.KeyPrefix;
        var previousExpiresAt = entity.ExpiresAt;
        var wasExpired = entity.ExpiresAt is not null && entity.ExpiresAt <= now;

        entity.KeyPrefix = prefix;
        entity.KeyHash = hash;
        entity.ExpiresAt = request.ExpiresAt;
        entity.LastUsedAt = null;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "ApiKey.Rotated",
            EntityType = "ApiKey",
            EntityId = entity.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                entity.Name,
                PreviousKeyPrefix = previousPrefix,
                NewKeyPrefix = prefix,
                entity.ProjectId,
                Scope = entity.Scope.ToString(),
                ProjectSlug = entity.Project?.Slug,
                PreviousExpiresAt = previousExpiresAt,
                ExpiresAt = entity.ExpiresAt,
                WasExpired = wasExpired
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return Results.Ok(new RotateApiKeyResponse(
            entity.Id,
            entity.Name,
            entity.KeyPrefix,
            rawKey,
            entity.ProjectId,
            entity.Project?.Slug,
            entity.CreatedAt,
            entity.ExpiresAt,
            entity.Scope));
    }

    private static async Task<IResult> RevokeApiKeyAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ApiKeys.Include(k => k.Project).FirstOrDefaultAsync(k => k.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "API key not found", detail: $"API key '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var now = DateTimeOffset.UtcNow;
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

        if (entity.RevokedAt is null)
        {
            entity.RevokedAt = now;
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = actor,
                Action = "ApiKey.Revoked",
                EntityType = "ApiKey",
                EntityId = entity.Id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new { entity.Name, entity.KeyPrefix, entity.ProjectId }),
                Timestamp = now
            });
            await db.SaveChangesAsync(ct);
        }

        return Results.Ok(new ApiKeyListItem(
            entity.Id,
            entity.Name,
            entity.KeyPrefix,
            entity.ProjectId,
            entity.Project?.Slug,
            entity.CreatedBy,
            entity.CreatedAt,
            entity.ExpiresAt,
            entity.RevokedAt,
            entity.LastUsedAt,
            IsActive: false,
            Scope: entity.Scope));
    }

    private static async Task<IResult> GetProjectOnboardingAsync(
        Guid id,
        HttpContext httpContext,
        TrombaDbContext db,
        IConfiguration configuration,
        CancellationToken ct = default)
    {
        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == id)
            .Select(p => new { p.Id, p.Slug, p.DefaultBranch, p.Origin })
            .FirstOrDefaultAsync(ct);

        if (project is null)
        {
            return Results.Problem(title: "Project not found", detail: $"Project '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var portalUrl = PortalAddress.From(configuration) ?? $"{httpContext.Request.Scheme}://{httpContext.Request.Host}";

        var (slug, branch) = (Quote(project.Slug), Quote(project.DefaultBranch));
        var cli = $"tromba scan . --portal-url {portalUrl} --api-key $TROMBA_API_KEY --portal-project {slug} --portal-default-branch {branch} --no-tui";

        var adoYaml = $"""
            - script: |
                tromba scan . \
                  --portal-url $(TROMBA_PORTAL_URL) \
                  --api-key $(TROMBA_API_KEY) \
                  --portal-project {slug} \
                  --portal-default-branch {branch} \
                  --no-tui
              displayName: 'Tromba Dependency & License Scan'
            """;

        var ghaYaml = $$$"""
            - name: Tromba Dependency & License Scan
              env:
                TROMBA_PORTAL_URL: ${{ vars.TROMBA_PORTAL_URL }}
                TROMBA_API_KEY: ${{ secrets.TROMBA_API_KEY }}
              run: |
                tromba scan . \
                  --portal-project {{{slug}}} \
                  --portal-default-branch {{{branch}}} \
                  --no-tui
            """;

        // The key is not in the command: the CLI reads TROMBA_API_KEY.
        var push = $"--portal-url {portalUrl} --portal-project {slug} --portal-branch {branch}";
        var vendorPush = project.Origin != ProjectOrigin.ThirdParty ? null : new VendorPushSnippets(
            $"tromba sbom push sbom.json {push}", $"tromba sbom push --generate . {push}");

        return Results.Ok(new ProjectOnboardingResponse(
            project.Id,
            project.Slug,
            project.DefaultBranch,
            portalUrl,
            cli,
            adoYaml,
            ghaYaml,
            vendorPush));
    }

    /// <summary>People paste the commands into a shell, and a branch name may contain characters that a shell runs.</summary>
    private static string Quote(string value) =>
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '/') ? value : $"'{value.Replace("'", "'\\''").ReplaceLineEndings(" ")}'";
}
