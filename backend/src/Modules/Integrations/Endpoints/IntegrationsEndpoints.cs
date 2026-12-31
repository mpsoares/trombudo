using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class IntegrationsEndpoints
{
    public static IEndpointRouteBuilder MapIntegrationsApiEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // Teams Webhook Settings
        endpoints.MapGet("/api/v1/integrations/teams", GetTeamsConfigsAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetTeamsIntegrations")
            .WithTags("Integrations")
            .Produces<IReadOnlyList<TeamsIntegrationResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapPut("/api/v1/integrations/teams", UpsertTeamsConfigAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpsertTeamsIntegration")
            .WithTags("Integrations")
            .Produces<TeamsIntegrationResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapDelete("/api/v1/integrations/teams/{id:guid}", DeleteTeamsConfigAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("DeleteTeamsIntegration")
            .WithTags("Integrations")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/integrations/teams/test", TestTeamsWebhookAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("TestTeamsWebhook")
            .WithTags("Integrations")
            .Produces<TestTeamsWebhookResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status502BadGateway);

        // Azure DevOps Settings
        endpoints.MapGet("/api/v1/integrations/azure-devops", GetAzureDevOpsConfigsAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetAzureDevOpsIntegrations")
            .WithTags("Integrations")
            .Produces<IReadOnlyList<AzureDevOpsIntegrationResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapPut("/api/v1/integrations/azure-devops", UpsertAzureDevOpsConfigAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpsertAzureDevOpsIntegration")
            .WithTags("Integrations")
            .Produces<AzureDevOpsIntegrationResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapDelete("/api/v1/integrations/azure-devops/{id:guid}", DeleteAzureDevOpsConfigAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("DeleteAzureDevOpsIntegration")
            .WithTags("Integrations")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        // Manual Work Item Creation for a Finding
        endpoints.MapPost("/api/v1/findings/{findingId:guid}/work-item", CreateWorkItemAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("CreateFindingWorkItem")
            .WithTags("Integrations")
            .Produces<CreateWorkItemResponse>(StatusCodes.Status201Created)
            .Produces<CreateWorkItemResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status502BadGateway);

        endpoints.MapPost("/api/v1/findings/work-items", CreateSharedWorkItemAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("CreateSharedWorkItem")
            .WithSummary("Create one work item for several findings of the same project.")
            .WithTags("Integrations")
            .Produces<CreateSharedWorkItemResponse>(StatusCodes.Status201Created)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status502BadGateway);

        endpoints.MapPost("/api/v1/findings/work-items/preview", PreviewWorkItemsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("PreviewFindingWorkItems")
            .WithSummary("Show how many work items would be created for these findings and where. Creates nothing.")
            .WithTags("Integrations")
            .Produces<WorkItemPreviewResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem();

        endpoints.MapGet("/api/v1/work-items/link-bases", async (WorkItemService workItems, CancellationToken ct) =>
                TypedResults.Ok(await workItems.DestinationsAsync(ct)))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetWorkItemLinkBases")
            .WithTags("Integrations");

        var outbox = endpoints.MapGroup("/api/v1/admin/outbox")
            .RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Integrations");
        outbox.MapGet("/dead-letter", async (OutboxDispatcherService dispatcher, int? page, int? pageSize, CancellationToken ct) =>
        {
            var size = Math.Clamp(pageSize ?? 50, 1, 200);
            var number = Math.Clamp(page ?? 1, 1, int.MaxValue / size);
            var rows = await dispatcher.DeadLetters.OrderByDescending(m => m.CreatedAt).ThenBy(m => m.Id)
                .Skip((number - 1) * size).Take(size).ToArrayAsync(ct);
            return new DeadLetterPage(rows, number, size, await dispatcher.DeadLetters.CountAsync(ct));
        }).WithName("ListDeadLetters");

        outbox.MapPost("/{id:guid}/retry", async (
            Guid id,
            ClaimsPrincipal user,
            TrombaDbContext db,
            OutboxDispatcherService dispatcher,
            CancellationToken ct) =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            if (!await dispatcher.RetryAsync(id, ct))
                return Results.Problem(statusCode: 404, title: "Dead letter not found");

            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = GetActor(user),
                Action = "Admin.OutboxRetried",
                EntityType = "OutboxMessage",
                EntityId = id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new { outboxMessageId = id }),
                Timestamp = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return Results.Accepted();
        })
            .WithName("RetryDeadLetter").Produces(202).ProducesProblem(404);

        // Manual Outbox Flush (Admin)
        endpoints.MapPost("/api/v1/integrations/outbox/dispatch", async (
            OutboxDispatcherService dispatcher,
            CancellationToken ct) =>
        {
            var result = await dispatcher.DispatchBatchAsync(ct);
            return Results.Ok(result);
        })
        .RequireAuthorization(AuthPolicies.RequireAdmin)
        .WithName("DispatchOutbox")
        .WithTags("Integrations")
        .Produces<OutboxDispatchResponse>(StatusCodes.Status200OK);

        // Weekly Executive Digest Schedule & On-Demand Trigger (Admin)
        endpoints.MapGet("/api/v1/integrations/executive-digest", async (
            ExecutiveDigestService digestService,
            CancellationToken ct) => Results.Ok(await digestService.GetSettingsAsync(ct)))
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetExecutiveDigestSettings")
            .WithTags("Integrations")
            .Produces<ExecutiveDigestSettingsResponse>(StatusCodes.Status200OK);

        endpoints.MapPut("/api/v1/integrations/executive-digest", async (
            UpdateExecutiveDigestSettingsRequest request,
            ClaimsPrincipal user,
            ExecutiveDigestService digestService,
            CancellationToken ct) =>
        {
            if (!Enum.IsDefined(request.DayOfWeek))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["dayOfWeek"] = ["Choose a day of the week."]
                });
            }
            if (request.HourUtc is < 0 or > 23)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["hourUtc"] = ["HourUtc must be between 0 and 23."]
                });
            }
            if (request.StaleDaysThreshold is < 1 or > 365)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["staleDaysThreshold"] = ["StaleDaysThreshold must be between 1 and 365."]
                });
            }

            var actor = user.Identity?.Name ?? "unknown";
            var updated = await digestService.UpdateSettingsAsync(request, actor, ct);
            return Results.Ok(updated);
        })
        .RequireAuthorization(AuthPolicies.RequireAdmin)
        .WithName("UpdateExecutiveDigestSettings")
        .WithTags("Integrations")
        .Produces<ExecutiveDigestSettingsResponse>(StatusCodes.Status200OK)
        .ProducesValidationProblem(StatusCodes.Status400BadRequest);

        endpoints.MapPost("/api/v1/integrations/executive-digest/send-now", async (
            ClaimsPrincipal user,
            ExecutiveDigestService digestService,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "unknown";
            var response = await digestService.SendNowAsync(actor, ct);
            return Results.Ok(response);
        })
        .RequireAuthorization(AuthPolicies.RequireAdmin)
        .WithName("SendExecutiveDigestNow")
        .WithTags("Integrations")
        .Produces<SendExecutiveDigestResponse>(StatusCodes.Status200OK);

        return endpoints;
    }

    private static async Task<IResult> GetTeamsConfigsAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        CancellationToken ct = default)
    {
        var query = db.ProjectTeamsIntegrations.AsNoTracking();
        if (projectId is not null)
        {
            query = query.Where(c => c.ProjectId == projectId.Value);
        }

        var items = await query
            .OrderBy(c => c.ProjectId.HasValue)
            .ThenBy(c => c.UpdatedAt)
            .Select(c => new TeamsIntegrationResponse(
                c.Id,
                c.ProjectId,
                c.Project != null ? c.Project.Slug : null,
                c.Enabled,
                c.WebhookUrl,
                c.MinimumSeverity,
                c.EpssThreshold,
                c.NotifyOnSuppressionRequested,
                c.NotifyOnSuppressionExpiringSoon,
                c.UpdatedBy,
                c.UpdatedAt))
            .ToListAsync(ct);

        return Results.Ok(items);
    }

    private static async Task<IResult> UpsertTeamsConfigAsync(
        UpsertTeamsIntegrationRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.WebhookUrl) || !IsValidHttpUrl(request.WebhookUrl))
        {
            errors[nameof(request.WebhookUrl)] = ["WebhookUrl must be a valid http:// or https:// URL."];
        }
        else if (request.WebhookUrl.Trim().Length > 1000)
        {
            errors[nameof(request.WebhookUrl)] = ["WebhookUrl must be 1000 characters or fewer."];
        }

        if (!Enum.IsDefined(request.MinimumSeverity)) errors[nameof(request.MinimumSeverity)] = ["Choose a severity."];
        if (request.EpssThreshold is < 0m or > 1m)
        {
            errors[nameof(request.EpssThreshold)] = ["EpssThreshold must be between 0 and 1."];
        }

        string? projectSlug = null;
        if (request.ProjectId is not null)
        {
            var project = await db.Projects.AsNoTracking()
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

        var now = DateTimeOffset.UtcNow;
        var actor = GetActor(user);

        var entity = await db.ProjectTeamsIntegrations
            .FirstOrDefaultAsync(c => c.ProjectId == request.ProjectId, ct);

        if (entity is null)
        {
            entity = new ProjectTeamsIntegration
            {
                Id = Guid.NewGuid(),
                ProjectId = request.ProjectId
            };
            db.ProjectTeamsIntegrations.Add(entity);
        }

        entity.Enabled = request.Enabled;
        entity.WebhookUrl = request.WebhookUrl.Trim();
        entity.MinimumSeverity = request.MinimumSeverity;
        entity.EpssThreshold = request.EpssThreshold;
        entity.NotifyOnSuppressionRequested = request.NotifyOnSuppressionRequested;
        entity.NotifyOnSuppressionExpiringSoon = request.NotifyOnSuppressionExpiringSoon;
        entity.UpdatedBy = actor;
        entity.UpdatedAt = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Integration.Teams.Updated",
            EntityType = "TeamsIntegration",
            EntityId = entity.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.Enabled,
                entity.MinimumSeverity,
                entity.EpssThreshold
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return Results.Ok(new TeamsIntegrationResponse(
            entity.Id,
            entity.ProjectId,
            projectSlug,
            entity.Enabled,
            entity.WebhookUrl,
            entity.MinimumSeverity,
            entity.EpssThreshold,
            entity.NotifyOnSuppressionRequested,
            entity.NotifyOnSuppressionExpiringSoon,
            entity.UpdatedBy,
            entity.UpdatedAt));
    }

    private static async Task<IResult> DeleteTeamsConfigAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ProjectTeamsIntegrations.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Not found", detail: $"Teams integration '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        db.ProjectTeamsIntegrations.Remove(entity);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> TestTeamsWebhookAsync(
        TestTeamsWebhookRequest request,
        TrombaDbContext db,
        TeamsWebhookConnector connector,
        CancellationToken ct = default)
    {
        var url = string.IsNullOrWhiteSpace(request.WebhookUrl) ? null : request.WebhookUrl.Trim();
        var scopeLabel = "Global";

        if (url is null)
        {
            var config = await db.ProjectTeamsIntegrations
                .AsNoTracking()
                .Include(c => c.Project)
                .FirstOrDefaultAsync(c => c.ProjectId == request.ProjectId, ct);

            if (config is null)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["webhookUrl"] = ["No saved Teams webhook found for this scope; supply webhookUrl."]
                });
            }

            url = config.WebhookUrl;
            scopeLabel = config.Project?.Slug ?? "Global";
        }
        else if (!IsValidHttpUrl(url))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["webhookUrl"] = ["WebhookUrl must be a valid http:// or https:// URL."]
            });
        }

        try
        {
            await connector.SendTestAsync(url, scopeLabel, ct);
            return Results.Ok(new TestTeamsWebhookResponse(true, "Test message delivered to Microsoft Teams."));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Results.Problem(
                title: "Teams webhook delivery failed",
                detail: ex.Message,
                statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static async Task<IResult> GetAzureDevOpsConfigsAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        CancellationToken ct = default)
    {
        var query = db.ProjectAzureDevOpsIntegrations.AsNoTracking();
        if (projectId is not null)
        {
            query = query.Where(c => c.ProjectId == projectId.Value);
        }

        var items = await query
            .OrderBy(c => c.ProjectId.HasValue)
            .ThenBy(c => c.UpdatedAt)
            .Select(c => new AzureDevOpsIntegrationResponse(
                c.Id,
                c.ProjectId,
                c.Project != null ? c.Project.Slug : null,
                c.Enabled,
                c.OrganizationUrl,
                c.AzureProject,
                c.WorkItemType,
                c.AreaPath,
                c.IterationPath,
                !string.IsNullOrEmpty(c.PersonalAccessToken),
                c.AutoCreateEnabled,
                c.AutoCreateMinSeverity,
                c.AutoCreateOnKev,
                c.AutoCreateEpssThreshold,
                c.UpdatedBy,
                c.UpdatedAt,
                !string.IsNullOrEmpty(c.PrCommentPersonalAccessToken)))
            .ToListAsync(ct);

        return Results.Ok(items);
    }

    private static async Task<IResult> UpsertAzureDevOpsConfigAsync(
        UpsertAzureDevOpsIntegrationRequest request,
        AzureDevOpsCredentials credentials,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (!AzureDevOpsCredentials.IsSecure(request.OrganizationUrl))
        {
            errors[nameof(request.OrganizationUrl)] = ["Use an HTTPS organization URL without credentials, query or fragment."];
        }
        if (string.IsNullOrWhiteSpace(request.AzureProject))
        {
            errors[nameof(request.AzureProject)] = ["AzureProject is required."];
        }
        if (string.IsNullOrWhiteSpace(request.WorkItemType))
        {
            errors[nameof(request.WorkItemType)] = ["WorkItemType is required."];
        }
        foreach (var (field, value, max) in new[]
                 {
                     (nameof(request.OrganizationUrl), request.OrganizationUrl, 500), (nameof(request.AzureProject), request.AzureProject, 200),
                     (nameof(request.WorkItemType), request.WorkItemType, 100), (nameof(request.AreaPath), request.AreaPath, 300),
                     (nameof(request.IterationPath), request.IterationPath, 300)
                 })
        {
            if (value?.Trim().Length > max)
            {
                errors[field] = [$"{field} must be {max} characters or fewer."];
            }
        }
        if (!Enum.IsDefined(request.AutoCreateMinSeverity)) errors[nameof(request.AutoCreateMinSeverity)] = ["Choose a severity."];
        if (request.AutoCreateEpssThreshold is < 0m or > 1m)
        {
            errors[nameof(request.AutoCreateEpssThreshold)] = ["AutoCreateEpssThreshold must be between 0 and 1."];
        }

        string? projectSlug = null;
        if (request.ProjectId is not null)
        {
            var project = await db.Projects.AsNoTracking()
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

        var now = DateTimeOffset.UtcNow;
        var actor = GetActor(user);

        var entity = await db.ProjectAzureDevOpsIntegrations
            .FirstOrDefaultAsync(c => c.ProjectId == request.ProjectId, ct);

        if (entity is null)
        {
            entity = new ProjectAzureDevOpsIntegration
            {
                Id = Guid.NewGuid(),
                ProjectId = request.ProjectId
            };
            db.ProjectAzureDevOpsIntegrations.Add(entity);
        }

        var organization = request.OrganizationUrl.Trim().TrimEnd('/');
        var orgChanged = !string.IsNullOrEmpty(entity.OrganizationUrl) && entity.OrganizationUrl.TrimEnd('/') != organization;
        var tokenErrors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (orgChanged
            && !string.IsNullOrEmpty(entity.PersonalAccessToken)
            && string.IsNullOrWhiteSpace(request.PersonalAccessToken))
        {
            tokenErrors[nameof(request.PersonalAccessToken)] = ["Supply a new token when changing the organization URL."];
        }
        if (orgChanged
            && !string.IsNullOrEmpty(entity.PrCommentPersonalAccessToken)
            && string.IsNullOrWhiteSpace(request.PrCommentPersonalAccessToken)
            && !request.ClearPrCommentPersonalAccessToken)
        {
            tokenErrors[nameof(request.PrCommentPersonalAccessToken)] = ["Supply a new PR comment token or clear it when changing the organization URL."];
        }
        if (request.ClearPrCommentPersonalAccessToken && !string.IsNullOrWhiteSpace(request.PrCommentPersonalAccessToken))
        {
            tokenErrors[nameof(request.PrCommentPersonalAccessToken)] = ["Cannot supply and clear the PR comment token at the same time."];
        }
        if (tokenErrors.Count > 0)
        {
            return Results.ValidationProblem(tokenErrors);
        }
        entity.Enabled = request.Enabled;
        entity.OrganizationUrl = organization;
        entity.AzureProject = request.AzureProject.Trim();
        entity.WorkItemType = request.WorkItemType.Trim();
        entity.AreaPath = string.IsNullOrWhiteSpace(request.AreaPath) ? null : request.AreaPath.Trim();
        entity.IterationPath = string.IsNullOrWhiteSpace(request.IterationPath) ? null : request.IterationPath.Trim();
        if (!string.IsNullOrWhiteSpace(request.PersonalAccessToken))
        {
            entity.PersonalAccessToken = credentials.Protect(entity, request.PersonalAccessToken.Trim());
            if (entity.PersonalAccessToken.Length > 500)
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    [nameof(request.PersonalAccessToken)] = ["Token is too long."]
                });
        }
        if (request.ClearPrCommentPersonalAccessToken)
        {
            entity.PrCommentPersonalAccessToken = null;
        }
        else if (!string.IsNullOrWhiteSpace(request.PrCommentPersonalAccessToken))
        {
            var rawPrPat = request.PrCommentPersonalAccessToken.Trim();
            if (rawPrPat.Length > 4096)
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    [nameof(request.PrCommentPersonalAccessToken)] = ["Token is too long."]
                });
            entity.PrCommentPersonalAccessToken = credentials.ProtectPrComment(entity, rawPrPat);
        }
        entity.AutoCreateEnabled = request.AutoCreateEnabled;
        entity.AutoCreateMinSeverity = request.AutoCreateMinSeverity;
        entity.AutoCreateOnKev = request.AutoCreateOnKev;
        entity.AutoCreateEpssThreshold = request.AutoCreateEpssThreshold;
        entity.UpdatedBy = actor;
        entity.UpdatedAt = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Integration.AzureDevOps.Updated",
            EntityType = "AzureDevOpsIntegration",
            EntityId = entity.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.Enabled,
                entity.OrganizationUrl,
                entity.AzureProject,
                entity.WorkItemType,
                entity.AutoCreateEnabled,
                HasPrCommentPat = !string.IsNullOrEmpty(entity.PrCommentPersonalAccessToken),
                PrCommentPatChanged = request.ClearPrCommentPersonalAccessToken || !string.IsNullOrWhiteSpace(request.PrCommentPersonalAccessToken)
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return Results.Ok(new AzureDevOpsIntegrationResponse(
            entity.Id,
            entity.ProjectId,
            projectSlug,
            entity.Enabled,
            entity.OrganizationUrl,
            entity.AzureProject,
            entity.WorkItemType,
            entity.AreaPath,
            entity.IterationPath,
            !string.IsNullOrEmpty(entity.PersonalAccessToken),
            entity.AutoCreateEnabled,
            entity.AutoCreateMinSeverity,
            entity.AutoCreateOnKev,
            entity.AutoCreateEpssThreshold,
            entity.UpdatedBy,
            entity.UpdatedAt,
            !string.IsNullOrEmpty(entity.PrCommentPersonalAccessToken)));
    }

    private static async Task<IResult> DeleteAzureDevOpsConfigAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.ProjectAzureDevOpsIntegrations.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(title: "Not found", detail: $"Azure DevOps integration '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        db.ProjectAzureDevOpsIntegrations.Remove(entity);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> PreviewWorkItemsAsync(
        WorkItemPreviewRequest request,
        WorkItemService workItems,
        CancellationToken ct = default) =>
        request.FindingIds is { Count: >= 1 and <= 100 }
            ? Results.Ok(await workItems.PreviewAsync(request.FindingIds, ct))
            : Results.ValidationProblem(new Dictionary<string, string[]> { ["findingIds"] = ["Send between 1 and 100 finding ids."] });

    private static async Task<IResult> CreateSharedWorkItemAsync(
        CreateSharedWorkItemRequest request,
        ClaimsPrincipal user,
        WorkItemService workItems,
        CancellationToken ct = default)
    {
        if (request.FindingIds is not { Count: >= 1 and <= 100 })
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["findingIds"] = ["Send between 1 and 100 finding ids."] });
        try
        {
            var result = await workItems.CreateSharedAsync(request.FindingIds, GetActor(user), ct);
            return result.Response is { } created
                ? Results.Json(created, statusCode: StatusCodes.Status201Created)
                : Results.Problem(title: "Work item not created", detail: result.Detail, statusCode: result.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return WorkItemProblems.From(ex);
        }
    }

    private static async Task<IResult> CreateWorkItemAsync(
        Guid findingId,
        ClaimsPrincipal user,
        WorkItemService workItems,
        CancellationToken ct = default)
    {
        try
        {
            var result = await workItems.CreateForFindingAsync(findingId, GetActor(user), ct);
            if (result.NotFoundDetail is not null)
            {
                return Results.Problem(title: "Finding not found", detail: result.NotFoundDetail, statusCode: StatusCodes.Status404NotFound);
            }

            if (result.NotConfiguredDetail is not null)
            {
                return Results.Problem(title: "Ticket destination not configured", detail: result.NotConfiguredDetail, statusCode: StatusCodes.Status400BadRequest);
            }

            var response = result.Response!;
            return response.AlreadyExisted
                ? Results.Ok(response)
                : Results.Created($"/api/v1/findings/{findingId}/work-item", response);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return WorkItemProblems.From(ex);
        }
    }

    private static bool IsValidHttpUrl(string url) =>
        Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    private static string GetActor(ClaimsPrincipal user) =>
        user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
}

/// <summary>How a failed ticket request is reported. Nothing in it comes from the provider's answer.</summary>
public static class WorkItemProblems
{
    public static IResult From(Exception ex) => ex switch
    {
        DeliveryBusyException => Results.Problem(title: "Work item not created", detail: ex.Message, statusCode: StatusCodes.Status409Conflict),
        GitHubException { Failure: GitHubFailure.Uncertain or GitHubFailure.Blocked } =>
            Results.Problem(title: "GitHub issue not created", detail: ex.Message, statusCode: StatusCodes.Status409Conflict),
        GitHubException => Results.Problem(title: "GitHub issue creation failed", detail: ex.Message, statusCode: StatusCodes.Status502BadGateway),
        _ => Results.Problem(title: "Work item creation failed", detail: "Check the destination, credentials and work item permissions.",
            statusCode: StatusCodes.Status502BadGateway)
    };
}
