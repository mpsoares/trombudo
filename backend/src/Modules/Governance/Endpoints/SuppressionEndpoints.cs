using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

internal static class SuppressionEndpoints
{
    private const string EntityType = "Suppression";

    public static IEndpointRouteBuilder MapSuppressionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/suppressions", ListAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetSuppressions")
            .WithTags("Governance")
            .Produces<GovernancePagedResponse<SuppressionResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/suppressions/taxonomy", GetTaxonomy)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetSuppressionTaxonomy")
            .WithTags("Governance")
            .Produces<IReadOnlyList<SuppressionTaxonomyEntry>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/suppressions/preview", PreviewAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("PreviewSuppression")
            .WithSummary("Count the current findings a rule would cover. Saves nothing. Without a project the rule is global.")
            .WithTags("Governance")
            .Produces<SuppressionEvaluation>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/suppressions/{id:guid}", GetByIdAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetSuppressionById")
            .WithTags("Governance")
            .Produces<SuppressionResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/suppressions", CreateAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("CreateSuppression")
            .WithTags("Governance")
            .Produces<SuppressionResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapPost("/api/v1/suppressions/request", RequestAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("RequestSuppression")
            .WithTags("Governance")
            .Produces<SuppressionResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPost("/api/v1/suppressions/{id:guid}/review", ReviewAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithName("ReviewSuppression")
            .WithTags("Governance")
            .Produces<SuppressionResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPost("/api/v1/suppressions/review", ReviewManyAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithName("ReviewSuppressions")
            .WithSummary("Give several pending requests the same decision and comment. Each keeps its requested expiry. If one cannot be reviewed, none are.")
            .WithTags("Governance")
            .Produces<IReadOnlyList<SuppressionResponse>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        endpoints.MapPut("/api/v1/suppressions/{id:guid}", UpdateAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithName("UpdateSuppression")
            .WithTags("Governance")
            .Produces<SuppressionResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapDelete("/api/v1/suppressions/{id:guid}", DeleteAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithName("DeleteSuppression")
            .WithTags("Governance")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    /// <summary>Upper bound for views that must evaluate every matching rule before paging (unmatched, gate overrides).</summary>
    private const int MaxRulesForEvaluatedViews = 2000;

    private const int MaxRulesPerReview = 100;

    private static IResult GetTaxonomy() =>
        Results.Ok(SuppressionTaxonomy.Mappings
            .Select(m => new SuppressionTaxonomyEntry(m.Reason, m.VexKind, m.Meaning))
            .ToList());

    private static async Task<IResult> ListAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        bool? globalOnly = null,
        SuppressionTargetType? targetType = null,
        SuppressionStatus? status = null,
        bool? activeOnly = null,
        bool? expiredOnly = null,
        bool? unmatchedOnly = null,
        bool? gateOverridesOnly = null,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);
        var now = DateTimeOffset.UtcNow;

        var query = db.Suppressions.AsNoTracking();

        if (globalOnly == true)
        {
            query = query.Where(s => s.ProjectId == null);
        }
        else if (projectId is not null)
        {
            query = query.Where(s => s.ProjectId == projectId.Value);
        }

        if (targetType is not null)
        {
            query = query.Where(s => s.TargetType == targetType.Value);
        }

        if (status is not null)
        {
            query = query.Where(s => s.Status == status.Value);
        }

        if (activeOnly == true)
        {
            query = query.Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now);
        }

        if (expiredOnly == true)
        {
            // Past its expiry and not rejected. The Expired status is never written, so expiry is read from the date.
            query = query.Where(s => s.Status != SuppressionStatus.Rejected && s.ExpiresAt <= now);
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{AuditLogger.EscapeLike(search.Trim())}%";
            query = query.Where(s =>
                EF.Functions.ILike(s.TargetValue, pattern, "\\") ||
                EF.Functions.ILike(s.Justification, pattern, "\\"));
        }

        var ordered = query
            .Include(s => s.Project)
            .OrderByDescending(s => s.ReviewedAt.HasValue)
            .ThenByDescending(s => s.ReviewedAt)
            .ThenByDescending(s => s.ExpiresAt)
            .ThenBy(s => s.Id);

        int totalCount;
        List<Suppression> pageRows;
        Dictionary<Guid, SuppressionEvaluation> evaluations;

        if (unmatchedOnly == true || gateOverridesOnly == true)
        {
            // These views depend on what the rule matches, so every candidate is evaluated before paging.
            var candidateCount = await query.CountAsync(ct);
            if (candidateCount > MaxRulesForEvaluatedViews)
            {
                return Results.Problem(
                    title: "Too many suppressions for this view",
                    detail: $"{candidateCount} suppressions match the other filters; narrow them to {MaxRulesForEvaluatedViews} or fewer to filter by match state.",
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var candidates = await ordered.ToListAsync(ct);
            evaluations = await SuppressionRuleEvaluator.EvaluateAsync(db, candidates, now, ct);
            var filtered = candidates
                .Where(s => (unmatchedOnly != true || evaluations[s.Id].Match == SuppressionMatchState.Unmatched)
                    && (gateOverridesOnly != true || evaluations[s.Id].OverridesPolicyGate))
                .ToList();
            totalCount = filtered.Count;
            pageRows = filtered.Skip((currentPage - 1) * currentPageSize).Take(currentPageSize).ToList();
        }
        else
        {
            totalCount = await query.CountAsync(ct);
            pageRows = await ordered
                .Skip((currentPage - 1) * currentPageSize)
                .Take(currentPageSize)
                .ToListAsync(ct);
            evaluations = await SuppressionRuleEvaluator.EvaluateAsync(db, pageRows, now, ct);
        }

        var items = pageRows.Select(s => ToResponse(s, evaluations.GetValueOrDefault(s.Id))).ToList();
        return Results.Ok(new GovernancePagedResponse<SuppressionResponse>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetByIdAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var entity = await db.Suppressions
            .AsNoTracking()
            .Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.Id == id, ct);

        if (entity is null)
        {
            return NotFound(id);
        }

        var evaluations = await SuppressionRuleEvaluator.EvaluateAsync(db, [entity], DateTimeOffset.UtcNow, ct);
        return Results.Ok(ToResponse(entity, evaluations.GetValueOrDefault(entity.Id)));
    }

    private static SuppressionResponse ToResponse(Suppression s, SuppressionEvaluation? evaluation) =>
        new(
            s.Id,
            s.ProjectId,
            s.Project?.Slug,
            s.TargetType,
            s.TargetValue,
            s.ReasonType,
            s.Justification,
            s.Status,
            s.ExpiresAt,
            s.RequestedBy,
            s.ReviewedBy,
            s.ReviewedAt,
            s.ReviewComment,
            evaluation,
            s.RequestedFromBranch);

    private static async Task<IResult> CreateAsync(
        CreateSuppressionRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(request.TargetValue))
        {
            errors[nameof(request.TargetValue)] = ["TargetValue is required."];
        }
        else if (request.TargetValue.Trim().Length > 300)
        {
            errors[nameof(request.TargetValue)] = ["TargetValue must be 300 characters or fewer."];
        }

        if (string.IsNullOrWhiteSpace(request.Justification))
        {
            errors[nameof(request.Justification)] = ["Justification is required."];
        }
        else if (request.Justification.Trim().Length > 2000)
        {
            errors[nameof(request.Justification)] = ["Justification must be 2000 characters or fewer."];
        }

        if (!Enum.IsDefined(request.TargetType)) errors[nameof(request.TargetType)] = ["TargetType must be Cve, Package or License."];
        if (!Enum.IsDefined(request.ReasonType)) errors[nameof(request.ReasonType)] = ["ReasonType must be FalsePositive, NotExploitable, Mitigated or Temporary."];
        if (request.ExpiresAt is null || request.ExpiresAt.Value <= now)
        {
            errors[nameof(request.ExpiresAt)] = ["ExpiresAt is required and must be a future UTC timestamp."];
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

        var actor = AuditLogger.GetActor(user);
        var entity = new Suppression
        {
            Id = Guid.NewGuid(),
            ProjectId = request.ProjectId,
            TargetType = request.TargetType,
            TargetValue = request.TargetValue.Trim(),
            ReasonType = request.ReasonType,
            Justification = request.Justification.Trim(),
            Status = SuppressionStatus.Approved,
            ExpiresAt = request.ExpiresAt!.Value,
            RequestedBy = actor,
            ReviewedBy = actor,
            ReviewedAt = now
        };

        db.Suppressions.Add(entity);
        AuditLogger.AddEntry(
            db,
            user,
            action: "Suppression.Created",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.TargetType,
                entity.TargetValue,
                entity.ReasonType,
                entity.Justification,
                entity.Status,
                entity.ExpiresAt
            },
            timestamp: now,
            selfApproved: true);

        await SlaRecorder.SaveAsync(db, now, ct, refresh: true, projectId: entity.ProjectId);
        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        var response = new SuppressionResponse(
            entity.Id,
            entity.ProjectId,
            projectSlug,
            entity.TargetType,
            entity.TargetValue,
            entity.ReasonType,
            entity.Justification,
            entity.Status,
            entity.ExpiresAt,
            entity.RequestedBy,
            entity.ReviewedBy,
            entity.ReviewedAt,
            entity.ReviewComment);

        return Results.Created($"/api/v1/suppressions/{entity.Id}", response);
    }

    private static async Task<IResult> UpdateAsync(
        Guid id,
        UpdateSuppressionRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // Lock first, then read, so that a request approved meanwhile counts as approved in the checks below.
        await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM suppressions WHERE "Id" = {id} FOR UPDATE""", ct);
        var entity = await db.Suppressions
            .Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.Id == id, ct);

        if (entity is null)
        {
            return NotFound(id);
        }

        var now = DateTimeOffset.UtcNow;
        var targetStatus = request.Status ?? entity.Status;
        var approving = targetStatus == SuppressionStatus.Approved;
        if (Refusal(user, [entity], approving) is { } refusal)
        {
            return refusal;
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(request.Justification))
        {
            errors[nameof(request.Justification)] = ["Justification is required."];
        }
        else if (request.Justification.Trim().Length > 2000)
        {
            errors[nameof(request.Justification)] = ["Justification must be 2000 characters or fewer."];
        }

        if (!Enum.IsDefined(request.ReasonType)) errors[nameof(request.ReasonType)] = ["ReasonType must be FalsePositive, NotExploitable, Mitigated or Temporary."];
        if (!Enum.IsDefined(targetStatus)) errors[nameof(request.Status)] = ["Status must be Pending, Approved, Rejected or Expired."];
        if (request.ReviewComment is not null && request.ReviewComment.Trim().Length > 1000)
        {
            errors[nameof(request.ReviewComment)] = ["ReviewComment must be 1000 characters or fewer."];
        }

        if (request.ExpiresAt is null)
        {
            errors[nameof(request.ExpiresAt)] = ["ExpiresAt is required."];
        }
        else if (targetStatus is SuppressionStatus.Approved or SuppressionStatus.Pending && request.ExpiresAt.Value <= now)
        {
            errors[nameof(request.ExpiresAt)] = ["ExpiresAt must be a future UTC timestamp for active or pending suppressions."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var previous = new
        {
            entity.ReasonType,
            entity.Justification,
            entity.Status,
            entity.ExpiresAt,
            entity.ReviewComment
        };

        entity.ReasonType = request.ReasonType;
        entity.Justification = request.Justification.Trim();
        entity.ExpiresAt = request.ExpiresAt!.Value;
        entity.Status = targetStatus;
        entity.ReviewComment = string.IsNullOrWhiteSpace(request.ReviewComment) ? null : request.ReviewComment.Trim();
        entity.ReviewedBy = AuditLogger.GetActor(user);
        entity.ReviewedAt = now;

        AuditLogger.AddEntry(
            db,
            user,
            action: "Suppression.Updated",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.ProjectId,
                ProjectSlug = entity.Project?.Slug,
                entity.TargetType,
                entity.TargetValue,
                Previous = previous,
                Current = new
                {
                    entity.ReasonType,
                    entity.Justification,
                    entity.Status,
                    entity.ExpiresAt,
                    entity.ReviewComment
                }
            },
            timestamp: now,
            selfApproved: approving && IsOwnRequest(user, entity));

        await SlaRecorder.SaveAsync(db, now, ct, refresh: true, projectId: entity.ProjectId);
        await ApprovedSuppressions.ReopenEndedAsync(db, entity.ProjectId, now, ct);
        await tx.CommitAsync(ct);
        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        return Results.Ok(new SuppressionResponse(
            entity.Id,
            entity.ProjectId,
            entity.Project?.Slug,
            entity.TargetType,
            entity.TargetValue,
            entity.ReasonType,
            entity.Justification,
            entity.Status,
            entity.ExpiresAt,
            entity.RequestedBy,
            entity.ReviewedBy,
            entity.ReviewedAt,
            entity.ReviewComment));
    }

    private static async Task<IResult> PreviewAsync(
        SuppressionTargetType targetType,
        string targetValue,
        TrombaDbContext db,
        Guid? projectId = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(targetValue) || targetValue.Trim().Length > 300)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["targetValue"] = ["Enter a target of 1 to 300 characters."] });
        }

        // The evaluator that rates saved rules rates this one too, so the preview and the register agree.
        var now = DateTimeOffset.UtcNow;
        var rule = new Suppression
        {
            Id = Guid.NewGuid(), ProjectId = projectId, TargetType = targetType, TargetValue = targetValue.Trim(),
            Status = SuppressionStatus.Pending, ExpiresAt = now.AddDays(1)
        };
        return Results.Ok((await SuppressionRuleEvaluator.EvaluateAsync(db, [rule], now, ct))[rule.Id]);
    }

    private static async Task<IResult> RequestAsync(
        RequestSuppressionRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(request.TargetValue))
        {
            errors[nameof(request.TargetValue)] = ["TargetValue is required."];
        }
        else if (request.TargetValue.Trim().Length > 300)
        {
            errors[nameof(request.TargetValue)] = ["TargetValue must be 300 characters or fewer."];
        }

        if (string.IsNullOrWhiteSpace(request.Justification))
        {
            errors[nameof(request.Justification)] = ["Justification is required."];
        }
        else if (request.Justification.Trim().Length > 2000)
        {
            errors[nameof(request.Justification)] = ["Justification must be 2000 characters or fewer."];
        }

        if (!Enum.IsDefined(request.TargetType)) errors[nameof(request.TargetType)] = ["TargetType must be Cve, Package or License."];
        if (!Enum.IsDefined(request.ReasonType)) errors[nameof(request.ReasonType)] = ["ReasonType must be FalsePositive, NotExploitable, Mitigated or Temporary."];
        if (request.ExpiresAt is null || request.ExpiresAt.Value <= now)
        {
            errors[nameof(request.ExpiresAt)] = ["ExpiresAt is required and must be a future UTC timestamp."];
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

        // An expired request does not block a new one, because nobody is expected to answer it any more.
        var target = request.TargetValue.Trim().ToUpperInvariant();
        var waiting = await db.Suppressions.AsNoTracking()
            .Where(s => s.Status == SuppressionStatus.Pending && s.ExpiresAt > now && s.ProjectId == request.ProjectId
                && s.TargetType == request.TargetType && s.TargetValue.ToUpper() == target)
            .Select(s => new Suppression { RequestedBy = s.RequestedBy, RequestedFromBranch = s.RequestedFromBranch })
            .FirstOrDefaultAsync(ct);
        if (waiting is not null)
        {
            return Results.Problem(
                title: "Suppression already requested",
                detail: $"A request for '{request.TargetValue.Trim()}' by {waiting.Requester} is already waiting for review.",
                statusCode: StatusCodes.Status409Conflict);
        }

        var actor = AuditLogger.GetActor(user);
        var entity = new Suppression
        {
            Id = Guid.NewGuid(),
            ProjectId = request.ProjectId,
            TargetType = request.TargetType,
            TargetValue = request.TargetValue.Trim(),
            ReasonType = request.ReasonType,
            Justification = request.Justification.Trim(),
            Status = SuppressionStatus.Pending,
            ExpiresAt = request.ExpiresAt!.Value,
            RequestedBy = actor,
            // Only an account counts. The caller can also be an API key or, in Dev mode, nobody in particular.
            RequestedByUserId = Guid.TryParse(user.FindFirstValue(ClaimTypes.NameIdentifier), out var userId) && await db.Users.AnyAsync(u => u.Id == userId, ct)
                ? userId : null
        };

        db.Suppressions.Add(entity);
        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = Guid.NewGuid(),
            EventType = DomainEventTypes.SuppressionRequested,
            ProjectId = entity.ProjectId,
            PayloadJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                SuppressionId = entity.Id,
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.TargetType,
                entity.TargetValue,
                entity.ReasonType,
                entity.Justification,
                entity.ExpiresAt,
                entity.RequestedBy
            }, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)
            {
                Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
            }),
            CreatedAt = now,
            NextAttemptAt = now
        });
        AuditLogger.AddEntry(
            db,
            user,
            action: "Suppression.Requested",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.ProjectId,
                ProjectSlug = projectSlug,
                entity.TargetType,
                entity.TargetValue,
                entity.ReasonType,
                entity.Justification,
                entity.Status,
                entity.ExpiresAt
            },
            timestamp: now);

        await db.SaveChangesAsync(ct);

        var response = new SuppressionResponse(
            entity.Id,
            entity.ProjectId,
            projectSlug,
            entity.TargetType,
            entity.TargetValue,
            entity.ReasonType,
            entity.Justification,
            entity.Status,
            entity.ExpiresAt,
            entity.RequestedBy,
            entity.ReviewedBy,
            entity.ReviewedAt,
            entity.ReviewComment);

        return Results.Created($"/api/v1/suppressions/{entity.Id}", response);
    }

    private static async Task<IResult> ReviewAsync(
        Guid id,
        ReviewSuppressionRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var (error, reviewed) = await DecideAsync([id], request, user, db, policyCache, licenseEvaluationNotifier, ct);
        return error ?? Results.Ok(reviewed[0]);
    }

    private static async Task<IResult> ReviewManyAsync(
        ReviewSuppressionsRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var ids = request.Ids?.Distinct().ToArray() ?? [];
        if (ids.Length is 0 or > MaxRulesPerReview)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(request.Ids)] = [$"Choose between 1 and {MaxRulesPerReview} suppression requests."]
            });
        }

        var (error, reviewed) = await DecideAsync(ids, new ReviewSuppressionRequest(request.Decision, request.Comment),
            user, db, policyCache, licenseEvaluationNotifier, ct);
        return error ?? Results.Ok(reviewed);
    }

    /// <summary>Applies one decision to every given request, or to none of them. Without a new expiry each keeps the one it asked for.</summary>
    private static async Task<(IResult? Error, IReadOnlyList<SuppressionResponse> Reviewed)> DecideAsync(
        Guid[] ids,
        ReviewSuppressionRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier,
        CancellationToken ct)
    {
        // Approve is the enum's default, so a request without a decision must not pass as one.
        if (request.Decision is not (SuppressionReviewDecision.Approve or SuppressionReviewDecision.Reject))
        {
            return (Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(request.Decision)] = ["Decision must be Approve or Reject."]
            }), []);
        }

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // Lock first, then read, so a second reviewer waits here and sees the first decision.
        await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM suppressions WHERE "Id" = ANY({ids}) ORDER BY "Id" FOR UPDATE""", ct);
        var rules = await db.Suppressions
            .Include(s => s.Project)
            .Where(s => ids.Contains(s.Id))
            .OrderBy(s => s.Id)
            .ToListAsync(ct);

        if (rules.Count != ids.Length)
        {
            return (NotFound(ids.Except(rules.Select(s => s.Id)).First()), []);
        }

        var approved = request.Decision == SuppressionReviewDecision.Approve;
        if (Refusal(user, rules, approved) is { } refusal)
        {
            return (refusal, []);
        }

        var decided = rules.Where(s => s.Status != SuppressionStatus.Pending).ToList();
        if (decided.Count > 0)
        {
            return (Results.Problem(
                title: "Suppression already reviewed",
                detail: $"Nothing was changed. No longer pending: {string.Join(", ", decided.Select(s => $"{s.TargetValue} ({s.Status})"))}.",
                statusCode: StatusCodes.Status409Conflict), []);
        }

        var now = DateTimeOffset.UtcNow;
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var trimmedComment = string.IsNullOrWhiteSpace(request.Comment) ? null : request.Comment.Trim();

        if (trimmedComment is not null && trimmedComment.Length > 1000)
        {
            errors[nameof(request.Comment)] = ["Comment must be 1000 characters or fewer."];
        }

        if (!approved && trimmedComment is null)
        {
            errors[nameof(request.Comment)] = ["A review comment is required when rejecting a suppression request."];
        }

        var lapsed = rules.Where(s => (request.ExpiresAt ?? s.ExpiresAt) <= now).ToList();
        if (approved && lapsed.Count > 0)
        {
            errors[nameof(request.ExpiresAt)] =
                [$"ExpiresAt must be a future UTC timestamp when approving a suppression. Past expiry: {string.Join(", ", lapsed.Select(s => s.TargetValue))}."];
        }

        if (errors.Count > 0)
        {
            return (Results.ValidationProblem(errors), []);
        }

        foreach (var entity in rules)
        {
            entity.Status = approved ? SuppressionStatus.Approved : SuppressionStatus.Rejected;
            entity.ExpiresAt = request.ExpiresAt ?? entity.ExpiresAt;
            entity.ReviewedBy = AuditLogger.GetActor(user);
            entity.ReviewedAt = now;
            entity.ReviewComment = trimmedComment;

            AuditLogger.AddEntry(
                db,
                user,
                action: approved ? "Suppression.Approved" : "Suppression.Rejected",
                entityType: EntityType,
                entityId: entity.Id,
                details: new
                {
                    entity.ProjectId,
                    ProjectSlug = entity.Project?.Slug,
                    entity.TargetType,
                    entity.TargetValue,
                    entity.RequestedBy,
                    entity.RequestedFromBranch,
                    entity.Status,
                    entity.ExpiresAt,
                    entity.ReviewComment
                },
                timestamp: now,
                selfApproved: approved && IsOwnRequest(user, entity));
        }

        // SLA clocks are refreshed for one project only when every rule belongs to it. A global rule can touch any project.
        var projects = rules.Select(s => s.ProjectId).Distinct().ToList();
        await SlaRecorder.SaveAsync(db, now, ct, refresh: true, projectId: projects.Count == 1 ? projects[0] : null);
        await transaction.CommitAsync(ct);

        if (approved)
        {
            policyCache.Invalidate();
        }
        licenseEvaluationNotifier?.Requested("PolicyChange");

        return (null, rules.Select(s => ToResponse(s, null)).ToList());
    }

    private static async Task<IResult> DeleteAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        PolicyCache policyCache,
        ILicenseEvaluationNotifier? licenseEvaluationNotifier = null,
        CancellationToken ct = default)
    {
        var entity = await db.Suppressions
            .Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.Id == id, ct);

        if (entity is null)
        {
            return NotFound(id);
        }

        if (Refusal(user, [entity], approving: false) is { } refusal)
        {
            return refusal;
        }

        var now = DateTimeOffset.UtcNow;
        db.Suppressions.Remove(entity);

        AuditLogger.AddEntry(
            db,
            user,
            action: "Suppression.Deleted",
            entityType: EntityType,
            entityId: entity.Id,
            details: new
            {
                entity.ProjectId,
                ProjectSlug = entity.Project?.Slug,
                entity.TargetType,
                entity.TargetValue,
                entity.ReasonType,
                entity.Status,
                entity.ExpiresAt
            },
            timestamp: now);

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await SlaRecorder.SaveAsync(db, now, ct, refresh: true, projectId: entity.ProjectId);
        await ApprovedSuppressions.ReopenEndedAsync(db, entity.ProjectId, now, ct);
        await tx.CommitAsync(ct);
        policyCache.Invalidate();
        licenseEvaluationNotifier?.Requested("PolicyChange");

        return Results.NoContent();
    }

    /// <summary>
    /// Null when the caller may decide on all rules. Each needs the area of its target, and nobody but an Admin approves what they
    /// requested themselves (<c>plan/specs/auditor-roles.md</c>, sections 3.2 and 3.3).
    /// </summary>
    private static IResult? Refusal(ClaimsPrincipal user, IReadOnlyCollection<Suppression> rules, bool approving)
    {
        var foreign = rules.Where(s => !user.CanDecide(s.TargetType)).ToLookup(s => s.TargetType);
        if (foreign.Count > 0)
        {
            return Results.Problem(
                title: "Not your area",
                detail: $"Nothing was changed. {string.Join(" ", foreign.Select(g => $"{Targets(g)} can only be decided by {Reviewers(g.Key)}."))}",
                statusCode: StatusCodes.Status403Forbidden);
        }

        var own = approving && !user.IsInRole(AuthRoles.Admin) ? rules.Where(s => IsOwnRequest(user, s)).ToList() : [];
        return own.Count == 0 ? null : Results.Problem(
            title: "Own request",
            detail: $"Nothing was changed. Another person has to approve {Targets(own)}, because you requested it.",
            statusCode: StatusCodes.Status403Forbidden);

        static string Targets(IEnumerable<Suppression> rules) => string.Join(", ", rules.Select(s => s.TargetValue));
    }

    /// <summary>The name in a rule file is not verified, so such a request belongs to nobody.</summary>
    private static bool IsOwnRequest(ClaimsPrincipal user, Suppression rule) =>
        rule.RequestedFromBranch is null && string.Equals(rule.RequestedBy, AuditLogger.GetActor(user), StringComparison.OrdinalIgnoreCase);

    private static string Reviewers(SuppressionTargetType type) => type switch
    {
        SuppressionTargetType.Cve => "an AppSec Auditor, Auditor or Admin",
        SuppressionTargetType.License => "a License Auditor, Auditor or Admin",
        _ => "an Auditor or Admin"
    };

    private static IResult NotFound(Guid id) =>
        Results.Problem(
            title: "Suppression not found",
            detail: $"Suppression '{id}' was not found.",
            statusCode: StatusCodes.Status404NotFound);
}
