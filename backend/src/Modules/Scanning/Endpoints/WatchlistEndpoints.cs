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
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Contracts;
using TrombaPortal.Modules.Scanning.Services.Watchlist;

namespace TrombaPortal.Modules.Scanning.Endpoints;

internal static class WatchlistEndpoints
{
    private const int MaxEnabledRules = 50;
    private static readonly WatchlistSource[] AllSources =
    [
        WatchlistSource.Nvd,
        WatchlistSource.Euvd,
        WatchlistSource.CisaKev,
        WatchlistSource.EnisaKev
    ];

    public static IEndpointRouteBuilder MapWatchlistEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var rules = endpoints.MapGroup("/api/v1/watchlist-rules").WithTags("Watchlist");

        rules.MapGet("", ListRulesAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ListWatchlistRules")
            .Produces<IReadOnlyList<WatchlistRuleResponse>>(StatusCodes.Status200OK);

        rules.MapPost("", CreateRuleAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("CreateWatchlistRule")
            .Produces<WatchlistRuleResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict);

        rules.MapPut("/{id:guid}", UpdateRuleAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdateWatchlistRule")
            .Produces<WatchlistRuleResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        rules.MapDelete("/{id:guid}", DeleteRuleAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("DeleteWatchlistRule")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        var advisories = endpoints.MapGroup("/api/v1/system-advisories").WithTags("Watchlist");

        advisories.MapGet("", ListAdvisoriesAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ListSystemAdvisories")
            .Produces<SystemAdvisoryPageResponse>(StatusCodes.Status200OK);

        advisories.MapPatch("/{id:guid}", UpdateAdvisoryAsync)
            .RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("UpdateSystemAdvisory")
            .Produces<SystemAdvisoryResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        advisories.MapPost("/{id:guid}/work-item", CreateAdvisoryWorkItemAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("CreateSystemAdvisoryWorkItem")
            .Produces<CreateAdvisoryWorkItemResponse>(StatusCodes.Status201Created)
            .Produces<CreateAdvisoryWorkItemResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status502BadGateway);

        return endpoints;
    }

    private static async Task<IResult> ListRulesAsync(TrombaDbContext db, CancellationToken ct)
    {
        var rules = await db.WatchlistRules
            .AsNoTracking()
            .Include(r => r.SyncStates)
            .OrderBy(r => r.CreatedAt)
            .ThenBy(r => r.Id)
            .ToListAsync(ct);

        var counts = await db.SystemAdvisories
            .AsNoTracking()
            .Where(a => a.MatchedRuleId != null)
            .GroupBy(a => a.MatchedRuleId!.Value)
            .Select(g => new { RuleId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.RuleId, x => x.Count, ct);

        return Results.Ok(rules.Select(r => ToRuleResponse(r, counts.GetValueOrDefault(r.Id))).ToList());
    }

    private static async Task<IResult> CreateRuleAsync(
        CreateWatchlistRuleRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        TimeProvider clock,
        IWatchlistSyncNotifier? notifier = null,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var normalizedKeyword = WatchlistMatcher.NormalizeKeyword(request.Keyword);
        if (normalizedKeyword.Length < 3 || normalizedKeyword.Length > 100)
        {
            errors["keyword"] = ["Keyword must be between 3 and 100 characters after trimming."];
        }

        var normalizedVendor = NormalizeOptionalRefinement(request.Vendor, "vendor", errors);
        var normalizedProduct = NormalizeOptionalRefinement(request.Product, "product", errors);
        var normalizedVersionScope = ValidateVersionScope(request.VersionScope, errors);
        ValidateRuleFields(request.MinSeverity, request.TargetAreaPath, request.TargetTags, errors);
        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        if (await db.WatchlistRules.AsNoTracking().AnyAsync(r => r.Keyword == normalizedKeyword, ct))
        {
            return Results.Problem(
                title: "Duplicate keyword",
                detail: $"A watchlist rule for '{normalizedKeyword}' already exists.",
                statusCode: StatusCodes.Status409Conflict);
        }

        if (request.IsEnabled)
        {
            var enabledCount = await db.WatchlistRules.AsNoTracking().CountAsync(r => r.IsEnabled, ct);
            if (enabledCount >= MaxEnabledRules)
            {
                return Results.Problem(
                    title: "Enabled rule limit reached",
                    detail: $"At most {MaxEnabledRules} watchlist rules can be enabled at a time.",
                    statusCode: StatusCodes.Status409Conflict);
            }
        }

        var now = clock.GetUtcNow();
        var actor = GetActor(user);
        var cleanAreaPath = string.IsNullOrWhiteSpace(request.TargetAreaPath) ? null : request.TargetAreaPath.Trim();
        var cleanTags = FormatTags(request.TargetTags);

        var entity = new WatchlistRule
        {
            Id = Guid.NewGuid(),
            Keyword = normalizedKeyword,
            Vendor = normalizedVendor,
            Product = normalizedProduct,
            VersionScope = normalizedVersionScope,
            MinSeverity = request.MinSeverity,
            RequireKev = request.RequireKev,
            CreateWorkItem = request.CreateWorkItem,
            TargetAreaPath = cleanAreaPath,
            TargetTags = cleanTags,
            IsEnabled = request.IsEnabled,
            StartedAt = now,
            CreatedBy = actor,
            CreatedAt = now,
            UpdatedBy = actor,
            UpdatedAt = now
        };

        db.WatchlistRules.Add(entity);
        AddAudit(db, actor, "WatchlistRule.Created", "WatchlistRule", entity.Id, new
        {
            entity.Keyword,
            entity.Vendor,
            entity.Product,
            entity.VersionScope,
            entity.MinSeverity,
            entity.RequireKev,
            entity.CreateWorkItem,
            entity.TargetAreaPath,
            entity.TargetTags,
            entity.IsEnabled
        }, now);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Results.Problem(
                title: "Duplicate keyword",
                detail: $"A watchlist rule for '{normalizedKeyword}' already exists.",
                statusCode: StatusCodes.Status409Conflict);
        }

        if (entity.IsEnabled)
        {
            notifier?.Requested("WatchlistRuleChanged");
        }

        return Results.Created($"/api/v1/watchlist-rules/{entity.Id}", ToRuleResponse(entity, 0));
    }

    private static async Task<IResult> UpdateRuleAsync(
        Guid id,
        UpdateWatchlistRuleRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        TimeProvider clock,
        IWatchlistSyncNotifier? notifier = null,
        CancellationToken ct = default)
    {
        var entity = await db.WatchlistRules
            .Include(r => r.SyncStates)
            .FirstOrDefaultAsync(r => r.Id == id, ct);

        if (entity is null)
        {
            return Results.Problem(
                title: "Watchlist rule not found",
                detail: $"Watchlist rule '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var normalizedVendor = NormalizeOptionalRefinement(request.Vendor, "vendor", errors);
        var normalizedProduct = NormalizeOptionalRefinement(request.Product, "product", errors);
        var normalizedVersionScope = ValidateVersionScope(request.VersionScope, errors);
        ValidateRuleFields(request.MinSeverity, request.TargetAreaPath, request.TargetTags, errors);
        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        if (!entity.IsEnabled && request.IsEnabled)
        {
            var enabledCount = await db.WatchlistRules.AsNoTracking().CountAsync(r => r.IsEnabled, ct);
            if (enabledCount >= MaxEnabledRules)
            {
                return Results.Problem(
                    title: "Enabled rule limit reached",
                    detail: $"At most {MaxEnabledRules} watchlist rules can be enabled at a time.",
                    statusCode: StatusCodes.Status409Conflict);
            }
        }

        var now = clock.GetUtcNow();
        var actor = GetActor(user);

        // P4-10 §3.1 rule 5 + WL-01 §3.1 rule 4: starts over when enabled again, minimum severity is lowered,
        // "only if exploited" is turned off, or Vendor/Product/VersionScope is cleared or changed to a different value.
        var startsOver = (!entity.IsEnabled && request.IsEnabled)
            || (request.MinSeverity < entity.MinSeverity)
            || (entity.RequireKev && !request.RequireKev)
            || RefinementBroadenedOrChanged(entity.Vendor, normalizedVendor)
            || RefinementBroadenedOrChanged(entity.Product, normalizedProduct)
            || RefinementBroadenedOrChanged(entity.VersionScope, normalizedVersionScope);

        var previous = new
        {
            entity.Vendor,
            entity.Product,
            entity.VersionScope,
            entity.MinSeverity,
            entity.RequireKev,
            entity.CreateWorkItem,
            entity.TargetAreaPath,
            entity.TargetTags,
            entity.IsEnabled
        };

        entity.Vendor = normalizedVendor;
        entity.Product = normalizedProduct;
        entity.VersionScope = normalizedVersionScope;
        entity.MinSeverity = request.MinSeverity;
        entity.RequireKev = request.RequireKev;
        entity.CreateWorkItem = request.CreateWorkItem;
        entity.TargetAreaPath = string.IsNullOrWhiteSpace(request.TargetAreaPath) ? null : request.TargetAreaPath.Trim();
        entity.TargetTags = FormatTags(request.TargetTags);
        entity.IsEnabled = request.IsEnabled;
        entity.UpdatedBy = actor;
        entity.UpdatedAt = now;

        if (startsOver)
        {
            entity.StartedAt = now;
            if (entity.SyncStates.Count > 0)
            {
                db.WatchlistSyncStates.RemoveRange(entity.SyncStates);
                entity.SyncStates.Clear();
            }
        }

        AddAudit(db, actor, "WatchlistRule.Updated", "WatchlistRule", entity.Id, new
        {
            entity.Keyword,
            StartedOver = startsOver,
            Previous = previous,
            Current = new
            {
                entity.Vendor,
                entity.Product,
                entity.VersionScope,
                entity.MinSeverity,
                entity.RequireKev,
                entity.CreateWorkItem,
                entity.TargetAreaPath,
                entity.TargetTags,
                entity.IsEnabled
            }
        }, now);

        await db.SaveChangesAsync(ct);

        if (startsOver && entity.IsEnabled)
        {
            notifier?.Requested("WatchlistRuleChanged");
        }

        var advisoryCount = await db.SystemAdvisories.AsNoTracking().CountAsync(a => a.MatchedRuleId == id, ct);
        return Results.Ok(ToRuleResponse(entity, advisoryCount));
    }

    private static async Task<IResult> DeleteRuleAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct = default)
    {
        var entity = await db.WatchlistRules.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(
                title: "Watchlist rule not found",
                detail: $"Watchlist rule '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var now = clock.GetUtcNow();
        var actor = GetActor(user);

        // MatchedRuleId FK is ON DELETE SET NULL so advisories, notes and work items are kept (§3.1 rule 4).
        db.WatchlistRules.Remove(entity);
        AddAudit(db, actor, "WatchlistRule.Deleted", "WatchlistRule", entity.Id, new
        {
            entity.Keyword
        }, now);

        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> ListAdvisoriesAsync(
        TrombaDbContext db,
        SystemAdvisoryStatus? status = null,
        FindingSeverity? severity = null,
        bool? exploited = null,
        Guid? ruleId = null,
        SystemAdvisoryVersionMatch? versionMatch = null,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var size = Math.Clamp(pageSize ?? 50, 1, 200);
        var pageNum = Math.Clamp(page ?? 1, 1, int.MaxValue / size);

        var query = db.SystemAdvisories.AsNoTracking().AsQueryable();

        if (status.HasValue) query = query.Where(a => a.Status == status.Value);
        if (severity.HasValue) query = query.Where(a => a.Severity == severity.Value);
        if (exploited.HasValue) query = query.Where(a => a.IsKev == exploited.Value);
        if (ruleId.HasValue) query = query.Where(a => a.MatchedRuleId == ruleId.Value);
        if (versionMatch.HasValue) query = query.Where(a => a.VersionMatch == versionMatch.Value);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            var pattern = $"%{EscapeLike(term)}%";
            query = query.Where(a =>
                EF.Functions.ILike(a.ExternalId, pattern, "\\")
                || EF.Functions.ILike(a.Title, pattern, "\\")
                || (a.Summary != null && EF.Functions.ILike(a.Summary, pattern, "\\"))
                || (a.Vendor != null && EF.Functions.ILike(a.Vendor, pattern, "\\"))
                || (a.Product != null && EF.Functions.ILike(a.Product, pattern, "\\"))
                || EF.Functions.ILike(a.MatchedKeyword, pattern, "\\")
                || a.Aliases.Any(al => EF.Functions.ILike(al, pattern, "\\")));
        }

        var totalCount = await query.CountAsync(ct);
        var rows = await query
            .OrderByDescending(a => a.FirstSeenAt)
            .ThenByDescending(a => a.Id)
            .Skip((pageNum - 1) * size)
            .Take(size)
            .ToListAsync(ct);

        return Results.Ok(new SystemAdvisoryPageResponse(
            rows.Select(ToAdvisoryResponse).ToList(),
            pageNum,
            size,
            totalCount));
    }

    private static async Task<IResult> UpdateAdvisoryAsync(
        Guid id,
        UpdateSystemAdvisoryRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct = default)
    {
        var entity = await db.SystemAdvisories.FirstOrDefaultAsync(a => a.Id == id, ct);
        if (entity is null)
        {
            return Results.Problem(
                title: "System advisory not found",
                detail: $"System advisory '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (request.Status == SystemAdvisoryStatus.TicketCreated)
        {
            errors["status"] = ["Status can only be set to New, Acknowledged, or Dismissed."];
        }

        if (request.Notes is not null && request.Notes.Trim().Length > 4000)
        {
            errors["notes"] = ["Notes must be 4,000 characters or fewer."];
        }

        var nextNotes = request.Notes is not null
            ? (string.IsNullOrWhiteSpace(request.Notes) ? null : request.Notes.Trim())
            : entity.Notes;

        if ((request.Status ?? entity.Status) == SystemAdvisoryStatus.Dismissed && string.IsNullOrWhiteSpace(nextNotes))
        {
            errors["notes"] = ["Notes are required when dismissing an advisory."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var statusChanged = request.Status.HasValue && request.Status.Value != entity.Status;
        if (statusChanged && !string.IsNullOrWhiteSpace(entity.WorkItemId))
        {
            return Results.Problem(
                title: "Status locked by work item",
                detail: "Status cannot be changed after a work item has been created.",
                statusCode: StatusCodes.Status409Conflict);
        }

        var notesChanged = request.Notes is not null && !string.Equals(entity.Notes, nextNotes, StringComparison.Ordinal);
        var now = clock.GetUtcNow();
        var actor = GetActor(user);

        if (statusChanged)
        {
            var previousStatus = entity.Status;
            entity.Status = request.Status!.Value;
            AddAudit(db, actor, "SystemAdvisory.StatusChanged", "SystemAdvisory", entity.Id, new
            {
                entity.ExternalId,
                From = previousStatus.ToString(),
                To = entity.Status.ToString(),
                Notes = nextNotes
            }, now);
        }

        if (notesChanged)
        {
            entity.Notes = nextNotes;
            AddAudit(db, actor, "SystemAdvisory.NotesChanged", "SystemAdvisory", entity.Id, new
            {
                entity.ExternalId,
                Status = entity.Status.ToString()
            }, now);
        }

        if (statusChanged || notesChanged)
        {
            entity.UpdatedBy = actor;
            entity.UpdatedAt = now;
            await db.SaveChangesAsync(ct);
        }

        return Results.Ok(ToAdvisoryResponse(entity));
    }

    private static async Task<IResult> CreateAdvisoryWorkItemAsync(
        Guid id,
        ClaimsPrincipal user,
        AzureDevOpsConnector connector,
        CancellationToken ct = default)
    {
        try
        {
            var result = await connector.CreateWorkItemForAdvisoryAsync(id, GetActor(user), ct);
            if (result.NotFoundDetail is not null)
            {
                return Results.Problem(
                    title: "System advisory not found",
                    detail: result.NotFoundDetail,
                    statusCode: StatusCodes.Status404NotFound);
            }

            if (result.NotConfiguredDetail is not null)
            {
                return Results.Problem(
                    title: "Azure DevOps not configured",
                    detail: result.NotConfiguredDetail,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var response = result.Response!;
            return response.AlreadyExisted
                ? Results.Ok(response)
                : Results.Created($"/api/v1/system-advisories/{id}/work-item", response);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Results.Problem(
                title: "Azure DevOps work item creation failed",
                detail: "Check the global Azure DevOps destination, credentials and work item permissions.",
                statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static string? NormalizeOptionalRefinement(
        string? raw,
        string fieldName,
        Dictionary<string, string[]> errors)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var normalized = WatchlistMatcher.NormalizeKeyword(raw);
        if (normalized.Length < 2 || normalized.Length > 100)
        {
            errors[fieldName] = [$"{char.ToUpperInvariant(fieldName[0])}{fieldName[1..]} must be between 2 and 100 characters after trimming."];
            return null;
        }
        return normalized;
    }

    private static string? ValidateVersionScope(string? raw, Dictionary<string, string[]> errors)
    {
        if (!WatchlistVersionScope.TryParse(raw, out var parsed, out var error))
        {
            errors["versionScope"] = [error!];
            return null;
        }
        return parsed?.Normalized;
    }

    private static bool RefinementBroadenedOrChanged(string? before, string? after) =>
        before is not null && !string.Equals(before, after, StringComparison.Ordinal);

    private static void ValidateRuleFields(
        FindingSeverity minSeverity,
        string? targetAreaPath,
        string? targetTags,
        Dictionary<string, string[]> errors)
    {
        if (minSeverity is not (FindingSeverity.Low or FindingSeverity.Medium or FindingSeverity.High or FindingSeverity.Critical))
        {
            errors["minSeverity"] = ["Minimum severity must be Low, Medium, High, or Critical."];
        }

        if (!string.IsNullOrWhiteSpace(targetAreaPath) && targetAreaPath.Trim().Length > 400)
        {
            errors["targetAreaPath"] = ["Target area path must be 400 characters or fewer."];
        }

        if (!string.IsNullOrWhiteSpace(targetTags))
        {
            var parsed = WatchlistTags.Parse(targetTags);
            if (parsed.Count > WatchlistTags.MaxTags)
            {
                errors["targetTags"] = [$"At most {WatchlistTags.MaxTags} tags are allowed."];
            }
            else if (parsed.Any(t => t.Length > WatchlistTags.MaxTagLength))
            {
                errors["targetTags"] = [$"Each tag must be {WatchlistTags.MaxTagLength} characters or fewer."];
            }
            else if (string.Join("; ", parsed).Length > 400)
            {
                errors["targetTags"] = ["Target tags must be 400 characters or fewer in total."];
            }
        }
    }

    private static string? FormatTags(string? raw)
    {
        var parsed = WatchlistTags.Parse(raw);
        return parsed.Count == 0 ? null : string.Join("; ", parsed);
    }

    private static WatchlistRuleResponse ToRuleResponse(WatchlistRule rule, int advisoryCount)
    {
        var stateBySource = rule.SyncStates.ToDictionary(s => s.Source);
        var states = AllSources
            .Select(src => stateBySource.TryGetValue(src, out var s)
                ? new WatchlistRuleSyncStateResponse(src, s.LastSucceededAt, s.LastError, s.LastErrorAt)
                : new WatchlistRuleSyncStateResponse(src, null, null, null))
            .ToList();

        return new WatchlistRuleResponse(
            rule.Id,
            rule.Keyword,
            rule.Vendor,
            rule.Product,
            rule.VersionScope,
            rule.MinSeverity,
            rule.RequireKev,
            rule.CreateWorkItem,
            rule.TargetAreaPath,
            rule.TargetTags,
            rule.IsEnabled,
            rule.StartedAt,
            rule.CreatedBy,
            rule.CreatedAt,
            rule.UpdatedBy,
            rule.UpdatedAt,
            advisoryCount,
            states);
    }

    private static SystemAdvisoryResponse ToAdvisoryResponse(SystemAdvisory advisory)
    {
        var links = new List<SystemAdvisoryLink>();
        var seenUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var id in advisory.Aliases.Prepend(advisory.ExternalId))
        {
            var norm = SystemAdvisoryIds.Normalize(id);
            if (norm is null) continue;
            var source = SystemAdvisoryIds.ReferenceSourceName(norm);
            var url = SystemAdvisoryIds.ReferenceUrl(norm);
            if (source is not null && url is not null
                && Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
                && seenUrls.Add(url))
            {
                links.Add(new SystemAdvisoryLink(source, url));
            }
        }

        string? safeWorkItemUrl = !string.IsNullOrWhiteSpace(advisory.WorkItemUrl)
            && Uri.TryCreate(advisory.WorkItemUrl, UriKind.Absolute, out var wiUri)
            && wiUri.Scheme == Uri.UriSchemeHttps
                ? advisory.WorkItemUrl
                : null;

        return new SystemAdvisoryResponse(
            advisory.Id,
            advisory.ExternalId,
            advisory.Aliases,
            advisory.Title,
            advisory.Summary,
            advisory.Vendor,
            advisory.Product,
            advisory.AffectedVersions,
            advisory.VersionMatch,
            advisory.Severity,
            advisory.CvssScore,
            advisory.IsKev,
            advisory.ExploitedSince,
            advisory.Sources,
            advisory.PublishedAt,
            advisory.Status,
            advisory.Notes,
            advisory.WorkItemId,
            safeWorkItemUrl,
            advisory.MatchedRuleId,
            advisory.MatchedKeyword,
            advisory.FirstSeenAt,
            advisory.LastSeenAt,
            advisory.UpdatedBy,
            advisory.UpdatedAt,
            links);
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("%", "\\%", StringComparison.Ordinal)
             .Replace("_", "\\_", StringComparison.Ordinal);

    private static string GetActor(ClaimsPrincipal user) =>
        user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static void AddAudit(
        TrombaDbContext db,
        string actor,
        string action,
        string entityType,
        Guid entityId,
        object details,
        DateTimeOffset timestamp) =>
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
