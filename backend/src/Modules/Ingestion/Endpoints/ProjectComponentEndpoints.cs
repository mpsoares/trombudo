using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class ProjectComponentEndpoints
{
    private const int MaxBulkComponentIds = 500;
    private const int MaxReasonLength = 1000;

    public static IEndpointRouteBuilder MapProjectComponentEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/projects/{id:guid}/components", ListComponentsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectComponents")
            .WithTags("Ingestion")
            .Produces<ProjectComponentListResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPut("/api/v1/projects/{id:guid}/components/classification", SetClassificationAsync)
            .RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("SetProjectComponentClassification")
            .WithTags("Ingestion")
            .Produces<IReadOnlyList<ProjectComponentItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/findings/{findingId:guid}/components", GetFindingComponentsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetFindingComponents")
            .WithTags("Ingestion")
            .Produces<IReadOnlyList<FindingComponentDetailRef>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> ListComponentsAsync(
        Guid id,
        TrombaDbContext db,
        string? status = null,
        string? classification = null,
        string? solution = null,
        CancellationToken ct = default)
    {
        var projectExists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!projectExists)
        {
            return ProjectNotFound(id);
        }

        var statusFilter = (status ?? "active").Trim().ToLowerInvariant();
        if (statusFilter is not ("active" or "removed" or "all"))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["status"] = ["Status must be one of: active, removed, all."]
            });
        }

        HashSet<ComponentClassification>? classFilter = null;
        if (!string.IsNullOrWhiteSpace(classification))
        {
            classFilter = [];
            foreach (var raw in classification.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (raw.Equals("production", StringComparison.OrdinalIgnoreCase))
                {
                    classFilter.Add(ComponentClassification.Production);
                }
                else if (raw.Equals("test", StringComparison.OrdinalIgnoreCase))
                {
                    classFilter.Add(ComponentClassification.Test);
                }
                else if (raw.Equals("devonly", StringComparison.OrdinalIgnoreCase)
                    || raw.Equals("dev-only", StringComparison.OrdinalIgnoreCase))
                {
                    classFilter.Add(ComponentClassification.DevOnly);
                }
                else
                {
                    return Results.ValidationProblem(new Dictionary<string, string[]>
                    {
                        ["classification"] = [$"Unknown classification '{raw}'. Allowed: Production, Test, DevOnly."]
                    });
                }
            }
        }

        var query = db.ProjectComponents
            .AsNoTracking()
            .Where(c => c.ProjectId == id);

        if (statusFilter == "active")
        {
            query = query.Where(c => c.Status == ComponentStatus.Active);
        }
        else if (statusFilter == "removed")
        {
            query = query.Where(c => c.Status == ComponentStatus.Removed);
        }

        if (classFilter is { Count: > 0 })
        {
            query = query.Where(c => classFilter.Contains(c.EffectiveClassification));
        }

        if (!string.IsNullOrWhiteSpace(solution))
        {
            var sol = solution.Trim();
            if (sol == "-")
            {
                query = query.Where(c => c.SolutionPaths.Length == 0);
            }
            else
            {
                query = query.Where(c => c.SolutionPaths.Contains(sol));
            }
        }

        var components = await query.ToListAsync(ct);
        var items = await BuildComponentItemsAsync(db, components, ct);

        var solutions = components
            .SelectMany(c => c.SolutionPaths)
            .GroupBy(s => s, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ProjectComponentSolutionSummary(g.First(), g.Count()))
            .OrderBy(s => s.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return Results.Ok(new ProjectComponentListResponse(items, solutions, await BuildGroupsAsync(db, components, ct)));
    }

    private static async Task<IReadOnlyList<ProjectComponentGroupSummary>> BuildGroupsAsync(
        TrombaDbContext db, IReadOnlyList<ProjectComponent> components, CancellationToken ct)
    {
        var ids = components.Select(c => c.Id).ToArray();
        var openFindings = (await db.FindingComponents.AsNoTracking()
                .Where(fc => ids.Contains(fc.ComponentId) && fc.Finding.Status == FindingStatus.Open)
                .Select(fc => new { fc.ComponentId, fc.FindingId })
                .ToListAsync(ct))
            .ToLookup(fc => fc.ComponentId, fc => fc.FindingId);

        return components
            .Where(c => c.Kind != ComponentKind.Unattributed)
            .SelectMany(c => (c.SolutionPaths.Length > 0 ? c.SolutionPaths : [c.WorkspaceRoot ?? string.Empty])
                .Select(path => (Path: path, c.Id)))
            .GroupBy(x => x.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ProjectComponentGroupSummary(g.Key, g.Count(), g.SelectMany(x => openFindings[x.Id]).Distinct().Count()))
            .OrderBy(g => g.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static async Task<IResult> SetClassificationAsync(
        Guid id,
        SetComponentClassificationRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (request.ComponentIds is null || request.ComponentIds.Count == 0)
        {
            errors[nameof(request.ComponentIds)] = ["At least one component ID is required."];
        }
        else if (request.ComponentIds.Count > MaxBulkComponentIds)
        {
            errors[nameof(request.ComponentIds)] = [$"At most {MaxBulkComponentIds} component IDs may be updated at once."];
        }

        if (request.Classification.HasValue && !Enum.IsDefined(request.Classification.Value))
        {
            errors[nameof(request.Classification)] = ["Classification must be Production, Test, or DevOnly."];
        }

        var trimmedReason = string.IsNullOrWhiteSpace(request.Reason) ? null : request.Reason.Trim();
        if (request.Classification.HasValue && string.IsNullOrEmpty(trimmedReason))
        {
            errors[nameof(request.Reason)] = ["A reason is required when setting a classification override."];
        }
        else if (trimmedReason is not null && trimmedReason.Length > MaxReasonLength)
        {
            errors[nameof(request.Reason)] = [$"Reason must be {MaxReasonLength} characters or fewer."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var requestedIds = request.ComponentIds!.Distinct().ToArray();

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Serialize with concurrent scan ingest on this project (§5.2).
        var lockedProjectId = await db.Database
            .SqlQuery<Guid>($"""SELECT "Id" AS "Value" FROM projects WHERE "Id" = {id} FOR UPDATE""")
            .FirstOrDefaultAsync(ct);

        if (lockedProjectId == Guid.Empty)
        {
            await tx.RollbackAsync(ct);
            return ProjectNotFound(id);
        }

        var project = await db.Projects.FirstAsync(p => p.Id == id, ct);

        var targets = await db.ProjectComponents
            .Where(c => c.ProjectId == id && requestedIds.Contains(c.Id))
            .ToListAsync(ct);

        if (targets.Count != requestedIds.Length)
        {
            await tx.RollbackAsync(ct);
            return Results.Problem(
                title: "Component not found",
                detail: "One or more requested components were not found in this project.",
                statusCode: StatusCodes.Status404NotFound);
        }

        if (targets.Any(c => c.Kind == ComponentKind.Unattributed))
        {
            await tx.RollbackAsync(ct);
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(request.ComponentIds)] = ["The Unattributed component cannot be reclassified."]
            });
        }

        var now = DateTimeOffset.UtcNow;
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

        var changed = new List<(ProjectComponent Component, ComponentClassification FromEffective)>();
        foreach (var comp in targets)
        {
            // Idempotent: setting the current override value writes nothing and no audit row (§5.2).
            if (comp.ClassificationOverride == request.Classification)
            {
                continue;
            }

            var fromEffective = comp.EffectiveClassification;
            comp.ClassificationOverride = request.Classification;
            if (request.Classification.HasValue)
            {
                comp.OverrideReason = trimmedReason;
                comp.OverriddenBy = actor;
                comp.OverriddenAt = now;
            }
            else
            {
                comp.OverrideReason = null;
                comp.OverriddenBy = null;
                comp.OverriddenAt = null;
            }

            comp.RecomputeEffectiveClassification();
            changed.Add((comp, fromEffective));
        }

        if (changed.Count > 0)
        {
            var changedIds = changed.Select(x => x.Component.Id).ToArray();

            // Load active components of the project with their updated classifications.
            var allActiveComponents = await db.ProjectComponents
                .Where(c => c.ProjectId == id && c.Status == ComponentStatus.Active)
                .ToListAsync(ct);
            var activeClassById = allActiveComponents.ToDictionary(c => c.Id, c => c.EffectiveClassification);
            foreach (var (comp, _) in changed)
            {
                if (comp.Status == ComponentStatus.Active)
                {
                    activeClassById[comp.Id] = comp.EffectiveClassification;
                }
            }

            // Recompute IsNonProduction & SlaCountedSince for every finding linked to any changed component (§3.3.4, §3.5.3).
            var affectedFindingIds = await db.FindingComponents
                .AsNoTracking()
                .Where(fc => changedIds.Contains(fc.ComponentId))
                .Select(fc => fc.FindingId)
                .Distinct()
                .ToArrayAsync(ct);

            var openNonProdChangedFindingIds = new HashSet<Guid>();
            var findingLinksByFinding = new Dictionary<Guid, List<Guid>>();

            if (affectedFindingIds.Length > 0)
            {
                var affectedFindings = await db.Findings
                    .Where(f => affectedFindingIds.Contains(f.Id))
                    .ToListAsync(ct);

                var allLinks = await db.FindingComponents
                    .AsNoTracking()
                    .Where(fc => affectedFindingIds.Contains(fc.FindingId))
                    .Select(fc => new { fc.FindingId, fc.ComponentId })
                    .ToListAsync(ct);

                foreach (var link in allLinks)
                {
                    if (!findingLinksByFinding.TryGetValue(link.FindingId, out var list))
                    {
                        list = [];
                        findingLinksByFinding[link.FindingId] = list;
                    }
                    list.Add(link.ComponentId);
                }

                foreach (var finding in affectedFindings)
                {
                    var wasNonProd = finding.IsNonProduction;
                    var wasExcluded = wasNonProd && !project.SlaIncludesNonProduction;

                    var linkedIds = findingLinksByFinding.GetValueOrDefault(finding.Id, []);
                    var linkedClasses = linkedIds
                        .Where(activeClassById.ContainsKey)
                        .Select(cid => activeClassById[cid]);

                    finding.IsNonProduction = ComponentIngestion.ComputeIsNonProduction(linkedClasses);
                    var isExcludedNow = finding.IsNonProduction && !project.SlaIncludesNonProduction;

                    if (finding.Status != FindingStatus.Resolved && wasNonProd != finding.IsNonProduction)
                    {
                        openNonProdChangedFindingIds.Add(finding.Id);
                    }

                    if (!isExcludedNow && (wasExcluded || finding.SlaCountedSince is null))
                    {
                        finding.SlaCountedSince = now;
                    }
                }
            }

            // Recompute package-level scope on ProjectDependencies for packages in changed components (§3.3.5).
            var affectedPackageIds = await db.ComponentDependencies
                .AsNoTracking()
                .Where(cd => changedIds.Contains(cd.ComponentId))
                .Select(cd => cd.PackageId)
                .Distinct()
                .ToArrayAsync(ct);

            if (affectedPackageIds.Length > 0)
            {
                var activeIds = activeClassById.Keys.ToArray();
                var compDeps = await db.ComponentDependencies
                    .AsNoTracking()
                    .Where(cd => activeIds.Contains(cd.ComponentId) && affectedPackageIds.Contains(cd.PackageId))
                    .Select(cd => new { cd.PackageId, cd.ComponentId, cd.IsDev })
                    .ToListAsync(ct);

                var byPkg = compDeps.GroupBy(cd => cd.PackageId).ToDictionary(g => g.Key, g => g.ToList());
                var projDeps = await db.ProjectDependencies
                    .Where(d => d.ProjectId == id && affectedPackageIds.Contains(d.PackageId))
                    .ToListAsync(ct);

                foreach (var dep in projDeps)
                {
                    if (!byPkg.TryGetValue(dep.PackageId, out var occurrences)) continue;
                    var (isTest, isDev) = ComponentIngestion.DerivePackageScope(
                        occurrences.Select(o => (activeClassById[o.ComponentId], o.IsDev)));
                    dep.IsTestProject = isTest;
                    dep.IsDev = isDev;
                }
            }

            // Write one audit row per changed component (§8).
            foreach (var (comp, fromEffective) in changed)
            {
                var compAffectedOpen = findingLinksByFinding
                    .Count(kvp => openNonProdChangedFindingIds.Contains(kvp.Key) && kvp.Value.Contains(comp.Id));

                db.AuditLogs.Add(new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Actor = actor,
                    Action = "ProjectComponent.ClassificationChanged",
                    EntityType = "ProjectComponent",
                    EntityId = comp.Id.ToString(),
                    DetailsJson = JsonSerializer.Serialize(new
                    {
                        ProjectId = id,
                        comp.Path,
                        From = fromEffective.ToString(),
                        To = comp.EffectiveClassification.ToString(),
                        Override = comp.ClassificationOverride?.ToString(),
                        Reason = trimmedReason,
                        AffectedOpenFindings = compAffectedOpen
                    }),
                    Timestamp = now
                });
            }

            await SlaRecorder.SaveAsync(db, now, ct);
        }

        await tx.CommitAsync(ct);

        var updatedItems = await BuildComponentItemsAsync(db, targets, ct);
        return Results.Ok(updatedItems);
    }

    private static async Task<IResult> GetFindingComponentsAsync(
        Guid id,
        Guid findingId,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var findingExists = await db.Findings.AsNoTracking()
            .AnyAsync(f => f.Id == findingId && f.ProjectId == id, ct);
        if (!findingExists)
        {
            return Results.Problem(
                title: "Finding not found",
                detail: $"Finding '{findingId}' for project '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var rows = await db.FindingComponents
            .AsNoTracking()
            .Where(fc => fc.FindingId == findingId && fc.Component.ProjectId == id)
            .Select(fc => new
            {
                fc.Component.Id,
                fc.Component.Path,
                fc.Component.Name,
                fc.Component.EffectiveClassification,
                fc.IsDirect,
                fc.Component.SolutionPaths
            })
            .ToListAsync(ct);

        var result = rows
            .OrderByDescending(r => r.IsDirect)
            .ThenBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
            .Select(r => new FindingComponentDetailRef(
                r.Id, r.Path, r.Name, r.EffectiveClassification, r.IsDirect, r.SolutionPaths))
            .ToList();

        return Results.Ok<IReadOnlyList<FindingComponentDetailRef>>(result);
    }

    internal static async Task<IReadOnlyList<ProjectComponentItem>> BuildComponentItemsAsync(
        TrombaDbContext db,
        IReadOnlyList<ProjectComponent> components,
        CancellationToken ct)
    {
        if (components.Count == 0)
        {
            return [];
        }

        var ids = components.Select(c => c.Id).ToArray();

        var pkgCounts = await db.ComponentDependencies
            .AsNoTracking()
            .Where(cd => ids.Contains(cd.ComponentId))
            .GroupBy(cd => cd.ComponentId)
            .Select(g => new { ComponentId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.ComponentId, x => x.Count, ct);

        var openRows = await db.FindingComponents
            .AsNoTracking()
            .Where(fc => ids.Contains(fc.ComponentId) && fc.Finding.Status == FindingStatus.Open)
            .Select(fc => new { fc.ComponentId, fc.Finding.Severity, fc.Finding.IsKev, fc.Finding.Type })
            .ToListAsync(ct);

        var countsByComp = new Dictionary<Guid, ComponentFindingCounts>();
        foreach (var group in openRows.GroupBy(r => r.ComponentId))
        {
            int critical = 0, high = 0, medium = 0, low = 0, unknown = 0, kev = 0, license = 0;
            foreach (var r in group)
            {
                switch (r.Severity)
                {
                    case FindingSeverity.Critical: critical++; break;
                    case FindingSeverity.High: high++; break;
                    case FindingSeverity.Medium: medium++; break;
                    case FindingSeverity.Low: low++; break;
                    default: unknown++; break;
                }
                if (r.IsKev) kev++;
                if (r.Type == FindingType.License) license++;
            }

            countsByComp[group.Key] = new ComponentFindingCounts(critical, high, medium, low, unknown, kev, license);
        }

        return components
            .OrderBy(c => c.SolutionPaths.Length == 0 ? 1 : 0)
            .ThenBy(c => c.SolutionPaths.Length > 0 ? c.SolutionPaths[0] : string.Empty, StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .Select(c => new ProjectComponentItem(
                Id: c.Id,
                Path: c.Path,
                Kind: c.Kind,
                Ecosystem: c.Ecosystem,
                Name: c.Name,
                SolutionPaths: c.SolutionPaths,
                WorkspaceRoot: c.WorkspaceRoot,
                Suggested: c.SuggestedClassification,
                SuggestedReason: c.SuggestedReason,
                Override: c.ClassificationOverride,
                OverrideReason: c.OverrideReason,
                OverriddenBy: c.OverriddenBy,
                OverriddenAt: c.OverriddenAt,
                Effective: c.EffectiveClassification,
                Status: c.Status,
                LastSeenAt: c.LastSeenAt,
                LastBaselineScanAt: c.LastBaselineScanAt,
                PackageCount: pkgCounts.GetValueOrDefault(c.Id, 0),
                OpenFindings: countsByComp.GetValueOrDefault(c.Id, ComponentFindingCounts.Empty)))
            .ToList();
    }

    internal static async Task<Dictionary<Guid, (IReadOnlyList<FindingComponentRef> Top, int Total)>> LoadFindingComponentsAsync(
        TrombaDbContext db,
        Guid[] findingIds,
        CancellationToken ct)
    {
        if (findingIds.Length == 0)
        {
            return [];
        }

        var rows = await db.FindingComponents
            .AsNoTracking()
            .Where(fc => findingIds.Contains(fc.FindingId))
            .Select(fc => new
            {
                fc.FindingId,
                fc.Component.Id,
                fc.Component.Path,
                fc.Component.Name,
                fc.Component.EffectiveClassification,
                fc.IsDirect
            })
            .ToListAsync(ct);

        return rows
            .GroupBy(r => r.FindingId)
            .ToDictionary(
                g => g.Key,
                g =>
                {
                    var ordered = g
                        .OrderByDescending(r => r.IsDirect)
                        .ThenBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    IReadOnlyList<FindingComponentRef> top = ordered
                        .Take(5)
                        .Select(r => new FindingComponentRef(r.Id, r.Path, r.Name, r.EffectiveClassification, r.IsDirect))
                        .ToList();
                    return (top, ordered.Count);
                });
    }

    internal static bool TryParseComponentIds(string? raw, out Guid[]? ids, out string? error)
    {
        ids = null;
        error = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var parts = raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return true;
        }

        var parsed = new List<Guid>(parts.Length);
        foreach (var part in parts)
        {
            if (!Guid.TryParse(part, out var guid))
            {
                error = $"Invalid component ID '{part}'.";
                return false;
            }
            parsed.Add(guid);
        }

        ids = parsed.Distinct().ToArray();
        return true;
    }

    internal static bool TryParseNonProduction(string? raw, out string mode, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            mode = "include";
            return true;
        }

        mode = raw.Trim().ToLowerInvariant();
        if (mode is "include" or "exclude" or "only")
        {
            return true;
        }

        error = "nonProduction must be one of: include, exclude, only.";
        return false;
    }

    private static IResult ProjectNotFound(Guid id) =>
        Results.Problem(
            title: "Project not found",
            detail: $"Project '{id}' was not found.",
            statusCode: StatusCodes.Status404NotFound);
}
