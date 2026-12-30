using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

public sealed record RemediationProjectOption(Guid Id, string Slug, string Name);

public sealed record RemediationComponentOption(Guid Id, string Path, string Name, string Classification);

public sealed record RemediationPlanFacets(
    IReadOnlyList<RemediationProjectOption> Projects,
    IReadOnlyList<RemediationComponentOption> Components,
    IReadOnlyList<string> Ecosystems);

public sealed record RemediationPlanResponse(
    RemediationPlanSummary Summary,
    RemediationPlanFacets Facets,
    IReadOnlyList<RemediationPackageItem> Items,
    bool HasNvdRatings,
    string? NvdNotice,
    int Page,
    int PageSize,
    int TotalPackages);

public static class RemediationPlanEndpoints
{
    public static IEndpointRouteBuilder MapRemediationPlanEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/projects/{projectId:guid}/remediation-plan", GetProjectRemediationPlanAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithTags("Reports Workspace")
            .WithName("GetProjectRemediationPlan")
            .WithSummary("Get the package-grouped interactive remediation plan for a single project.")
            .Produces<RemediationPlanResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/remediation-plan", GetGlobalRemediationPlanAsync)
            .RequireAuthorization(AuthPolicies.RequireAnyAuditor)
            .WithTags("Reports Workspace")
            .WithName("GetGlobalRemediationPlan")
            .WithSummary("Get the package-grouped interactive remediation plan across active projects (Auditors and Admins).")
            .Produces<RemediationPlanResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> GetProjectRemediationPlanAsync(
        Guid projectId,
        [FromQuery] Guid? componentId,
        [FromQuery] string? classification,
        [FromQuery] string? status,
        [FromQuery] FindingSeverity? severity,
        [FromQuery] bool? isKev,
        [FromQuery] string? reachability,
        [FromQuery] string? upgradeType,
        [FromQuery] bool? includeDev,
        [FromQuery] bool? includeTest,
        [FromQuery] bool? includeExcluded,
        [FromQuery] string? search,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == projectId, ct);
        if (!exists)
        {
            return Results.Problem(
                title: "Project not found",
                detail: $"Project '{projectId}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        return await BuildResponseAsync(
            projectId: projectId,
            groupId: null,
            tier: null,
            team: null,
            componentId: componentId,
            classification: classification,
            status: status,
            severity: severity,
            isKev: isKev,
            reachability: reachability,
            upgradeType: upgradeType,
            includeDev: includeDev ?? true,
            includeTest: includeTest ?? true,
            includeExcluded: includeExcluded ?? true,
            search: search,
            page: page ?? 1,
            pageSize: pageSize ?? 50,
            user: user,
            db: db,
            ct: ct);
    }

    private static Task<IResult> GetGlobalRemediationPlanAsync(
        [FromQuery] Guid? projectId,
        [FromQuery] Guid? groupId,
        [FromQuery] ProjectCriticalityTier? tier,
        [FromQuery] string? team,
        [FromQuery] Guid? componentId,
        [FromQuery] string? classification,
        [FromQuery] string? status,
        [FromQuery] FindingSeverity? severity,
        [FromQuery] bool? isKev,
        [FromQuery] string? reachability,
        [FromQuery] string? upgradeType,
        [FromQuery] bool? includeDev,
        [FromQuery] bool? includeTest,
        [FromQuery] bool? includeExcluded,
        [FromQuery] string? search,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct) =>
        BuildResponseAsync(
            projectId: projectId,
            groupId: groupId,
            tier: tier,
            team: team,
            componentId: componentId,
            classification: classification,
            status: status,
            severity: severity,
            isKev: isKev,
            reachability: reachability,
            upgradeType: upgradeType,
            includeDev: includeDev ?? true,
            includeTest: includeTest ?? true,
            includeExcluded: includeExcluded ?? true,
            search: search,
            page: page ?? 1,
            pageSize: pageSize ?? 50,
            user: user,
            db: db,
            ct: ct);

    private static async Task<IResult> BuildResponseAsync(
        Guid? projectId,
        Guid? groupId,
        ProjectCriticalityTier? tier,
        string? team,
        Guid? componentId,
        string? classification,
        string? status,
        FindingSeverity? severity,
        bool? isKev,
        string? reachability,
        string? upgradeType,
        bool includeDev,
        bool includeTest,
        bool includeExcluded,
        string? search,
        int page,
        int pageSize,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);

        FindingStatus? parsedStatus = FindingStatus.Open;
        if (!string.IsNullOrWhiteSpace(status))
        {
            var trimmed = status.Trim();
            if (trimmed.Equals("All", StringComparison.OrdinalIgnoreCase))
            {
                parsedStatus = null;
            }
            else if (Enum.TryParse<FindingStatus>(trimmed, ignoreCase: true, out var st))
            {
                parsedStatus = st;
            }
            else
            {
                errors["status"] = ["Status must be Open, Suppressed, Resolved, or All."];
            }
        }

        string? normalizedClassification = null;
        if (!string.IsNullOrWhiteSpace(classification))
        {
            if (Enum.TryParse<ComponentClassification>(classification.Trim(), ignoreCase: true, out var cls))
            {
                normalizedClassification = cls.ToString();
            }
            else
            {
                errors["classification"] = ["Classification must be Production, Test, or DevOnly."];
            }
        }

        string? normalizedReachability = null;
        if (!string.IsNullOrWhiteSpace(reachability))
        {
            var r = reachability.Trim().ToLowerInvariant();
            if (r is "reachable" or "unreachable" or "unknown")
            {
                normalizedReachability = r;
            }
            else
            {
                errors["reachability"] = ["Reachability must be reachable, unreachable, or unknown."];
            }
        }

        string? normalizedUpgrade = null;
        if (!string.IsNullOrWhiteSpace(upgradeType))
        {
            normalizedUpgrade = upgradeType.Trim().ToLowerInvariant() switch
            {
                "quickwin" or "quick-win" or "quick win" => "QuickWin",
                "majorupgrade" or "major-upgrade" or "major upgrade" => "MajorUpgrade",
                "upgrade" => "Upgrade",
                "nofix" or "no-fix" or "no fix" => "NoFix",
                _ => null
            };
            if (normalizedUpgrade is null)
            {
                errors["upgradeType"] = ["UpgradeType must be QuickWin, MajorUpgrade, Upgrade, or NoFix."];
            }
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var clampedSize = Math.Clamp(pageSize, 1, 200);
        var clampedPage = Math.Clamp(page, 1, int.MaxValue / clampedSize);

        var scope = new ReportScope(
            ProjectId: projectId,
            GroupId: projectId.HasValue ? null : groupId,
            Team: projectId.HasValue ? null : (string.IsNullOrWhiteSpace(team) ? null : team.Trim()),
            Tier: projectId.HasValue ? null : tier,
            Status: parsedStatus,
            Severity: severity,
            IsKev: isKev,
            IncludeDev: includeDev,
            IncludeTest: includeTest,
            IncludeExcluded: includeExcluded);

        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        var model = await ReportModelBuilder.BuildAsync(
            ReportTypes.Technical,
            scope,
            actor,
            db,
            ct,
            format: ReportFormats.InteractiveHtml);

        // Load facet options for components (when scoped to a project) and projects.
        var componentOptions = projectId.HasValue
            ? await db.ProjectComponents.AsNoTracking()
                .Where(c => c.ProjectId == projectId.Value && c.Status == ComponentStatus.Active && c.Path != "")
                .OrderBy(c => c.Path)
                .Select(c => new RemediationComponentOption(c.Id, c.Path, c.Name, c.EffectiveClassification.ToString()))
                .ToListAsync(ct)
            : [];

        string? selectedComponentPath = null;
        if (componentId.HasValue)
        {
            selectedComponentPath = componentOptions.FirstOrDefault(c => c.Id == componentId.Value)?.Path
                ?? await db.ProjectComponents.AsNoTracking()
                    .Where(c => c.Id == componentId.Value && c.Status == ComponentStatus.Active)
                    .Select(c => c.Path)
                    .FirstOrDefaultAsync(ct);
        }

        IEnumerable<ReportTechnicalFinding> filteredFindings = model.TechnicalFindings;

        if (componentId.HasValue)
        {
            if (selectedComponentPath is null)
            {
                filteredFindings = [];
            }
            else
            {
                filteredFindings = filteredFindings.Where(f =>
                    f.ComponentDetails?.Any(c => string.Equals(c.Path, selectedComponentPath, StringComparison.OrdinalIgnoreCase)) == true);
            }
        }

        if (normalizedClassification is not null)
        {
            filteredFindings = filteredFindings.Where(f =>
                (f.ComponentDetails is { Count: > 0 } details
                    && details.Any(c => string.Equals(c.Classification, normalizedClassification, StringComparison.OrdinalIgnoreCase)))
                || (f.ComponentDetails is not { Count: > 0 }
                    && MatchesLegacyClassification(f.DependencyScope, normalizedClassification)));
        }

        if (normalizedReachability is not null)
        {
            filteredFindings = filteredFindings.Where(f =>
                string.Equals(f.Reachability, normalizedReachability, StringComparison.OrdinalIgnoreCase));
        }

        var findingList = filteredFindings.ToList();
        var fullPlan = RemediationPlanBuilder.Build(findingList);

        var projectOptions = findingList
            .GroupBy(f => f.ProjectId)
            .Select(g => new RemediationProjectOption(g.Key, g.First().ProjectSlug, g.First().ProjectName))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Slug, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var ecosystemOptions = fullPlan.Items
            .Select(i => i.Ecosystem)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(e => e, StringComparer.OrdinalIgnoreCase)
            .ToList();

        IEnumerable<RemediationPackageItem> matchedItems = fullPlan.Items;

        if (normalizedUpgrade is not null)
        {
            matchedItems = matchedItems.Where(i => string.Equals(i.UpgradeType, normalizedUpgrade, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            matchedItems = matchedItems.Where(i => MatchesSearch(i, term));
        }

        var finalItems = matchedItems.ToList();
        var summary = new RemediationPlanSummary(
            TotalPackages: finalItems.Count,
            CriticalPackages: finalItems.Count(i => i.MaxSeverity == nameof(FindingSeverity.Critical)),
            HighPackages: finalItems.Count(i => i.MaxSeverity == nameof(FindingSeverity.High)),
            MediumPackages: finalItems.Count(i => i.MaxSeverity == nameof(FindingSeverity.Medium)),
            LowPackages: finalItems.Count(i => i.MaxSeverity == nameof(FindingSeverity.Low)),
            KevPackages: finalItems.Count(i => i.HasKev),
            QuickWins: finalItems.Count(i => i.UpgradeType == "QuickWin"),
            MajorUpgrades: finalItems.Count(i => i.UpgradeType == "MajorUpgrade"),
            NoFix: finalItems.Count(i => i.UpgradeType == "NoFix"),
            OverdueSlaPackages: finalItems.Count(i => i.SlaStatus == "Breached"),
            TotalFindings: finalItems.Sum(i => i.Advisories.Count));

        var pagedItems = finalItems
            .Skip((clampedPage - 1) * clampedSize)
            .Take(clampedSize)
            .ToList();

        var response = new RemediationPlanResponse(
            Summary: summary,
            Facets: new RemediationPlanFacets(projectOptions, componentOptions, ecosystemOptions),
            Items: pagedItems,
            HasNvdRatings: fullPlan.HasNvdRatings,
            NvdNotice: fullPlan.HasNvdRatings ? ReferenceLinks.NvdNotice : null,
            Page: clampedPage,
            PageSize: clampedSize,
            TotalPackages: finalItems.Count);

        return Results.Ok(response);
    }

    private static bool MatchesLegacyClassification(string dependencyScope, string classification) => classification switch
    {
        nameof(ComponentClassification.Test) => string.Equals(dependencyScope, "Test", StringComparison.OrdinalIgnoreCase),
        nameof(ComponentClassification.DevOnly) => string.Equals(dependencyScope, "Dev", StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(dependencyScope, "Production", StringComparison.OrdinalIgnoreCase)
    };

    private static bool MatchesSearch(RemediationPackageItem item, string term)
    {
        bool Hit(string? value) => !string.IsNullOrWhiteSpace(value) && value.Contains(term, StringComparison.OrdinalIgnoreCase);

        if (Hit(item.PackageName) || Hit(item.PackageVersion) || Hit(item.Ecosystem) || Hit(item.TargetFix) || Hit(item.PackageLicense))
            return true;
        if (item.ProjectSlugs.Any(Hit))
            return true;
        if (item.Locations.Any(l => Hit(l.Path) || Hit(l.Name) || Hit(l.ProjectName)))
            return true;
        if (item.Advisories.Any(a => Hit(a.ExternalId) || Hit(a.Summary) || Hit(a.WorkItemId) || a.Aliases.Any(Hit)))
            return true;
        return false;
    }
}
