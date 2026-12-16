using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class IngestionReadEndpoints
{
    public static IEndpointRouteBuilder MapIngestionReadEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/projects", GetProjectsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjects")
            .WithTags("Ingestion")
            .Produces<PagedResponse<ProjectListItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/projects/{id:guid}", GetProjectByIdAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectById")
            .WithTags("Ingestion")
            .Produces<ProjectDetailResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/scans", GetProjectScansAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectScans")
            .WithTags("Ingestion")
            .Produces<PagedResponse<ScanListItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/findings", GetProjectFindingsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectFindings")
            .WithTags("Ingestion")
            .Produces<PagedResponse<FindingListItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/packages/search", SearchPackagesAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("SearchPackages")
            .WithTags("Ingestion")
            .Produces<PagedResponse<PackageSearchResultItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> GetProjectsAsync(
        TrombaDbContext db,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var currentPage = Math.Max(1, page ?? 1);
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);

        var query = db.Projects.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(p =>
                EF.Functions.ILike(p.Slug, pattern, "\\") ||
                EF.Functions.ILike(p.Name, pattern, "\\"));
        }

        var totalCount = await query.CountAsync(ct);

        var projects = await query
            .OrderByDescending(p => p.LastScanAt.HasValue)
            .ThenByDescending(p => p.LastScanAt)
            .ThenBy(p => p.Name)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        if (projects.Count == 0)
        {
            return Results.Ok(new PagedResponse<ProjectListItem>([], totalCount, currentPage, currentPageSize));
        }

        var projectIds = projects.Select(p => p.Id).ToArray();

        var depCounts = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => projectIds.Contains(d.ProjectId))
            .GroupBy(d => d.ProjectId)
            .Select(g => new { ProjectId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.ProjectId, x => x.Count, ct);

        var openFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => projectIds.Contains(f.ProjectId) && f.Status == FindingStatus.Open)
            .GroupBy(f => new { f.ProjectId, f.Severity })
            .Select(g => new { g.Key.ProjectId, g.Key.Severity, Count = g.Count() })
            .ToListAsync(ct);

        var openFindingsByProject = openFindingRows
            .GroupBy(r => r.ProjectId)
            .ToDictionary(
                g => g.Key,
                g => BuildSeverityCounts(g.Select(x => (x.Severity, x.Count))));

        var latestScanIds = await db.Scans
            .AsNoTracking()
            .Where(s => projectIds.Contains(s.ProjectId))
            .GroupBy(s => s.ProjectId)
            .Select(g => g.OrderByDescending(s => s.ScannedAt).Select(s => s.Id).First())
            .ToListAsync(ct);

        var latestScansByProject = latestScanIds.Count == 0
            ? new Dictionary<Guid, ScanListItem>()
            : (await db.Scans
                .AsNoTracking()
                .Where(s => latestScanIds.Contains(s.Id))
                .ToListAsync(ct))
                .ToDictionary(s => s.ProjectId, ToScanListItem);

        var items = projects.Select(p => new ProjectListItem(
            Id: p.Id,
            Slug: p.Slug,
            Name: p.Name,
            DefaultBranch: p.DefaultBranch,
            RepositoryUrl: p.RepositoryUrl,
            LastScanAt: p.LastScanAt,
            CreatedAt: p.CreatedAt,
            DependencyCount: depCounts.GetValueOrDefault(p.Id, 0),
            OpenFindings: openFindingsByProject.GetValueOrDefault(p.Id, FindingSeverityCounts.Empty),
            LatestScan: latestScansByProject.GetValueOrDefault(p.Id))).ToList();

        return Results.Ok(new PagedResponse<ProjectListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetProjectByIdAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var project = await db.Projects
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == id, ct);

        if (project is null)
        {
            return ProjectNotFound(id);
        }

        var depCount = await db.ProjectDependencies
            .AsNoTracking()
            .CountAsync(d => d.ProjectId == id, ct);

        var openFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id && f.Status == FindingStatus.Open)
            .GroupBy(f => f.Severity)
            .Select(g => new { Severity = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        var openFindings = BuildSeverityCounts(openFindingRows.Select(x => (x.Severity, x.Count)));

        var latestScan = await db.Scans
            .AsNoTracking()
            .Where(s => s.ProjectId == id)
            .OrderByDescending(s => s.ScannedAt)
            .FirstOrDefaultAsync(ct);

        var sbomLicenseRows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == id && d.Package.License != null && d.Package.License != "")
            .GroupBy(d => d.Package.License!)
            .Select(g => new { SpdxId = g.Key, PackageCount = g.Count() })
            .ToListAsync(ct);

        var licenseFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id && f.Type == FindingType.License && f.Status != FindingStatus.Resolved)
            .GroupBy(f => new { f.ExternalId, f.Status })
            .Select(g => new { g.Key.ExternalId, g.Key.Status, Count = g.Count() })
            .ToListAsync(ct);

        var mergedLicenses = new Dictionary<string, (int PackageCount, int OpenCount, int SuppressedCount)>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in sbomLicenseRows)
        {
            mergedLicenses[row.SpdxId] = (row.PackageCount, 0, 0);
        }
        foreach (var row in licenseFindingRows)
        {
            mergedLicenses.TryGetValue(row.ExternalId, out var cur);
            if (row.Status == FindingStatus.Open)
            {
                cur.OpenCount += row.Count;
            }
            else if (row.Status == FindingStatus.Suppressed)
            {
                cur.SuppressedCount += row.Count;
            }
            mergedLicenses[row.ExternalId] = cur;
        }

        var licenseBreakdown = mergedLicenses
            .Select(kvp =>
            {
                var findingsTotal = kvp.Value.OpenCount + kvp.Value.SuppressedCount;
                var total = Math.Max(kvp.Value.PackageCount, findingsTotal);
                return new LicenseBreakdownItem(
                    SpdxId: kvp.Key,
                    PackageCount: kvp.Value.PackageCount,
                    OpenCount: kvp.Value.OpenCount,
                    SuppressedCount: kvp.Value.SuppressedCount,
                    TotalCount: total);
            })
            .OrderByDescending(x => x.TotalCount)
            .ThenBy(x => x.SpdxId, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var response = new ProjectDetailResponse(
            Id: project.Id,
            Slug: project.Slug,
            Name: project.Name,
            DefaultBranch: project.DefaultBranch,
            RepositoryUrl: project.RepositoryUrl,
            LastScanAt: project.LastScanAt,
            CreatedAt: project.CreatedAt,
            DependencyCount: depCount,
            OpenFindings: openFindings,
            LatestScan: latestScan is null ? null : ToScanListItem(latestScan),
            LicenseBreakdown: licenseBreakdown);

        return Results.Ok(response);
    }

    private static async Task<IResult> GetProjectScansAsync(
        Guid id,
        TrombaDbContext db,
        string? branch = null,
        ScanSource? source = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        var currentPage = Math.Max(1, page ?? 1);
        var currentPageSize = Math.Clamp(pageSize ?? 20, 1, 100);

        var query = db.Scans
            .AsNoTracking()
            .Where(s => s.ProjectId == id);

        if (!string.IsNullOrWhiteSpace(branch))
        {
            var trimmedBranch = branch.Trim();
            query = query.Where(s => s.Branch == trimmedBranch);
        }

        if (source is not null)
        {
            query = query.Where(s => s.Source == source.Value);
        }

        var totalCount = await query.CountAsync(ct);

        var scans = await query
            .OrderByDescending(s => s.ScannedAt)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        var items = scans.Select(ToScanListItem).ToList();
        return Results.Ok(new PagedResponse<ScanListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetProjectFindingsAsync(
        Guid id,
        TrombaDbContext db,
        FindingSeverity? severity = null,
        FindingStatus? status = null,
        FindingType? type = null,
        bool? isKev = null,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        var currentPage = Math.Max(1, page ?? 1);
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);

        var query = db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id);

        if (severity is not null)
        {
            query = query.Where(f => f.Severity == severity.Value);
        }

        if (status is not null)
        {
            query = query.Where(f => f.Status == status.Value);
        }

        if (type is not null)
        {
            query = query.Where(f => f.Type == type.Value);
        }

        if (isKev is not null)
        {
            query = query.Where(f => f.IsKev == isKev.Value);
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(f =>
                EF.Functions.ILike(f.ExternalId, pattern, "\\") ||
                EF.Functions.ILike(f.Package.Name, pattern, "\\"));
        }

        var totalCount = await query.CountAsync(ct);

        var items = await query
            .OrderByDescending(f =>
                f.Severity == FindingSeverity.Critical ? 4 :
                f.Severity == FindingSeverity.High ? 3 :
                f.Severity == FindingSeverity.Medium ? 2 :
                f.Severity == FindingSeverity.Low ? 1 : 0)
            .ThenByDescending(f => f.LastSeenAt)
            .ThenBy(f => f.ExternalId)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(f => new FindingListItem(
                f.Id,
                f.ProjectId,
                f.PackageId,
                f.Package.Ecosystem,
                f.Package.Name,
                f.Package.Version,
                f.Type,
                f.ExternalId,
                f.Severity,
                f.FixedVersion,
                f.EpssScore,
                f.IsKev,
                f.Status,
                f.FirstSeenAt,
                f.LastSeenAt,
                f.WorkItemId))
            .ToListAsync(ct);

        return Results.Ok(new PagedResponse<FindingListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> SearchPackagesAsync(
        TrombaDbContext db,
        string? name = null,
        string? version = null,
        string? ecosystem = null,
        bool includeUnused = false,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["name"] = ["Query parameter 'name' is required."]
            });
        }

        var currentPage = Math.Max(1, page ?? 1);
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);

        var pattern = $"%{EscapeLike(name.Trim())}%";
        var query = db.Packages
            .AsNoTracking()
            .Where(p => EF.Functions.ILike(p.Name, pattern, "\\"));

        if (!string.IsNullOrWhiteSpace(version))
        {
            var trimmedVersion = version.Trim();
            query = query.Where(p => p.Version == trimmedVersion);
        }

        if (!string.IsNullOrWhiteSpace(ecosystem))
        {
            var normalizedEco = ecosystem.Trim().ToLowerInvariant();
            query = query.Where(p => p.Ecosystem == normalizedEco);
        }

        if (!includeUnused)
        {
            query = query.Where(p => p.ProjectDependencies.Any());
        }

        var totalCount = await query.CountAsync(ct);

        var packages = await query
            .OrderBy(p => p.Name)
            .ThenBy(p => p.Version)
            .ThenBy(p => p.Ecosystem)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        if (packages.Count == 0)
        {
            return Results.Ok(new PagedResponse<PackageSearchResultItem>([], totalCount, currentPage, currentPageSize));
        }

        var packageIds = packages.Select(p => p.Id).ToArray();

        var usages = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => packageIds.Contains(d.PackageId))
            .Select(d => new
            {
                d.PackageId,
                Project = new PackageUsageProject(
                    d.Project.Id,
                    d.Project.Slug,
                    d.Project.Name,
                    d.Project.DefaultBranch,
                    d.IsTransitive,
                    d.Project.LastScanAt)
            })
            .ToListAsync(ct);

        var usagesByPackage = usages
            .GroupBy(u => u.PackageId)
            .ToDictionary(
                g => g.Key,
                g => (IReadOnlyList<PackageUsageProject>)g
                    .Select(x => x.Project)
                    .OrderBy(p => p.ProjectSlug, StringComparer.OrdinalIgnoreCase)
                    .ToList());

        var items = packages.Select(p => new PackageSearchResultItem(
            PackageId: p.Id,
            Ecosystem: p.Ecosystem,
            Name: p.Name,
            Version: p.Version,
            Projects: usagesByPackage.GetValueOrDefault(p.Id, []))).ToList();

        return Results.Ok(new PagedResponse<PackageSearchResultItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static IResult ProjectNotFound(Guid id) =>
        Results.Problem(
            title: "Project not found",
            detail: $"Project '{id}' was not found.",
            statusCode: StatusCodes.Status404NotFound);

    private static ScanListItem ToScanListItem(Scan scan)
    {
        ScanSummary summary;
        try
        {
            summary = JsonSerializer.Deserialize<ScanSummary>(scan.SummaryJson, ScanIngestionService.SummaryJsonOptions)
                ?? ScanSummary.Empty;
        }
        catch (JsonException)
        {
            summary = ScanSummary.Empty;
        }

        return new ScanListItem(
            Id: scan.Id,
            ProjectId: scan.ProjectId,
            Branch: scan.Branch,
            CommitSha: scan.CommitSha,
            Source: scan.Source,
            ScannedAt: scan.ScannedAt,
            Summary: summary);
    }

    private static FindingSeverityCounts BuildSeverityCounts(IEnumerable<(FindingSeverity Severity, int Count)> rows)
    {
        int total = 0, critical = 0, high = 0, medium = 0, low = 0, unknown = 0;
        foreach (var (severity, count) in rows)
        {
            total += count;
            switch (severity)
            {
                case FindingSeverity.Critical: critical += count; break;
                case FindingSeverity.High: high += count; break;
                case FindingSeverity.Medium: medium += count; break;
                case FindingSeverity.Low: low += count; break;
                default: unknown += count; break;
            }
        }
        return new FindingSeverityCounts(total, critical, high, medium, low, unknown);
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
