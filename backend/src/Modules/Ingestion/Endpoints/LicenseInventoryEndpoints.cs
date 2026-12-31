using System.Text.RegularExpressions;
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

/// <summary>
/// Cross-project view of license compliance: obligations (sent by the scan, else derived from the effective license), and the
/// curation decisions and upstream LICENSE and NOTICE text a scan uploaded. Read-only, and nothing here feeds a score, SLA, alert or policy decision.
/// </summary>
internal static partial class LicenseInventoryEndpoints
{
    public static IEndpointRouteBuilder MapLicenseInventoryEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/licenses/inventory", GetInventoryAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicenseInventory")
            .WithTags("Licenses")
            .Produces<PagedResponse<LicenseInventoryItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/licenses/inventory/summary", GetSummaryAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicenseComplianceSummary")
            .WithTags("Licenses")
            .Produces<LicenseComplianceSummary>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/licenses/obligations", () => Results.Ok(
                LicenseObligations.All.Select(o => new LicenseObligationInfo(o.Id, o.Meaning)).ToList()))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicenseObligations")
            .WithTags("Licenses")
            .Produces<IReadOnlyList<LicenseObligationInfo>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/license-texts/{sha256}", GetTextAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetLicenseText")
            .WithTags("Licenses")
            .Produces<LicenseTextResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static DateOnly Today() => DateOnly.FromDateTime(DateTime.UtcNow);

    /// <summary>"none" matches packages with no curation rule. Any status name matches that decision.</summary>
    private static bool TryParseCuration(string? text, out LicenseCurationStatus? status, out bool none)
    {
        status = null;
        none = false;
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        if (text.Trim().Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            none = true;
            return true;
        }

        if (LicenseEvidence.TryParseStatus(text, out var parsed))
        {
            status = parsed;
            return true;
        }

        return false;
    }

    private static IQueryable<ProjectDependency> Scope(
        TrombaDbContext db,
        Guid? projectId,
        string? ecosystem,
        string? license,
        string? search)
    {
        var query = db.ProjectDependencies.AsNoTracking().AsQueryable();

        if (projectId is not null)
        {
            query = query.Where(d => d.ProjectId == projectId.Value);
        }

        if (!string.IsNullOrWhiteSpace(ecosystem))
        {
            var eco = ecosystem.Trim().ToLowerInvariant();
            query = query.Where(d => d.Package.Ecosystem == eco);
        }

        if (!string.IsNullOrWhiteSpace(license))
        {
            var pattern = $"%{EscapeLike(license.Trim())}%";
            query = query.Where(d =>
                EF.Functions.ILike(EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) ?? "", pattern, "\\"));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(d =>
                EF.Functions.ILike(d.Package.Name, pattern, "\\") ||
                EF.Functions.ILike(d.Project.Slug, pattern, "\\"));
        }

        return query;
    }

    /// <summary>Dependencies whose scan sent no obligations, counted by effective license ("" when there is none).</summary>
    private static Task<Dictionary<string, int>> CountUnreportedByLicenseAsync(IQueryable<ProjectDependency> query, CancellationToken ct) =>
        query.Where(d => d.Obligations == null)
            .GroupBy(d => EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) ?? "")
            .Select(g => new { License = g.Key, Count = g.Count() })
            .ToDictionaryAsync(g => g.License, g => g.Count, ct);

    private static async Task<IResult> GetInventoryAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        string? ecosystem = null,
        string? license = null,
        string? obligation = null,
        string? curation = null,
        bool? reviewOverdue = null,
        string? search = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(obligation) && !LicenseObligations.TryParse(obligation, out _))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["obligation"] = [$"Unknown obligation. Expected one of: {string.Join(", ", LicenseObligations.All.Select(o => o.Id))}."]
            });
        }

        if (!TryParseCuration(curation, out var status, out var none))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["curation"] = ["Unknown curation status. Expected one of: none, curated, preserved, conflict, overdue, expired."]
            });
        }

        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);
        var today = Today();

        var query = Scope(db, projectId, ecosystem, license, search);

        if (LicenseObligations.TryParse(obligation, out var obligationId))
        {
            var licenses = (await CountUnreportedByLicenseAsync(query, ct)).Keys
                .Where(l => LicenseObligations.For(l).Contains(obligationId))
                .ToArray();
            query = query.Where(d => d.Obligations != null
                ? d.Obligations.Contains(obligationId)
                : licenses.Contains(EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) ?? ""));
        }

        if (none)
        {
            query = query.Where(d => d.CurationStatus == null);
        }
        else if (status is not null)
        {
            var wanted = status.Value;
            query = query.Where(d => d.CurationStatus == wanted);
        }

        if (reviewOverdue == true)
        {
            query = query.Where(d => d.CurationReviewBy != null && d.CurationReviewBy < today);
        }

        var totalCount = await query.CountAsync(ct);

        var rows = await query
            .OrderBy(d => d.Project.Slug)
            .ThenBy(d => d.Package.Ecosystem)
            .ThenBy(d => d.Package.Name)
            .ThenBy(d => d.Package.Version)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(d => new
            {
                d.ProjectId,
                ProjectSlug = d.Project.Slug,
                ProjectName = d.Project.Name,
                d.PackageId,
                d.Package.Ecosystem,
                d.Package.Name,
                d.Package.Version,
                d.IsTransitive,
                License = EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense),
                ReportedLicense = d.License,
                PackageLicense = d.Package.License,
                PackageLicenseSource = d.Package.LicenseSource,
                d.Package.IdentifiedLicense,
                d.LicenseSource,
                d.Obligations,
                d.CurationStatus,
                d.CurationDetectedLicense,
                d.CurationDetectedSource,
                d.CurationRule,
                d.CurationRuleVersion,
                d.CurationCatalog,
                d.CurationReplacement,
                d.CurationWhen,
                d.CurationReason,
                d.CurationAuthor,
                d.CurationReference,
                d.CurationReviewBy,
                d.CurationExpires,
                d.LicenseTextSha256,
                d.NoticeTextSha256
            })
            .ToListAsync(ct);

        var items = rows.Select(r => new LicenseInventoryItem(
            r.ProjectId,
            r.ProjectSlug,
            r.ProjectName,
            r.PackageId,
            r.Ecosystem,
            r.Name,
            r.Version,
            r.IsTransitive,
            r.License,
            EffectiveLicense.Source(r.ReportedLicense, r.LicenseSource, r.PackageLicense, r.PackageLicenseSource, r.IdentifiedLicense),
            r.Obligations ?? LicenseObligations.For(r.License),
            r.CurationStatus is { } s
                ? new LicenseCurationDetail(
                    s,
                    r.CurationDetectedLicense,
                    r.CurationDetectedSource,
                    r.CurationRule,
                    r.CurationRuleVersion,
                    r.CurationCatalog,
                    r.CurationReplacement,
                    r.CurationWhen,
                    r.CurationReason,
                    r.CurationAuthor,
                    r.CurationReference,
                    r.CurationReviewBy,
                    r.CurationExpires,
                    ReviewOverdue: r.CurationReviewBy is { } review && review < today,
                    ExpiryPassed: r.CurationExpires is { } expires && expires < today)
                : null,
            r.LicenseTextSha256?.Trim(),
            r.NoticeTextSha256?.Trim())).ToList();

        return Results.Ok(new PagedResponse<LicenseInventoryItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetSummaryAsync(
        TrombaDbContext db,
        Guid? projectId = null,
        CancellationToken ct = default)
    {
        var today = Today();
        var scope = Scope(db, projectId, null, null, null);

        var packages = await scope.CountAsync(ct);
        var withEvidence = await scope.CountAsync(d =>
            d.Obligations != null || d.CurationStatus != null || d.LicenseSource != null
            || d.LicenseTextSha256 != null || d.NoticeTextSha256 != null, ct);
        var withCuration = await scope.CountAsync(d => d.CurationStatus != null, ct);
        var conflicts = await scope.CountAsync(d => d.CurationStatus == LicenseCurationStatus.Conflict, ct);
        var overdue = await scope.CountAsync(d => d.CurationReviewBy != null && d.CurationReviewBy < today, ct);
        var expired = await scope.CountAsync(d => d.CurationExpires != null && d.CurationExpires < today, ct);
        var withLicenseText = await scope.CountAsync(d => d.LicenseTextSha256 != null, ct);
        var withNoticeText = await scope.CountAsync(d => d.NoticeTextSha256 != null, ct);

        var derived = (await CountUnreportedByLicenseAsync(scope, ct))
            .SelectMany(l => LicenseObligations.For(l.Key).Select(id => (Id: id, Count: l.Value)))
            .ToLookup(o => o.Id, o => o.Count);
        var obligations = new List<LicenseObligationCount>();
        foreach (var (id, meaning) in LicenseObligations.All)
        {
            var count = await scope.CountAsync(d => d.Obligations != null && d.Obligations.Contains(id), ct);
            obligations.Add(new LicenseObligationCount(id, meaning, count + derived[id].Sum()));
        }

        return Results.Ok(new LicenseComplianceSummary(
            packages, withEvidence, withCuration, conflicts, overdue, expired, withLicenseText, withNoticeText, obligations));
    }

    private static async Task<IResult> GetTextAsync(string sha256, TrombaDbContext db, CancellationToken ct)
    {
        if (!Sha256Pattern().IsMatch(sha256))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["sha256"] = ["Expected 64 hexadecimal characters."]
            });
        }

        var hash = sha256.ToLowerInvariant();
        var text = await db.LicenseTexts.AsNoTracking().FirstOrDefaultAsync(t => t.Sha256 == hash, ct);
        return text is null
            ? Results.Problem(
                title: "License text not found",
                detail: $"No stored license or notice text has SHA-256 '{hash}'.",
                statusCode: StatusCodes.Status404NotFound)
            : Results.Ok(new LicenseTextResponse(text.Sha256.Trim(), text.SizeBytes, text.Content));
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256Pattern();
}
