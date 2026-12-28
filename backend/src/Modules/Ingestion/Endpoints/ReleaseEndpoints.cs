using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>
/// Versions of a product that were sold, with what they contained. They belong to the products of Governance, but are built from the
/// inventory and the SBOM code, which are here. Rules: <c>plan/specs/cra.md</c>, section 3.3.
/// </summary>
internal static class ReleaseEndpoints
{
    /// <summary>All files of one release together. nginx and the ingress let 32 MiB through.</summary>
    private const long MaxTotalBytes = 30 * 1024 * 1024;

    // Describes the form in OpenAPI. The files have the ID of their project as name, which OpenAPI cannot say.
    private sealed class CreateReleaseForm
    {
        public string Release { get; init; } = string.Empty;
    }

    internal static void MapReleaseEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var read = endpoints.MapGroup("/api/v1").RequireAuthorization(AuthPolicies.RequireAppSecAuditor).WithTags("Compliance");
        read.MapGet("/products/{id:guid}/releases", ListAsync).WithName("ListReleases").Produces<ReleaseResponse[]>().ProducesProblem(404);
        read.MapGet("/releases/{id:guid}/findings", FindingsAsync).WithName("ListReleaseFindings").Produces<ReleaseFindingResponse[]>().ProducesProblem(404);
        read.MapGet("/releases/{id:guid}/sbom/{projectId:guid}", SbomAsync).WithName("GetReleaseSbom")
            .Produces(200, contentType: "application/vnd.cyclonedx+json").Produces(304).ProducesProblem(404);

        var write = endpoints.MapGroup("/api/v1").RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Compliance");
        write.MapPost("/products/{id:guid}/releases", CreateAsync).DisableAntiforgery().WithName("CreateRelease")
            .Accepts<CreateReleaseForm>("multipart/form-data").Produces<CreateReleaseResponse>(201)
            .ProducesValidationProblem().ProducesProblem(404).ProducesProblem(409).ProducesProblem(413).ProducesProblem(422);
        write.MapPost("/releases/{id:guid}/withdraw", WithdrawAsync).WithName("WithdrawRelease")
            .Produces<ReleaseResponse>().ProducesValidationProblem().ProducesProblem(404).ProducesProblem(409);
    }

    private static async Task<IResult> ListAsync(Guid id, TrombaDbContext db, CancellationToken ct) =>
        await db.Products.AnyAsync(p => p.Id == id, ct) ? Results.Ok(await LoadAsync(db, db.Releases.Where(r => r.ProductId == id), ct)) : ProductNotFound();

    private static async Task<ReleaseResponse[]> LoadAsync(TrombaDbContext db, IQueryable<Release> releases, CancellationToken ct)
    {
        // Without the SBOM texts, which can have many megabytes.
        var rows = await releases.AsNoTracking().OrderByDescending(r => r.ReleasedOn).ThenByDescending(r => r.CreatedAt).Select(r => new
        {
            Release = r,
            All = db.ReleaseFindings.Where(f => f.ReleaseId == r.Id && f.LastSeenAt >= r.CheckedAt).Select(f => f.AdvisoryId).Distinct().Count(),
            // A package is for development only when every project says so. Unknown counts as production.
            Production = db.ReleaseFindings.Where(f => f.ReleaseId == r.Id && f.LastSeenAt >= r.CheckedAt
                && db.ReleasePackages.Any(x => x.ReleaseId == f.ReleaseId && x.PackageId == f.PackageId && x.IsDev != true))
                .Select(f => f.AdvisoryId).Distinct().Count(),
            Exploited = db.ReleaseFindings.Where(f => f.ReleaseId == r.Id && f.LastSeenAt >= r.CheckedAt && f.IsKev).Select(f => f.AdvisoryId).Distinct().Count(),
            Projects = r.Projects.OrderBy(p => p.Project.Name).Select(p => new ReleaseProjectResponse(p.ProjectId, p.Project.Name, p.ScanId, p.CommitSha, p.UploadFileName,
                p.UploadSha256, p.IsPartial, db.ReleasePackages.Count(x => x.ReleaseId == p.ReleaseId && x.ProjectId == p.ProjectId), p.SbomSha256)).ToArray()
        }).ToListAsync(ct);
        return [.. rows.Select(x => new ReleaseResponse(x.Release.Id, x.Release.ProductId, x.Release.Version, x.Release.ReleasedOn, x.Release.SupportEndsOn,
            x.Release.SupportReason, x.Release.IsSubstantialModification, Release.KeptUntil(x.Release.ReleasedOn, x.Release.SupportEndsOn), x.Release.WithdrawnAt,
            x.Release.WithdrawnReason, x.Release.CreatedBy, x.Release.CreatedAt, x.Release.CheckedAt, x.Production, x.All - x.Production, x.Exploited, x.Projects))];
    }

    private static async Task<IResult> FindingsAsync(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        if (!await db.Releases.AnyAsync(r => r.Id == id, ct)) return Results.Problem(statusCode: 404, title: "Release not found");
        var rows = await db.ReleaseFindings.AsNoTracking().Where(f => f.ReleaseId == id).Select(f => new ReleaseFindingResponse(f.AdvisoryId, f.Package.Ecosystem,
            f.Package.Name, f.Package.Version, f.Severity, f.IsKev, f.FixedVersion, f.FirstSeenAt, f.LastSeenAt >= f.Release.CheckedAt,
            !db.ReleasePackages.Any(x => x.ReleaseId == f.ReleaseId && x.PackageId == f.PackageId && x.IsDev != true),
            db.ReleasePackages.Where(x => x.ReleaseId == id && x.PackageId == f.PackageId).Join(db.Projects, x => x.ProjectId, p => p.Id, (_, p) => p.Name).OrderBy(n => n).ToArray()))
            .ToListAsync(ct);
        return Results.Ok(rows.OrderByDescending(f => f.IsCurrent).ThenByDescending(f => f.IsKev).ThenByDescending(f => f.Severity)
            .ThenBy(f => f.PackageName, StringComparer.Ordinal).ThenBy(f => f.AdvisoryId, StringComparer.Ordinal).ToArray());
    }

    private static async Task<IResult> SbomAsync(Guid id, Guid projectId, TrombaDbContext db, CancellationToken ct)
    {
        var sbom = await db.ReleaseProjects.AsNoTracking().Where(p => p.ReleaseId == id && p.ProjectId == projectId)
            .Select(p => new { p.SbomJson, p.SbomSha256, p.Project.Slug, p.Release.Version }).FirstOrDefaultAsync(ct);
        return sbom is null
            ? Results.Problem(statusCode: 404, title: "This release has no such project")
            : Results.File(Encoding.UTF8.GetBytes(sbom.SbomJson), "application/vnd.cyclonedx+json",
                $"{sbom.Slug}-{string.Concat(sbom.Version.Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'))}-sbom.json",
                entityTag: new EntityTagHeaderValue($"\"{sbom.SbomSha256}\""));
    }

    private static async Task<IResult> CreateAsync(Guid id, HttpRequest http, ClaimsPrincipal user, TrombaDbContext db, IOptions<SbomImportOptions> limits,
        IOptions<JsonOptions> json, IActiveScanNotifier activeScan, CancellationToken ct)
    {
        var maxFileBytes = Math.Max(1, limits.Value.MaxFileBytes);
        var (form, invalidForm) = await SbomImportEndpoints.ReadFormAsync(http, Math.Max(MaxTotalBytes, maxFileBytes), 512 * 1024, ct);
        if (form is null) return invalidForm!;

        CreateReleaseRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<CreateReleaseRequest>(form["release"].ToString(), json.Value.SerializerOptions);
        }
        catch (JsonException)
        {
            request = null;
        }
        if (request is null) return Invalid("release", "Send the details of the release as JSON in the part 'release'. Dates look like 2026-12-31.");

        if (await ProjectsAsync(db, id, ct) is not { } expected) return ProductNotFound();
        if (Check(request, form.Files, expected) is { } invalid) return invalid;
        var (version, projects) = (request.Version!.Trim(), request.Projects!);
        if (await db.Releases.AnyAsync(r => r.ProductId == id && r.Version == version, ct)) return VersionUsed();

        // Before the transaction, so that a large file does not hold up a scan.
        var uploads = new Dictionary<Guid, ReleaseFreezer.Upload>();
        foreach (var file in form.Files)
        {
            if (file.Length > maxFileBytes) return SbomImportEndpoints.TooLargeProblem(maxFileBytes);
            using var bytes = new MemoryStream((int)file.Length);
            await file.CopyToAsync(bytes, ct);
            var parsed = SbomParser.Parse(bytes.ToArray(), Math.Max(1, limits.Value.MaxComponents));
            var name = SbomImportService.SanitizeFileName(file.FileName);
            if (parsed.Error is { } error)
            {
                return Results.Problem(statusCode: error.StatusCode, title: "An uploaded SBOM cannot be read", detail: $"{name}: {error.Detail}",
                    extensions: new Dictionary<string, object?> { ["code"] = error.Code });
            }
            uploads[Guid.Parse(file.Name)] = new(parsed.Sbom!, name);
        }

        var now = DateTimeOffset.UtcNow;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // Nobody can change the projects of the product or move a baseline until this is saved. Always in the same order.
        await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM products WHERE "Id" = {id} FOR UPDATE""", ct);
        var ids = projects.Select(p => p.ProjectId).ToArray();
        await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM projects WHERE "Id" = ANY({ids}) ORDER BY "Id" FOR UPDATE""", ct);
        if (await ProjectsAsync(db, id, ct) is not { } current) return ProductNotFound();
        if (!current.SetEquals(ids))
            return Results.Problem(statusCode: 409, title: "Someone else changed this product", detail: "Its projects are different now. Reload the page and create the release again.");
        var byId = await db.Projects.AsNoTracking().Where(p => ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);

        var frozen = new List<ReleaseFreezer.Frozen>();
        foreach (var input in projects)
        {
            var project = byId[input.ProjectId];
            var (result, problem) = input.ScanId is { } scanId
                ? await ReleaseFreezer.BaselineAsync(db, project, scanId, now, ct)
                : (await ReleaseFreezer.UploadAsync(db, project, uploads[project.Id], version, now, ct), null);
            if (problem is not null) return problem;
            frozen.Add(result!);
        }
        // All of them at once, so that nobody accepts a gap that was not named.
        var gaps = frozen.Select(f => f.Gap).OfType<string>().ToList();
        if (gaps.Count > 0 && !request.AcceptPartial)
        {
            return Results.Problem(statusCode: 422, title: "The list of packages has gaps",
                detail: $"{string.Join(" ", gaps)} Accept the gaps to create the release anyway. It will say so permanently.",
                extensions: new Dictionary<string, object?> { ["code"] = "release_partial" });
        }

        var release = new Release
        {
            Id = Guid.NewGuid(), ProductId = id, Version = version, ReleasedOn = request.ReleasedOn!.Value, SupportEndsOn = request.SupportEndsOn!.Value,
            SupportReason = Clean(request.SupportReason), IsSubstantialModification = request.IsSubstantialModification,
            CreatedBy = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown", CreatedAt = now,
            Projects = [.. frozen.Select(f => f.Row)]
        };
        db.Releases.Add(release);
        ProjectManagementEndpoints.AddAudit(db, user, "Release.Created", nameof(Release), release.Id, new
        {
            release.ProductId, release.Version, release.ReleasedOn, release.SupportEndsOn, release.SupportReason, release.IsSubstantialModification,
            Projects = release.Projects.Select(p => new { p.ProjectId, p.ScanId, p.UploadSha256, p.IsPartial, p.SbomSha256 })
        }, now);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return VersionUsed();
        }
        foreach (var item in frozen) await ReleaseFreezer.SavePackagesAsync(db, release.Id, item, ct);
        await tx.CommitAsync(ct);
        // An old version can have known vulnerabilities already. If no run can be queued, the next regular one finds them.
        activeScan.Requested("ReleaseCreated");

        var response = (await LoadAsync(db, db.Releases.Where(r => r.Id == release.Id), ct))[0];
        return Results.Created($"/api/v1/products/{id}/releases", new CreateReleaseResponse(response,
            [.. uploads.SelectMany(u => u.Value.Sbom.Warnings.Select(w => $"{byId[u.Key].Name}: {w}"))]));
    }

    private static async Task<IResult> WithdrawAsync(Guid id, WithdrawReleaseRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var reason = Clean(request.Reason);
        if (reason is null or { Length: > 2000 }) return Invalid("reason", "Say why the release is withdrawn, with at most 2000 characters.");
        if (await db.Releases.FirstOrDefaultAsync(r => r.Id == id, ct) is not { } release) return Results.Problem(statusCode: 404, title: "Release not found");
        if (release.WithdrawnAt is not null) return AlreadyWithdrawn();
        var now = DateTimeOffset.UtcNow;
        (release.WithdrawnAt, release.WithdrawnReason) = (now, reason);
        ProjectManagementEndpoints.AddAudit(db, user, "Release.Withdrawn", nameof(Release), id, new { release.ProductId, release.Version, Reason = reason }, now);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return AlreadyWithdrawn();
        }
        return Results.Ok((await LoadAsync(db, db.Releases.Where(r => r.Id == id), ct))[0]);
    }

    /// <summary>Null when the product does not exist.</summary>
    private static async Task<HashSet<Guid>?> ProjectsAsync(TrombaDbContext db, Guid productId, CancellationToken ct) =>
        await db.Products.AsNoTracking().Where(p => p.Id == productId).Select(p => p.Projects.Select(x => x.ProjectId).ToList()).FirstOrDefaultAsync(ct) is { } ids
            ? [.. ids] : null;

    private static IResult? Check(CreateReleaseRequest request, IFormFileCollection files, HashSet<Guid> expected)
    {
        var errors = new Dictionary<string, string[]>();
        var version = Clean(request.Version);
        if (version is null or { Length: > 100 } || version.Any(char.IsControl)) errors["version"] = ["Enter a version of at most 100 characters."];
        if (request.ReleasedOn is not { } releasedOn || releasedOn.Year < 1980 || releasedOn > DateOnly.FromDateTime(DateTime.UtcNow).AddYears(1))
            errors["releasedOn"] = ["Enter the release date. It can be at most a year ahead."];
        else if (request.SupportEndsOn is not { } supportEndsOn || supportEndsOn < releasedOn)
            errors["supportEndsOn"] = ["Enter the date when the support ends. It cannot be before the release."];
        else if (supportEndsOn < releasedOn.AddYears(5) && Clean(request.SupportReason) is null)
            errors["supportReason"] = ["Say why the support is shorter than five years."];
        if (request.SupportReason?.Trim().Length > 2000) errors["supportReason"] = ["Use at most 2000 characters."];

        var projects = request.Projects ?? [];
        var uploaded = projects.Where(p => p?.ScanId is null).Select(p => p?.ProjectId.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (expected.Count == 0) errors["projects"] = ["This product has no projects yet. Add them to the product first."];
        else if (projects.Any(p => p is null) || projects.Length != expected.Count || !expected.SetEquals(projects.Select(p => p.ProjectId)))
            errors["projects"] = ["Name every project of the product exactly once."];
        else if (files.Count != uploaded.Count || !uploaded.SetEquals(files.Select(f => f.Name)))
            errors["projects"] = ["Give each project either a scan or one SBOM file, in a part that has the ID of the project as name."];
        return errors.Count > 0 ? Results.ValidationProblem(errors) : null;
    }

    private static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    private static IResult Invalid(string field, string message) => Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });

    private static IResult ProductNotFound() => Results.Problem(statusCode: 404, title: "Product not found");

    private static IResult VersionUsed() => Results.Problem(statusCode: 409, title: "This product has a release with this version already",
        detail: "A withdrawn release keeps its version too. Use another one.");

    private static IResult AlreadyWithdrawn() => Results.Problem(statusCode: 409, title: "This release is withdrawn already");
}
