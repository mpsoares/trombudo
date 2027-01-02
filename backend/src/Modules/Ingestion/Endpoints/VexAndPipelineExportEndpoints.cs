using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Infrastructure.Vex;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>SBOM and VEX files for pipelines, and the VEX downloads of the portal. Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.3.</summary>
internal static class VexAndPipelineExportEndpoints
{
    private const string CycloneDxJson = "application/vnd.cyclonedx+json";
    private const string UnknownVexFormat = "Unsupported format. Expected: cdx-vex or openvex.";

    internal static void MapVexAndPipelineExportEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/reports/vex/{projectId:guid}", ProjectVexAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ExportProjectVex").WithTags("Compliance Reports")
            .WithSummary("Export what is known about the vulnerabilities of a project as CycloneDX 1.6 VEX or OpenVEX 0.2.0.")
            .Produces(200, contentType: CycloneDxJson).ProducesValidationProblem().ProducesProblem(404);
        endpoints.MapGet("/api/v1/releases/{id:guid}/vex", ReleaseVexAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("GetReleaseVex").WithTags("Compliance")
            .WithSummary("What is known now about the vulnerabilities in a release, as CycloneDX 1.6 VEX or OpenVEX 0.2.0.")
            .Produces(200, contentType: CycloneDxJson).ProducesValidationProblem().ProducesProblem(404);

        var pipeline = endpoints.MapGroup("/api/v1/projects/{slug}/exports").RequireAuthorization(AuthPolicies.RequirePipeline).WithTags("Pipeline");
        pipeline.MapGet("/sbom", PipelineSbomAsync).WithName("ExportPipelineSbom")
            .WithSummary("The current SBOM of a project for a pipeline, as cyclonedx, spdx or spdx3.")
            .Produces(200, contentType: CycloneDxJson).ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);
        pipeline.MapGet("/vex", PipelineVexAsync).WithName("ExportPipelineVex")
            .WithSummary("The current VEX document of a project for a pipeline, as cdx-vex or openvex.")
            .Produces(200, contentType: CycloneDxJson).ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);
    }

    private static async Task<IResult> ProjectVexAsync(Guid projectId, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct,
        string? format = null, string? sbomSerialNumber = null, bool includeResolved = false)
    {
        var slug = await db.Projects.Where(p => p.Id == projectId).Select(p => p.Slug).FirstOrDefaultAsync(ct);
        return slug is null
            ? Results.Problem(statusCode: 404, title: "Project not found", detail: $"No project exists with id '{projectId}'.")
            : await SendProjectVexAsync(db, user, projectId, slug, format, sbomSerialNumber, includeResolved, ct);
    }

    private static async Task<IResult> ReleaseVexAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct, string? format = null)
    {
        if (VexFormat(format) is not { } vexFormat) return Invalid("format", UnknownVexFormat);
        var now = DateTimeOffset.UtcNow;
        if (await VexSource.ForReleaseAsync(db, id, now, ct) is not { } document) return Results.Problem(statusCode: 404, title: "Release not found");
        return await SendAsync(db, user, "vex", vexFormat, nameof(Release), id, $"{document.SubjectName}-{document.SubjectVersion}-vex", WriteVex(document, vexFormat), now, ct);
    }

    private static async Task<IResult> PipelineSbomAsync(string slug, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct, string? format = null)
    {
        var sbomFormat = ReportFormats.Normalize(format ?? ReportFormats.CycloneDx);
        if (sbomFormat is not (ReportFormats.CycloneDx or ReportFormats.Spdx or ReportFormats.Spdx3))
            return Invalid("format", "Unsupported format. Expected: cyclonedx, spdx or spdx3.");
        var (projectId, problem) = await PipelineProjectAsync(slug, user, db, ct);
        if (problem is not null) return problem;
        var now = DateTimeOffset.UtcNow;
        var source = (await SbomSource.LoadAsync(db, projectId, true, true, true, ct))!;
        return await SendAsync(db, user, ReportTypes.Sbom, sbomFormat, nameof(Project), projectId, $"{slug}-sbom", SbomExport.Write(source, sbomFormat, now), now, ct);
    }

    private static async Task<IResult> PipelineVexAsync(string slug, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct,
        string? format = null, string? sbomSerialNumber = null)
    {
        var (projectId, problem) = await PipelineProjectAsync(slug, user, db, ct);
        return problem ?? await SendProjectVexAsync(db, user, projectId, slug, format, sbomSerialNumber, includeResolved: false, ct);
    }

    /// <summary>A key of one project gets the same answer for every other slug, so that it cannot find out which ones exist.</summary>
    private static async Task<(Guid ProjectId, IResult? Problem)> PipelineProjectAsync(string slug, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var project = await db.Projects.Where(p => p.Slug == slug).Select(p => new { p.Id, p.IsArchived }).FirstOrDefaultAsync(ct);
        if (user.FindFirstValue(AuthClaimTypes.ScopedProjectId) is { } scope && (project is null || scope != project.Id.ToString()))
            return (default, Results.Problem(statusCode: 403, title: "Forbidden", detail: "This API key is not authorized for the requested project."));
        return project is null || project.IsArchived
            ? (default, Results.Problem(statusCode: 404, title: "Project not found", detail: $"No active project has the slug '{slug}'."))
            : (project.Id, null);
    }

    private static async Task<IResult> SendProjectVexAsync(TrombaDbContext db, ClaimsPrincipal user, Guid projectId, string slug, string? format,
        string? sbomSerialNumber, bool includeResolved, CancellationToken ct)
    {
        if (VexFormat(format) is not { } vexFormat) return Invalid("format", UnknownVexFormat);
        var serialNumber = VexProduct.ReadSerialNumber(sbomSerialNumber);
        if (serialNumber is null && !string.IsNullOrWhiteSpace(sbomSerialNumber))
            return Invalid("sbomSerialNumber", "Use the serialNumber of a CycloneDX SBOM: urn:uuid: and a UUID.");
        var now = DateTimeOffset.UtcNow;
        var document = (await VexSource.ForProjectAsync(db, projectId, serialNumber, includeResolved, now, ct))!;
        return await SendAsync(db, user, "vex", vexFormat, nameof(Project), projectId, $"{slug}-vex", WriteVex(document, vexFormat), now, ct);
    }

    private static string? VexFormat(string? format) =>
        ReportFormats.Normalize(format ?? ReportFormats.CycloneDxVex) is { } known && ReportFormats.IsVex(known) ? known : null;

    internal static string WriteVex(VexDocument document, string format) => format == ReportFormats.OpenVex ? document.ToOpenVex() : document.ToCycloneDx();

    private static async Task<IResult> SendAsync(TrombaDbContext db, ClaimsPrincipal user, string reportType, string format, string entityType, Guid entityId,
        string name, string content, DateTimeOffset now, CancellationToken ct)
    {
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = user.Identity?.Name ?? "unknown", Action = "Report.Exported", EntityType = entityType, EntityId = entityId.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { reportType, format, apiKeyId = user.FindFirstValue(AuthClaimTypes.ApiKeyId) }), Timestamp = now
        });
        await db.SaveChangesAsync(ct);
        var (contentType, extension) = ReportFormats.FileMetadata(format);
        var safeName = string.Concat(name.Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'));
        return Results.File(Encoding.UTF8.GetBytes(content), contentType, $"{safeName}-{now:yyyy-MM-dd}.{extension}");
    }

    private static IResult Invalid(string field, string message) => Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });
}
