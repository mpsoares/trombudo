using System.Security.Claims;
using System.Text.Json;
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

public static class ReportWorkspaceEndpoints
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public static IEndpointRouteBuilder MapReportWorkspaceEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/reports")
            .WithTags("Reports Workspace");

        group.MapPost("/export", ExportSyncAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ExportSyncReport")
            .WithSummary("Stream a small single-project report synchronously using the unified ReportModel (JSON, CSV, HTML, SARIF, CycloneDX, SPDX, NOTICE.txt).")
            .Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapPost("/artifacts", RequestArtifactAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("CreateReportArtifact")
            .WithSummary("Queue asynchronous report generation (PDF, multi-project, Executive/Compliance, or saved snapshot).")
            .Produces<ReportArtifactResponse>(StatusCodes.Status202Accepted)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapGet("/artifacts", ListArtifactsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ListReportArtifacts")
            .WithSummary("List generated and queued report snapshots accessible to the current role.")
            .Produces<ReportArtifactPageResponse>(StatusCodes.Status200OK);

        group.MapGet("/artifacts/{id:guid}", GetArtifactAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetReportArtifact")
            .WithSummary("Get metadata and generation status for a single report artifact.")
            .Produces<ReportArtifactResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapGet("/artifacts/{id:guid}/download", DownloadArtifactAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("DownloadReportArtifact")
            .WithSummary("Download (or preview HTML for) a completed report artifact.")
            .Produces(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status410Gone);

        group.MapGet("/settings", GetSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("GetReportSettings")
            .WithSummary("Get report artifact retention settings (Admin only).")
            .Produces<ReportSettingsResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        group.MapPut("/settings", UpdateSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdateReportSettings")
            .WithSummary("Update report artifact retention TTL in days (Admin only).")
            .Produces<ReportSettingsResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> ExportSyncAsync(
        GenerateReportRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        TrombaPortal.Infrastructure.IRegionalSettings regional,
        CancellationToken ct)
    {
        var (reportType, format, validationError) = ValidateTypeAndFormat(request.ReportType, request.Format, request.ProjectId);
        if (validationError is not null) return validationError;

        if (!IsAuthorizedForReport(user, reportType!, request.ProjectId))
        {
            return Forbidden(ReportNeeds(reportType!));
        }

        if (format == ReportFormats.Pdf || !request.ProjectId.HasValue)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["PDF and multi-project reports run asynchronously. Submit them to POST /api/v1/reports/artifacts."]
            });
        }

        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == request.ProjectId.Value)
            .Select(p => new { p.Id, p.Slug })
            .FirstOrDefaultAsync(ct);
        if (project is null)
        {
            return Results.Problem(title: "Project not found", detail: $"Project '{request.ProjectId}' was not found.", statusCode: StatusCodes.Status404NotFound);
        }

        var scope = ToScope(request);
        var actor = GetActor(user);
        var model = await ReportModelBuilder.BuildAsync(reportType!, scope, actor, db, ct, format);
        var rendered = ReportRenderers.Render(model, format!, regional.Locale);

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Report.Exported",
            EntityType = "Report",
            EntityId = project.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                reportType,
                format,
                projectId = project.Id,
                projectSlug = project.Slug
            }, JsonOptions),
            Timestamp = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync(ct);

        return Results.File(rendered.Bytes, rendered.ContentType, rendered.FileName);
    }

    /// <summary>The title in the list of reports. The report itself has the full name.</summary>
    private static string ShortTitle(string title)
    {
        const int max = 200;
        if (title.Length <= max) return title;
        // Never cuts a character that takes two chars in half.
        return title[..(char.IsHighSurrogate(title[max - 2]) ? max - 2 : max - 1)] + "…";
    }

    private static async Task<IResult> RequestArtifactAsync(
        GenerateReportRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        ReportJobService jobService,
        IReportGenerationNotifier? notifier,
        CancellationToken ct)
    {
        var (reportType, format, validationError) = ValidateTypeAndFormat(request.ReportType, request.Format, request.ProjectId);
        if (validationError is not null) return validationError;

        if (!IsAuthorizedForReport(user, reportType!, request.ProjectId))
        {
            return Forbidden(ReportNeeds(reportType!));
        }

        string? projectName = null;
        string? projectSlug = null;
        if (request.ProjectId.HasValue)
        {
            var project = await db.Projects.AsNoTracking()
                .Where(p => p.Id == request.ProjectId.Value)
                .Select(p => new { p.Id, p.Name, p.Slug })
                .FirstOrDefaultAsync(ct);
            if (project is null)
            {
                return Results.Problem(title: "Project not found", detail: $"Project '{request.ProjectId}' was not found.", statusCode: StatusCodes.Status404NotFound);
            }
            projectName = project.Name;
            projectSlug = project.Slug;
        }

        string? groupName = null;
        if (request.GroupId.HasValue)
        {
            groupName = await db.ProjectGroups.AsNoTracking()
                .Where(g => g.Id == request.GroupId.Value)
                .Select(g => g.Name)
                .FirstOrDefaultAsync(ct);
            if (groupName is null)
            {
                return Results.Problem(title: "Project group not found", detail: $"Project group '{request.GroupId}' was not found.", statusCode: StatusCodes.Status404NotFound);
            }
        }

        var now = DateTimeOffset.UtcNow;
        var retentionDays = await jobService.GetRetentionDaysAsync(ct);
        var scope = ToScope(request);
        var actor = GetActor(user);
        var userId = TryGetUserId(user);

        var scopeLabel = projectName is not null
            ? projectName
            : groupName is not null
                ? $"Group: {groupName}"
                : !string.IsNullOrWhiteSpace(request.Team)
                    ? $"Team: {request.Team.Trim()}"
                    : request.Tier.HasValue
                        ? $"Tier: {request.Tier.Value}"
                        : "Entire Organization";

        var artifact = new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = reportType!,
            Format = format!,
            Title = ShortTitle($"{ReportTypes.DisplayName(reportType!)} · {scopeLabel}"),
            ProjectId = request.ProjectId,
            ScopeJson = JsonSerializer.Serialize(scope, JsonOptions),
            Status = ReportArtifactStatuses.Pending,
            RequestedByUserId = userId,
            RequestedBy = actor,
            CreatedAtUtc = now,
            ExpiresAtUtc = now.AddDays(retentionDays)
        };

        db.ReportArtifacts.Add(artifact);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Report.ArtifactRequested",
            EntityType = "ReportArtifact",
            EntityId = artifact.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                artifact.ReportType,
                artifact.Format,
                artifact.ProjectId,
                projectSlug,
                request.GroupId,
                artifact.ExpiresAtUtc
            }, JsonOptions),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);
        notifier?.NotifyQueued();

        return Results.Accepted($"/api/v1/reports/artifacts/{artifact.Id}", ToResponse(artifact, DateTimeOffset.UtcNow));
    }

    private static async Task<IResult> ListArtifactsAsync(
        [FromQuery] string? reportType,
        [FromQuery] string? status,
        [FromQuery] Guid? projectId,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var size = Math.Clamp(pageSize ?? 25, 1, 100);
        var number = Math.Clamp(page ?? 1, 1, int.MaxValue / size);

        var query = db.ReportArtifacts.AsNoTracking();
        // The same rules as IsAuthorizedForReport, in SQL.
        if (!user.CanDecideLicenses())
        {
            query = query.Where(a => a.ReportType != ReportTypes.LicenseCompliance);
        }
        if (!user.CanDecideLicenses() && !user.CanDecideAppSec())
        {
            query = query.Where(a =>
                a.ProjectId != null
                && (a.ReportType == ReportTypes.Technical || a.ReportType == ReportTypes.Sbom));
        }

        if (!string.IsNullOrWhiteSpace(reportType))
        {
            var normalized = ReportTypes.Normalize(reportType);
            if (normalized is not null) query = query.Where(a => a.ReportType == normalized);
        }
        // Use the same cutoff for filtering, counts and display. Only cleanup changes stored status.
        var now = DateTimeOffset.UtcNow;
        if (!string.IsNullOrWhiteSpace(status))
        {
            var requested = status.Trim();
            query = requested == ReportArtifactStatuses.Expired
                ? query.Where(a => a.Status == ReportArtifactStatuses.Expired || a.ExpiresAtUtc <= now)
                : query.Where(a => a.Status == requested && a.ExpiresAtUtc > now);
        }
        if (projectId.HasValue)
        {
            query = query.Where(a => a.ProjectId == projectId.Value);
        }

        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(a => a.CreatedAtUtc)
            .ThenBy(a => a.Id)
            .Skip((number - 1) * size)
            .Take(size)
            .ToListAsync(ct);

        return Results.Ok(new ReportArtifactPageResponse(
            items.Select(a => ToResponse(a, now)).ToList(),
            number,
            size,
            total));
    }

    private static async Task<IResult> GetArtifactAsync(
        Guid id,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var artifact = await db.ReportArtifacts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id, ct);
        if (artifact is null)
        {
            return Results.Problem(title: "Report artifact not found", statusCode: StatusCodes.Status404NotFound);
        }

        if (!IsAuthorizedForReport(user, artifact.ReportType, artifact.ProjectId))
        {
            return Forbidden("You are not authorized to view this report artifact.");
        }

        return Results.Ok(ToResponse(artifact, DateTimeOffset.UtcNow));
    }

    private static async Task<IResult> DownloadArtifactAsync(
        Guid id,
        [FromQuery] bool? inline,
        ClaimsPrincipal user,
        TrombaDbContext db,
        ReportArtifactStorage storage,
        CancellationToken ct)
    {
        var artifact = await db.ReportArtifacts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id, ct);
        if (artifact is null)
        {
            return Results.Problem(title: "Report artifact not found", statusCode: StatusCodes.Status404NotFound);
        }

        if (!IsAuthorizedForReport(user, artifact.ReportType, artifact.ProjectId))
        {
            return Forbidden("You are not authorized to download this report artifact.");
        }

        if (artifact.Status == ReportArtifactStatuses.Expired || artifact.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            return Results.Problem(title: "Report artifact expired", detail: "This report artifact has expired and is no longer available.", statusCode: StatusCodes.Status410Gone);
        }

        if (artifact.Status != ReportArtifactStatuses.Completed)
        {
            return Results.Problem(
                title: "Report artifact not ready",
                detail: $"Artifact status is '{artifact.Status}'.",
                statusCode: StatusCodes.Status409Conflict);
        }

        var stream = storage.OpenRead(artifact.StoragePath);
        if (stream is null)
        {
            return Results.Problem(title: "Report file unavailable", detail: "The generated report file is no longer in storage.", statusCode: StatusCodes.Status410Gone);
        }

        var actor = GetActor(user);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Report.ArtifactDownloaded",
            EntityType = "ReportArtifact",
            EntityId = artifact.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                artifact.ReportType,
                artifact.Format,
                artifact.ProjectId,
                artifact.FileName
            }, JsonOptions),
            Timestamp = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync(ct);

        var contentType = artifact.ContentType ?? ReportFormats.FileMetadata(artifact.Format).ContentType;
        if (inline == true && artifact.Format is ReportFormats.Html or ReportFormats.InteractiveHtml)
        {
            return Results.Stream(stream, contentType);
        }

        return Results.Stream(stream, contentType, artifact.FileName ?? $"report-{artifact.Id:N}");
    }

    private static async Task<IResult> GetSettingsAsync(
        TrombaDbContext db,
        ReportJobService jobService,
        CancellationToken ct)
    {
        var row = await db.ReportSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        var days = row?.RetentionDays ?? await jobService.GetRetentionDaysAsync(ct);
        return Results.Ok(new ReportSettingsResponse(days, row?.UpdatedBy, row?.UpdatedAtUtc));
    }

    private static async Task<IResult> UpdateSettingsAsync(
        UpdateReportSettingsRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        if (request.RetentionDays is < 1 or > 365)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["retentionDays"] = ["RetentionDays must be between 1 and 365."]
            });
        }

        var now = DateTimeOffset.UtcNow;
        var actor = GetActor(user);
        var row = await db.ReportSettings.FirstOrDefaultAsync(ct);
        if (row is null)
        {
            row = new ReportSettings { Id = Guid.NewGuid() };
            db.ReportSettings.Add(row);
        }

        row.RetentionDays = request.RetentionDays;
        row.UpdatedBy = actor;
        row.UpdatedAtUtc = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "Report.SettingsUpdated",
            EntityType = "ReportSettings",
            EntityId = row.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { row.RetentionDays }, JsonOptions),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);
        return Results.Ok(new ReportSettingsResponse(row.RetentionDays, row.UpdatedBy, row.UpdatedAtUtc));
    }

    private static (string? ReportType, string? Format, IResult? Error) ValidateTypeAndFormat(string? rawType, string? rawFormat, Guid? projectId)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var reportType = ReportTypes.Normalize(rawType);
        var format = ReportFormats.Normalize(rawFormat);

        if (reportType is null)
            errors["reportType"] = ["Unsupported reportType. Expected: executive, technical, license-compliance, or sbom."];
        if (format is null)
            errors["format"] = ["Unsupported format. Expected: html, interactive-html, pdf, json, csv, sarif, cyclonedx, spdx, spdx3, cdx-vex, openvex, or notice."];
        else if (reportType is not null && !ReportFormats.IsSupportedFor(reportType, format))
            errors["format"] = [$"Format '{format}' is not supported for report type '{reportType}'."];
        else if (ReportFormats.NeedsOneProject(format) && projectId is null)
            errors["format"] = [$"A '{format}' file describes one project. Choose a project{(ReportFormats.IsVex(format) ? "" : ", or use 'spdx' for several")}."];

        return errors.Count > 0 ? (null, null, Results.ValidationProblem(errors)) : (reportType, format, null);
    }

    /// <summary>Rules: <c>plan/specs/auditor-roles.md</c>, section 3.5.</summary>
    private static bool IsAuthorizedForReport(ClaimsPrincipal user, string reportType, Guid? projectId) => reportType switch
    {
        ReportTypes.LicenseCompliance => user.CanDecideLicenses(),
        ReportTypes.Technical or ReportTypes.Sbom when projectId.HasValue => true,
        _ => user.CanDecideLicenses() || user.CanDecideAppSec()
    };

    private static string ReportNeeds(string reportType) => reportType == ReportTypes.LicenseCompliance
        ? "Only License Auditors, Auditors and Admins can create license compliance reports."
        : "Only auditors and Admins can create executive reports, and reports for several projects.";

    private static ReportScope ToScope(GenerateReportRequest request) => new(
        ProjectId: request.ProjectId,
        GroupId: request.GroupId,
        Team: string.IsNullOrWhiteSpace(request.Team) ? null : request.Team.Trim(),
        Tier: request.Tier,
        Days: request.Days,
        StaleDays: request.StaleDays,
        Status: request.Status,
        Severity: request.Severity,
        IsKev: request.IsKev,
        IncludeDev: request.IncludeDev,
        IncludeTest: request.IncludeTest,
        IncludeExcluded: request.IncludeExcluded);

    private static ReportArtifactResponse ToResponse(ReportArtifact a, DateTimeOffset now) => new(
        a.Id,
        a.ReportType,
        a.Format,
        a.Title,
        a.ProjectId,
        a.ScopeJson,
        a.SourceRevision,
        a.AssessmentId,
        a.ExpiresAtUtc <= now ? ReportArtifactStatuses.Expired : a.Status,
        a.FileName,
        a.FileSizeBytes,
        a.ErrorMessage,
        a.RequestedBy,
        a.CreatedAtUtc,
        a.CompletedAtUtc,
        a.ExpiresAtUtc);

    private static string GetActor(ClaimsPrincipal user) =>
        user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static Guid? TryGetUserId(ClaimsPrincipal user) =>
        Guid.TryParse(user.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ? id : null;

    private static IResult Forbidden(string detail) =>
        Results.Problem(title: "Forbidden", detail: detail, statusCode: StatusCodes.Status403Forbidden);
}
