using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Infrastructure.Vex;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class IncidentEndpoints
{
    private static readonly JsonSerializerOptions ExportJson = new(JsonSerializerDefaults.Web) { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    internal static void MapIncidents(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/incidents").WithTags("Incidents");
        group.MapPost("/preview", Preview).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("PreviewIncident").Produces<IncidentPreview>().ProducesProblem(400).ProducesProblem(403);
        group.MapPost("/export", ExportAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("ExportIncident").WithSummary("Downloads the impact of an advisory or a package as CSV, JSON or OpenVEX.")
            .Produces<string>(200, "text/csv", "application/json").ProducesValidationProblem().ProducesProblem(403);
        group.MapPost("/respond", Respond).RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("RespondToIncident").Produces<IncidentQueued>(202).ProducesProblem(400)
            .ProducesProblem(403).ProducesProblem(409);
    }

    private static async Task<IResult> Preview(IncidentRequest request, ClaimsPrincipal user, IAuthorizationService authorization,
        IncidentService service, CancellationToken ct)
    {
        var query = IncidentQuery.Parse(request.Query);
        if (query is null) return InvalidQuery();
        if (request.IncludeReleases && !(await authorization.AuthorizeAsync(user, AuthPolicies.RequireAppSecAuditor)).Succeeded)
            return Results.Problem(statusCode: 403, title: "Releases are compliance records. Only AppSec Auditors, Auditors and Admins can include them.");
        return Results.Ok((await service.PrepareAsync(query, request.Origin, request.Vendor, request.IncludeReleases, ct)).Preview);
    }

    private static async Task<IResult> ExportAsync(IncidentExportRequest request, ClaimsPrincipal user, IncidentService service,
        TrombaDbContext db, CancellationToken ct)
    {
        var format = request.Format?.Trim().ToLowerInvariant();
        if (format is not ("csv" or "json" or "openvex"))
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["format"] = ["Choose csv, json or openvex."] });
        var query = IncidentQuery.Parse(request.Query);
        if (query is null) return InvalidQuery();
        var (preview, _, vex) = await service.PrepareAsync(query, request.Origin, request.Vendor, includeReleases: false, ct);
        // OpenVEX does not allow a document without statements.
        if (format == "openvex" && vex.Count == 0)
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["format"] = ["No vulnerability matches, so there is nothing to state in OpenVEX. Use CSV or JSON."] });

        var now = DateTimeOffset.UtcNow;
        var company = await db.CompanyProfiles.AsNoTracking().Select(c => c.Name).FirstOrDefaultAsync(ct);
        var content = format switch
        {
            "csv" => IncidentCsv.Write(preview),
            "json" => JsonSerializer.Serialize(new IncidentExport(now, preview.Query, request.Origin, request.Vendor, preview.Aliases, preview.Warnings, preview.Projects), ExportJson),
            _ => new VexDocument(preview.Query, null, company, now, preview.Warnings.Length == 0 ? null : string.Join(" ", preview.Warnings), vex).ToOpenVex()
        };
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown",
            Action = "Report.Exported", EntityType = "Incident", EntityId = preview.PreviewId,
            DetailsJson = JsonSerializer.Serialize(new { reportType = "incident", format, preview.Query, Origin = request.Origin?.ToString(), request.Vendor,
                apiKeyId = user.FindFirstValue(AuthClaimTypes.ApiKeyId) }), Timestamp = now
        });
        await db.SaveChangesAsync(ct);
        var name = string.Concat(preview.Query.Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'));
        return Results.File(Encoding.UTF8.GetBytes(content), format == "csv" ? "text/csv" : "application/json",
            $"impact-{name}-{now:yyyy-MM-dd}.{(format == "openvex" ? "openvex.json" : format)}");
    }

    private static async Task<IResult> Respond(IncidentRequest request, ClaimsPrincipal user, IncidentService service,
        TrombaDbContext db, CancellationToken ct)
    {
        var query = IncidentQuery.Parse(request.Query);
        if (query is null) return InvalidQuery();
        var (preview, pending, _) = await service.PrepareAsync(query, request.Origin, request.Vendor, includeReleases: false, ct);
        if (preview.PreviewId != request.PreviewId || pending.Count == 0) return Refresh();

        db.OutboxMessages.AddRange(pending);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown",
            Action = "Incident.ResponseQueued", EntityType = "Incident", EntityId = preview.PreviewId,
            DetailsJson = JsonSerializer.Serialize(new { preview.Query, preview.TicketsToQueue, preview.AlertsToQueue,
                Projects = pending.Select(m => m.ProjectId).Distinct() }), Timestamp = DateTimeOffset.UtcNow
        });
        try
        {
            // The unique outbox keys and this audit record are committed together.
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException e) when (e.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Refresh();
        }
        return Results.Accepted(value: new IncidentQueued(preview.TicketsToQueue, preview.AlertsToQueue));
    }

    private static IResult InvalidQuery() => Results.Problem(statusCode: 400,
        title: "Enter a CVE, a GHSA, a package with a version or range, such as lodash@<4.17.21, or a Package URL.");
    private static IResult Refresh() => Results.Problem(statusCode: 409,
        title: "The impact changed or no new actions are available. Refresh and review the current results.");
}
