using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

/// <param name="EmailState">Whether the mail server is set up. Without it no e-mail goes out.</param>
public sealed record AdvisoryAlertSettingsResponse(AdvisoryAlertThreshold MinAlertSeverity, bool AlertOnKev, bool EmailEnabled,
    bool NotifyProjectOwnerEmail, bool IncludeThirdPartyProjects, EmailState EmailState, string? UpdatedBy, DateTimeOffset? UpdatedAtUtc);

public sealed record UpdateAdvisoryAlertSettingsRequest(AdvisoryAlertThreshold MinAlertSeverity, bool AlertOnKev, bool EmailEnabled,
    bool NotifyProjectOwnerEmail, bool IncludeThirdPartyProjects);

internal static class AdvisoryAlertEndpoints
{
    private static readonly JsonSerializerOptions AuditJson = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    internal static void MapAdvisoryAlerts(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/advisory-alerts").WithTags("AdvisoryAlerts");
        group.MapGet("/settings", async (TrombaDbContext db, EmailSettings email, CancellationToken ct) =>
                Results.Ok(Response(await db.AdvisoryAlertSettings.AsNoTracking().FirstOrDefaultAsync(ct) ?? new AdvisoryAlertSettings(), email)))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetAdvisoryAlertSettings")
            .Produces<AdvisoryAlertSettingsResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);
        group.MapPut("/settings", UpdateAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdateAdvisoryAlertSettings")
            .Produces<AdvisoryAlertSettingsResponse>()
            .ProducesValidationProblem()
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);
    }

    private static async Task<IResult> UpdateAsync(UpdateAdvisoryAlertSettingsRequest request, ClaimsPrincipal user, TrombaDbContext db,
        EmailSettings email, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        if (!Enum.IsDefined(request.MinAlertSeverity)) errors["minAlertSeverity"] = ["Choose KevOnly, Critical, High, Medium or Low."];
        var row = await db.AdvisoryAlertSettings.FirstOrDefaultAsync(ct);
        // Only switching on needs the mail server, so that the other settings can be changed while it is missing.
        if (request.EmailEnabled && row is not { EmailEnabled: true } && email.State != EmailState.Ready)
            errors["emailEnabled"] = ["Set up the mail server first."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        if (row is null) db.AdvisoryAlertSettings.Add(row = new AdvisoryAlertSettings { Id = Guid.NewGuid() });
        var old = new UpdateAdvisoryAlertSettingsRequest(row.MinAlertSeverity, row.AlertOnKev, row.EmailEnabled, row.NotifyProjectOwnerEmail, row.IncludeThirdPartyProjects);
        (row.MinAlertSeverity, row.AlertOnKev, row.EmailEnabled) = (request.MinAlertSeverity, request.AlertOnKev, request.EmailEnabled);
        (row.NotifyProjectOwnerEmail, row.IncludeThirdPartyProjects) = (request.NotifyProjectOwnerEmail, request.IncludeThirdPartyProjects);
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        (row.UpdatedBy, row.UpdatedAtUtc) = (actor, DateTimeOffset.UtcNow);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = "AdvisoryAlerts.SettingsUpdated", EntityType = nameof(AdvisoryAlertSettings), EntityId = row.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { old, @new = request }, AuditJson), Timestamp = row.UpdatedAtUtc.Value
        });
        await db.SaveChangesAsync(ct);
        return Results.Ok(Response(row, email));
    }

    private static AdvisoryAlertSettingsResponse Response(AdvisoryAlertSettings row, EmailSettings email) => new(row.MinAlertSeverity, row.AlertOnKev,
        row.EmailEnabled, row.NotifyProjectOwnerEmail, row.IncludeThirdPartyProjects, email.State, row.UpdatedBy, row.UpdatedAtUtc);
}
