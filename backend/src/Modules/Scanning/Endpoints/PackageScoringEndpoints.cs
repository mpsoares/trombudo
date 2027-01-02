using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Scanning.Endpoints;

public sealed record PackageScoreSettingsResponse(bool Enabled, bool DepsDevEnabled, bool RegistryDownloadsEnabled, string? UpdatedBy, DateTimeOffset? UpdatedAtUtc);

public sealed record UpdatePackageScoreSettingsRequest(bool Enabled, bool DepsDevEnabled, bool RegistryDownloadsEnabled);

internal static class PackageScoringEndpoints
{
    public static void MapPackageScoringEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/package-scoring").WithTags("PackageScoring");
        group.MapGet("/settings", async (TrombaDbContext db, CancellationToken ct) =>
                Results.Ok(Response(await db.PackageScoreSettings.AsNoTracking().FirstOrDefaultAsync(ct) ?? new PackageScoreSettings())))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetPackageScoreSettings")
            .Produces<PackageScoreSettingsResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);
        group.MapPut("/settings", UpdateAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdatePackageScoreSettings")
            .Produces<PackageScoreSettingsResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);
    }

    private static async Task<IResult> UpdateAsync(UpdatePackageScoreSettingsRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        var row = await db.PackageScoreSettings.FirstOrDefaultAsync(ct);
        if (row is null) db.PackageScoreSettings.Add(row = new PackageScoreSettings { Id = Guid.NewGuid() });
        var old = new { row.Enabled, row.DepsDevEnabled, row.RegistryDownloadsEnabled };
        (row.Enabled, row.DepsDevEnabled, row.RegistryDownloadsEnabled) = (request.Enabled, request.DepsDevEnabled, request.RegistryDownloadsEnabled);
        (row.UpdatedBy, row.UpdatedAtUtc) = (actor, DateTimeOffset.UtcNow);
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = "PackageScoring.SettingsUpdated", EntityType = nameof(PackageScoreSettings), EntityId = row.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new { old, @new = request }), Timestamp = row.UpdatedAtUtc.Value
        });
        await db.SaveChangesAsync(ct);
        return Results.Ok(Response(row));
    }

    private static PackageScoreSettingsResponse Response(PackageScoreSettings row) =>
        new(row.Enabled, row.DepsDevEnabled, row.RegistryDownloadsEnabled, row.UpdatedBy, row.UpdatedAtUtc);
}
