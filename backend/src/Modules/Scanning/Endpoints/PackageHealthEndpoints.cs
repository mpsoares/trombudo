using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Health;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Scanning.Endpoints;

public sealed record PackageHealthSettingsResponse(
    bool Enabled,
    int AbandonedAfterDays,
    string? UpdatedBy,
    DateTimeOffset? UpdatedAtUtc);

public sealed record UpdatePackageHealthSettingsRequest(
    bool Enabled,
    int AbandonedAfterDays);

internal static class PackageHealthEndpoints
{
    public static IEndpointRouteBuilder MapPackageHealthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/package-health")
            .WithTags("PackageHealth");

        group.MapGet("/settings", GetSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetPackageHealthSettings")
            .Produces<PackageHealthSettingsResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        group.MapPut("/settings", UpdateSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithName("UpdatePackageHealthSettings")
            .Produces<PackageHealthSettingsResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> GetSettingsAsync(TrombaDbContext db, CancellationToken ct)
    {
        var row = await db.PackageHealthSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        if (row is null)
        {
            return Results.Ok(new PackageHealthSettingsResponse(
                PackageHealthRules.DefaultEnabled,
                PackageHealthRules.DefaultAbandonedAfterDays,
                null,
                null));
        }

        return Results.Ok(new PackageHealthSettingsResponse(
            row.Enabled,
            row.AbandonedAfterDays,
            row.UpdatedBy,
            row.UpdatedAtUtc));
    }

    private static async Task<IResult> UpdateSettingsAsync(
        UpdatePackageHealthSettingsRequest request,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        if (request.AbandonedAfterDays < PackageHealthRules.MinAbandonedAfterDays
            || request.AbandonedAfterDays > PackageHealthRules.MaxAbandonedAfterDays)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["abandonedAfterDays"] =
                [
                    $"AbandonedAfterDays must be between {PackageHealthRules.MinAbandonedAfterDays} and {PackageHealthRules.MaxAbandonedAfterDays}."
                ]
            });
        }

        var now = DateTimeOffset.UtcNow;
        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

        var row = await db.PackageHealthSettings.FirstOrDefaultAsync(ct);
        bool oldEnabled;
        int oldAbandonedAfterDays;

        if (row is null)
        {
            oldEnabled = PackageHealthRules.DefaultEnabled;
            oldAbandonedAfterDays = PackageHealthRules.DefaultAbandonedAfterDays;
            row = new PackageHealthSettings
            {
                Id = Guid.NewGuid(),
                Enabled = request.Enabled,
                AbandonedAfterDays = request.AbandonedAfterDays,
                UpdatedBy = actor,
                UpdatedAtUtc = now
            };
            db.PackageHealthSettings.Add(row);
        }
        else
        {
            oldEnabled = row.Enabled;
            oldAbandonedAfterDays = row.AbandonedAfterDays;
            row.Enabled = request.Enabled;
            row.AbandonedAfterDays = request.AbandonedAfterDays;
            row.UpdatedBy = actor;
            row.UpdatedAtUtc = now;
        }

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "PackageHealth.SettingsUpdated",
            EntityType = "PackageHealthSettings",
            EntityId = row.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                oldEnabled,
                newEnabled = row.Enabled,
                oldAbandonedAfterDays,
                newAbandonedAfterDays = row.AbandonedAfterDays
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);

        return Results.Ok(new PackageHealthSettingsResponse(
            row.Enabled,
            row.AbandonedAfterDays,
            row.UpdatedBy,
            row.UpdatedAtUtc));
    }
}
