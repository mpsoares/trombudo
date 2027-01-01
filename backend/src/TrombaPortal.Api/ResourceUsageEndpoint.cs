using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Api;

internal static class ResourceUsageEndpoint
{
    internal static void MapResourceUsage(this WebApplication app)
    {
        var key = app.Configuration["QuotaReadKey"];
        if (key is not { Length: >= 32 }) return;
        var expected = Encoding.UTF8.GetBytes(key);
        app.MapGet("/internal/operator/usage", async (HttpContext context, InstallationPolicy policy,
            TrombaDbContext db, CancellationToken ct) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            if (!policy.Managed || !CryptographicOperations.FixedTimeEquals(expected,
                    Encoding.UTF8.GetBytes(context.Request.Headers["X-Quota-Key"].ToString())))
                return Results.NotFound();

            var month = await db.Database.SqlQueryRaw<DateOnly>(
                "SELECT date_trunc('month', statement_timestamp() AT TIME ZONE 'UTC')::date AS \"Value\"").SingleAsync(ct);
            var uploads = await db.Database.SqlQuery<long>(
                $"SELECT accepted_uploads AS \"Value\" FROM resource_quota_months WHERE month = {month}").SingleOrDefaultAsync(ct);
            return Results.Ok(new ResourceUsage(policy.Installation!, month.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture),
                await db.Projects.CountAsync(ct), await db.Users.CountAsync(x => x.IsActive, ct),
                await db.ProjectTeamsIntegrations.CountAsync(x => x.Enabled, ct) +
                await db.ProjectAzureDevOpsIntegrations.CountAsync(x => x.Enabled, ct), uploads, policy.Rejected));
        }).AllowAnonymous().ExcludeFromDescription();
    }
}
