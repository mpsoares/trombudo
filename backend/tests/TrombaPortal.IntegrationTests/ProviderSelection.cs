using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.IntegrationTests;

internal static class ProviderSelection
{
    /// <summary>What the migration does for an installation that already used Azure DevOps. A new one starts without a provider.</summary>
    public static Task SelectAzureDevOpsAsync(this TrombaDbContext db) =>
        db.Database.ExecuteSqlAsync($"""UPDATE integration_provider SET "Provider" = 'AzureDevOps'""");
}
