using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.PackageScoring;

/// <summary>What the job that scores packages and the pages that show the scores share.</summary>
public static class PackageScoreRules
{
    public static readonly string[] Ecosystems = ["nuget", "npm", "pypi", "maven", "go", "cargo"];

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Scoring is on until an admin turns it off.</summary>
    public static async Task<bool> IsEnabledAsync(TrombaDbContext db, CancellationToken ct) =>
        await db.PackageScoreSettings.AsNoTracking().Select(s => (bool?)s.Enabled).FirstOrDefaultAsync(ct) ?? true;

    public static string Write(PackageScoreFactors factors) => JsonSerializer.Serialize(factors, Json);

    public static PackageScoreFactors ReadFactors(string json)
    {
        var read = JsonSerializer.Deserialize<PackageScoreFactors>(json, Json);
        return new(read?.Security ?? [], read?.Activity ?? [], read?.Popularity ?? [], read?.Quality ?? [], read?.ScorecardSecurity);
    }
}
