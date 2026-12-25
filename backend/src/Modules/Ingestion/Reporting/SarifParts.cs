using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// What a code scanning tool needs to place, track and rank a result, shared by both SARIF exports. The limits are those of
/// GitHub code scanning: a line number is required, a result has at most 1,000 locations, and only <c>primaryLocationLineHash</c> tracks a result.
/// </summary>
public static class SarifParts
{
    private const int MaxLocations = 1000;

    /// <summary>Manifest paths of the components each finding is in now, direct dependencies first.</summary>
    public static async Task<ILookup<Guid, string>> LoadPathsAsync(TrombaDbContext db, Guid[] findingIds, CancellationToken ct)
    {
        var rows = await db.FindingComponents.AsNoTracking()
            .Where(c => findingIds.Contains(c.FindingId) && c.Component.Status == ComponentStatus.Active && c.Component.Path != "")
            .Select(c => new { c.FindingId, c.Component.Path, c.IsDirect })
            .ToListAsync(ct);
        return rows.OrderByDescending(r => r.IsDirect).ThenBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
            .ToLookup(r => r.FindingId, r => r.Path);
    }

    public static object[] Locations(IEnumerable<string>? paths, string ecosystem, string package, string version)
    {
        // The portal stores the manifest, not the line, so line 1 stands for the file.
        var files = (paths ?? []).Take(MaxLocations).Select(path => (object)new
        {
            physicalLocation = new
            {
                artifactLocation = new { uri = string.Join('/', path.Split('/').Select(Uri.EscapeDataString)) },
                region = new { startLine = 1 }
            }
        }).ToArray();
        return files.Length > 0
            ? files
            : [new { logicalLocations = new[] { new { name = package, fullyQualifiedName = $"{ecosystem}:{package}@{version}", kind = "module" } } }];
    }

    /// <summary>The first value is the one the CLI writes. The second also tells projects apart.</summary>
    public static Dictionary<string, string> Fingerprints(Guid projectId, string externalId, string ecosystem, string package, string version)
    {
        var finding = $"{externalId}|{ecosystem}|{package}|{version}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{projectId}|{finding}"));
        return new()
        {
            ["trombaFinding/v1"] = finding,
            ["primaryLocationLineHash"] = $"{Convert.ToHexStringLower(hash)[..32]}:1"
        };
    }

    /// <summary>Findings store a severity rating and no CVSS score, so the score is a fixed one inside that rating's range.</summary>
    public static Dictionary<string, object> RuleProperties(FindingType type, FindingSeverity worst, bool isKev)
    {
        if (type == FindingType.License) return new() { ["tags"] = new[] { "license", "compliance" } };

        var properties = new Dictionary<string, object>
        {
            ["tags"] = isKev ? new[] { "security", "kev", "vulnerability" } : new[] { "security", "vulnerability" }
        };
        var score = worst switch
        {
            FindingSeverity.Critical => "9.5",
            FindingSeverity.High => "7.5",
            FindingSeverity.Medium => "5.0",
            FindingSeverity.Low => "2.5",
            _ => null
        };
        if (score is not null) properties["security-severity"] = score;
        return properties;
    }
}
