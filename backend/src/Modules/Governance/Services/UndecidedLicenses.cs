using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Governance.Endpoints;

namespace TrombaPortal.Modules.Governance.Services;

/// <summary>What the page <b>Package approvals</b> lists as undecided for all projects, by license instead of by package.</summary>
public static class UndecidedLicenses
{
    private const string PackagePrefix = "package:";

    /// <summary>One key per license, and one per package without a known license, because each of those needs a look of its own.</summary>
    public static async Task<HashSet<string>> LoadAsync(TrombaDbContext db, CancellationToken ct)
    {
        var (rows, _) = await PackageApprovalEndpoints.LoadAsync(db, projectId: null, ct);
        return rows.Where(r => r.Permission == PackagePermissionDecision.Pending)
            .SelectMany(r => r.Undecided.Select(license => EffectiveLicense.IsMissing(license)
                ? $"{PackagePrefix}{r.Package.Ecosystem}:{PackageSelector.NameKey(r.Package.Ecosystem, r.Package.Name)}"
                : $"license:{license.ToUpperInvariant()}"))
            .ToHashSet(StringComparer.Ordinal);
    }

    public static bool IsPackage(string key) => key.StartsWith(PackagePrefix, StringComparison.Ordinal);
}
