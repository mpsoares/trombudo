using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>
/// CLI contract (contracts/README.md): may these packages be used? Read-only, so asking about a package the portal has never
/// seen does not add it.
/// </summary>
internal static class PackagePermissionEndpoint
{
    private const int MaxPackages = 20_000;

    public static void MapPackagePermissionEndpoint(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost("/api/v1/policy/packages", DecideAsync)
            .RequireAuthorization(AuthPolicies.RequirePolicyRead).WithName("DecidePackagePermissions").WithTags("Governance")
            .Produces<PackagePermissionsResponse>().ProducesValidationProblem()
            .ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);

    private static async Task<IResult> DecideAsync(PackagePermissionsRequest request, ClaimsPrincipal user, TrombaDbContext db,
        string? project = null, CancellationToken ct = default)
    {
        var (projectId, slug, error) = await PolicyProjectScope.ResolveAsync(user, db, project, ct);
        if (error is not null) return error;
        if (request.Packages is not { Count: <= MaxPackages } packages)
            return Invalid("packages", $"Send a list of at most {MaxPackages} packages.");
        var bad = packages.Select((p, i) => (p, i)).FirstOrDefault(x => x.p is null || string.IsNullOrWhiteSpace(x.p.Ecosystem)
            || string.IsNullOrWhiteSpace(x.p.Name) || string.IsNullOrWhiteSpace(x.p.Version), (null!, -1));
        if (bad.i >= 0) return Invalid($"packages[{bad.i}]", "Each package needs an ecosystem, a name and a version.");

        var asked = packages.Select(p => (Ecosystem: p.Ecosystem!.Trim().ToLowerInvariant(), Name: p.Name!.Trim(),
            Version: p.Version!.Trim(), p.License)).ToList();
        var rules = await db.LicenseIdentificationRules.AsNoTracking().ToListAsync(ct);
        var licenseRules = LicenseRuleSet.Build(
            await db.LicensePolicies.AsNoTracking().Where(p => p.ProjectId == null || p.ProjectId == projectId).ToListAsync(ct), projectId);
        var decisions = new PackageDecisionIndex(await db.PackageDecisions.AsNoTracking()
            .Where(d => d.RevokedAt == null && (d.ProjectId == null || d.ProjectId == projectId)).ToListAsync(ct));

        // The portal may know a license this scan could not find.
        var names = asked.Where(p => EffectiveLicense.IsMissing(p.License)).Select(p => p.Name.ToLowerInvariant()).Distinct().ToArray();
        var known = names.Length == 0 ? [] : (await db.Packages.AsNoTracking()
                .Where(p => p.License != null && names.Contains(p.Name.ToLower()))
                .Select(p => new { p.Ecosystem, p.Name, p.Version, p.License, p.LicenseSource }).ToListAsync(ct))
            .Where(p => !EffectiveLicense.IsMissing(p.License))
            .GroupBy(p => (p.Ecosystem, PackageSelector.NameKey(p.Ecosystem, p.Name), p.Version))
            .ToDictionary(g => g.Key, g => (g.First().License, g.First().LicenseSource));

        var answers = asked.Select(p =>
        {
            var (knownLicense, knownSource) = known.GetValueOrDefault((p.Ecosystem, PackageSelector.NameKey(p.Ecosystem, p.Name), p.Version));
            var license = EffectiveLicense.Resolve(p.License, knownLicense,
                EffectiveLicense.IdentifiedBy(rules, p.Ecosystem, p.Name, p.Version, knownLicense, knownSource)?.LicenseId);
            var result = PackagePermission.Decide(p.Ecosystem, p.Name, p.Version, license, projectId,
                decisions.For(p.Ecosystem, p.Name), licenseRules);
            return new PackagePermissionAnswer(p.Ecosystem, p.Name, p.Version, result.Decision,
                result.AuditStatus == PackageAuditStatus.Pending, license, result.DecidedBy, Reason(result, license));
        }).ToList();
        return Results.Ok(new PackagePermissionsResponse(slug, answers));
    }

    // Shown in pipeline logs, so it names the rule and never the reviewer or their notes.
    private static string Reason(PackagePermissionResult result, string? license) => result switch
    {
        { PackageDecision: { } d } => $"{(result.Decision == PackagePermissionDecision.Denied ? "Denied" : "Approved")} by the package decision for {d.Ecosystem}:{d.NamePattern}{(d.VersionPattern is null ? "" : "@" + d.VersionPattern)}.",
        { DecidedBy: PackagePermissionSource.License, Decision: PackagePermissionDecision.Denied } => $"License {result.LicenseId} is denied.",
        { DecidedBy: PackagePermissionSource.License, Decision: PackagePermissionDecision.Approved } => $"License {result.LicenseId} is approved.",
        { DecidedBy: PackagePermissionSource.License } => $"License {result.LicenseId} requires review.",
        _ when LicenseExpressionEvaluator.IsUnknownMarker(license) => "The license is unknown.",
        _ => $"No rule covers license {license!.Trim()}."
    };

    private static IResult Invalid(string field, string message) =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });
}
