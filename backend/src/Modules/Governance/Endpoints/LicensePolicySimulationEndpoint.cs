using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Governance.Contracts;

namespace TrombaPortal.Modules.Governance.Endpoints;

internal static class LicensePolicySimulationEndpoint
{
    internal static async Task<IResult> SimulateAsync(
        SimulateLicensePolicyRequest request, TrombaDbContext db, CancellationToken ct)
    {
        var spdx = request.SpdxId?.Trim() ?? "";
        var errors = new Dictionary<string, string[]>();
        if (spdx.Length is 0 or > 100)
            errors["spdxId"] = ["Enter a license ID of 1 to 100 characters."];
        if (request.Remove ? request.PolicyId is null || request.Decision is not null
            : request.Decision is null || !Enum.IsDefined(request.Decision.Value))
            errors["decision"] = ["Choose a valid decision or remove an existing policy."];
        if (request.ProjectId is { } projectId &&
            !await db.Projects.AnyAsync(p => p.Id == projectId && !p.IsArchived, ct))
            errors["projectId"] = ["Choose an active project."];
        if (errors.Count != 0) return Results.ValidationProblem(errors);

        // Policy sync merges SPDX IDs case-insensitively and project rules take precedence.
        var key = spdx.ToLowerInvariant();
        var rules = await db.LicensePolicies.AsNoTracking()
            .Where(p => p.SpdxId.ToLower() == key &&
                (request.ProjectId == null || p.ProjectId == null || p.ProjectId == request.ProjectId))
            .Select(p => new { p.Id, p.ProjectId, p.Decision })
            .ToListAsync(ct);
        var scoped = rules.Where(p => p.ProjectId == request.ProjectId).ToArray();
        if (scoped.Length > 1 || rules.Count(p => p.ProjectId == null) > 1)
            return Results.Problem(statusCode: 409, title: "Conflicting license IDs",
                detail: "Resolve duplicate rules with different casing before previewing.");
        var existing = scoped.SingleOrDefault();
        if (existing?.Id != request.PolicyId)
            return Results.Problem(statusCode: 409, title: "Policy scope conflict",
                detail: request.PolicyId is null ? "This policy already exists. Edit the existing rule."
                    : "The policy no longer matches this scope. Refresh the list and try again.");

        var fallback = request.ProjectId is null ? null : rules.SingleOrDefault(r => r.ProjectId == null)?.Decision;
        var before = existing?.Decision ?? fallback;
        var after = request.Remove ? fallback : request.Decision;
        var overrides = rules.Where(p => p.ProjectId.HasValue).Select(p => p.ProjectId!.Value).ToHashSet();

        var now = DateTimeOffset.UtcNow;
        var exceptions = await db.Suppressions.AsNoTracking()
            .Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now &&
                (s.TargetType == SuppressionTargetType.License || s.TargetType == SuppressionTargetType.Package) &&
                (request.ProjectId == null || s.ProjectId == null || s.ProjectId == request.ProjectId))
            .Select(s => new { s.ProjectId, s.TargetType, s.TargetValue })
            .ToListAsync(ct);
        var licenses = exceptions.Where(s => s.TargetType == SuppressionTargetType.License &&
                s.TargetValue.Trim().Equals(spdx, StringComparison.OrdinalIgnoreCase))
            .Select(s => s.ProjectId).ToHashSet();
        var packages = exceptions.Where(s => s.TargetType == SuppressionTargetType.Package)
            .Select(s => (s.ProjectId, Name: PackageTarget(s.TargetValue))).ToHashSet();

        var inventory = db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && (request.ProjectId == null || d.ProjectId == request.ProjectId)
                && EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) != null);
        var matches = await inventory.Where(d => EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense)!.Trim().ToLower() == key)
            .Select(d => new { d.ProjectId, d.Project.Slug, d.Project.CriticalityTier, d.PackageId,
                d.Package.Name, d.Package.Ecosystem, d.Package.Version, d.IsTransitive })
            .ToListAsync(ct);

        // Compound expressions need the scanner's full policy (including repo-local rules).
        // Surface them separately so an OR alternative is never counted as a definite denial.
        var candidates = await inventory.Select(d => EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense)!.Trim())
            .Where(id => id.ToLower() != key && id.ToLower().Contains(key))
            .Distinct().OrderBy(id => id).ToListAsync(ct);
        var related = candidates.Where(id => id.Split([' ', '(', ')'], StringSplitOptions.RemoveEmptyEntries)
            .Any(part => part.Equals(key, StringComparison.OrdinalIgnoreCase)
                || part.Equals(key + "-only", StringComparison.OrdinalIgnoreCase)
                || part.Equals(key + "-or-later", StringComparison.OrdinalIgnoreCase))).ToArray();

        var overridden = 0;
        var suppressed = 0;
        var affected = new HashSet<Guid>();
        var projects = new Dictionary<(string Slug, ProjectCriticalityTier Tier), List<LicenseImpactPackage>>();
        foreach (var d in matches)
        {
            if (request.ProjectId is null && overrides.Contains(d.ProjectId))
            {
                overridden++;
                continue;
            }
            var name = d.Name.ToLowerInvariant();
            var qualified = d.Ecosystem.ToLowerInvariant() + ":" + name;
            if (licenses.Contains(null) || licenses.Contains(d.ProjectId) ||
                packages.Contains((null, name)) || packages.Contains((d.ProjectId, name)) ||
                packages.Contains((null, qualified)) || packages.Contains((d.ProjectId, qualified)))
            {
                suppressed++;
                continue;
            }
            if (before == after) continue;
            affected.Add(d.PackageId);
            var project = (d.Slug, d.CriticalityTier);
            if (!projects.TryGetValue(project, out var rows)) projects[project] = rows = [];
            rows.Add(new LicenseImpactPackage(d.Ecosystem, d.Name, d.Version, d.IsTransitive));
        }

        var impact = projects.OrderBy(g => g.Key.Tier).ThenBy(g => g.Key.Slug, StringComparer.Ordinal)
            .Select(g => new LicenseImpactProject(g.Key.Slug, g.Key.Tier,
                g.Value.OrderBy(d => d.Ecosystem).ThenBy(d => d.Name).ThenBy(d => d.Version).ToList()))
            .ToList();

        return Results.Ok(new LicensePolicySimulation(before, after, matches.Count, overridden, suppressed,
            affected.Count, impact, related));
    }

    // Mirror the CLI's PortalClient.ApplyPolicy package allow rule (name or ecosystem:name).
    private static string PackageTarget(string value)
    {
        var target = value.Trim().ToLowerInvariant();
        var at = target.IndexOf('@');
        return at > 0 ? target[..at] : target;
    }
}
