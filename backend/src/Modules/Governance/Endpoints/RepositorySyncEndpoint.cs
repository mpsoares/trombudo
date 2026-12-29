using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>
/// CLI contract (contracts/README.md): what the portal decided on a repository's suppression rules, and requests for the ones it
/// does not know. A request never hides a finding.
/// </summary>
internal static class RepositorySyncEndpoint
{
    private const int MaxRules = 5_000;

    public static void MapRepositorySyncEndpoint(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost("/api/v1/policy/sync", SyncAsync)
            .RequireAuthorization(AuthPolicies.RequirePipeline).WithName("SyncRepositoryRules").WithTags("Governance")
            .Produces<RepositorySyncResponse>().ProducesValidationProblem()
            .ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);

    private static async Task<IResult> SyncAsync(RepositorySyncRequest request, ClaimsPrincipal user, TrombaDbContext db,
        string? project = null, CancellationToken ct = default)
    {
        var (projectId, slug, error) = await PolicyProjectScope.ResolveAsync(user, db, project, ct);
        if (error is not null) return error;
        if (projectId is null) return Invalid("project", "Name the project.");
        if (string.IsNullOrWhiteSpace(request.Branch) || request.Branch.Trim().Length > 200)
            return Invalid("branch", "Name the branch, in at most 200 characters.");
        if (request.Rules is not { Count: <= MaxRules }) return Invalid("rules", $"Send a list of at most {MaxRules} rules.");

        var now = DateTimeOffset.UtcNow;
        var rules = new List<RepositoryRule>(request.Rules.Count);
        foreach (var (rule, i) in request.Rules.Select((r, i) => (r, i)))
        {
            if (!Enum.TryParse<SuppressionTargetType>(rule?.TargetType, ignoreCase: true, out var targetType) || !Enum.IsDefined(targetType))
                return Invalid($"rules[{i}].targetType", "Must be Cve, Package or License.");
            if (string.IsNullOrWhiteSpace(rule!.TargetValue) || rule.TargetValue.Trim().Length > 300)
                return Invalid($"rules[{i}].targetValue", "Must have 1 to 300 characters.");
            if (string.IsNullOrWhiteSpace(rule.Justification) || rule.Justification.Trim().Length > 2000)
                return Invalid($"rules[{i}].justification", "Must have 1 to 2000 characters.");
            var reason = SuppressionReasonType.Temporary;
            var hasReason = !string.IsNullOrWhiteSpace(rule.ReasonType);
            if (hasReason && !SuppressionTaxonomy.TryParseReasonType(rule.ReasonType, out reason))
                return Invalid($"rules[{i}].reasonType", "Must be one of: FalsePositive, NotExploitable, Mitigated, Temporary.");
            if (!string.IsNullOrWhiteSpace(rule.Kind))
            {
                if (!SuppressionTaxonomy.TryParseVexKind(rule.Kind, out var fromKind))
                    return Invalid($"rules[{i}].kind", "Must be one of: false-positive, not-affected, mitigated, risk-accepted.");
                if (hasReason && reason != fromKind)
                    return Invalid($"rules[{i}].kind", "Kind and reasonType must agree.");
                reason = fromKind;
            }
            if (rule.ExpiresAt is not { } expires || expires <= now) return Invalid($"rules[{i}].expiresAt", "Must be in the future.");
            rules.Add(new(targetType, rule.TargetValue.Trim(), reason, rule.Justification.Trim(), expires.ToUniversalTime(), rule.Author));
        }

        var requested = 0;
        if (request.Submit && rules.Count > 0)
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            // One at a time per project, so two pipelines cannot request the same rule twice.
            await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM projects WHERE "Id" = {projectId} FOR UPDATE""", ct);
            // Only unknown rules: unlike a scan, nothing shows that this folder is the current state of its branch, so it replaces no request.
            var unknown = (await SuppressionRequests.GetStatesAsync(db, projectId.Value, rules, now, ct))
                .Where(r => r.State == RepositoryRuleState.NotRequested).Select(r => r.Rule).ToList();
            requested = await SuppressionRequests.AddAsync(db, await db.Projects.SingleAsync(p => p.Id == projectId, ct), unknown,
                await AdvisoryIds.LoadAsync(db, projectId.Value, ct), request.Branch.Trim(), user.Identity!.Name!, now, ct);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }

        var states = await SuppressionRequests.GetStatesAsync(db, projectId.Value, rules, now, ct);
        // Names what was decided and never the reviewer or their notes: the CLI writes this into the repository.
        var decisions = await db.PackageDecisions.AsNoTracking().Where(d => d.RevokedAt == null && (d.ProjectId == null || d.ProjectId == projectId))
            .OrderBy(d => d.Ecosystem).ThenBy(d => d.NamePattern).ThenBy(d => d.VersionPattern).ThenBy(d => d.ProjectId != null)
            .Select(d => new RepositorySyncPackageDecision(d.Ecosystem, d.NamePattern, d.VersionPattern, d.Decision, d.ProjectId == null ? "Global" : "Project"))
            .ToListAsync(ct);
        var identifications = await db.LicenseIdentificationRules.AsNoTracking()
            .OrderBy(r => r.Ecosystem).ThenBy(r => r.NamePattern).ThenBy(r => r.VersionPattern)
            .Select(r => new RepositorySyncLicenseIdentification(r.Ecosystem, r.NamePattern, r.VersionPattern, r.LicenseId)).ToListAsync(ct);
        return Results.Ok(new RepositorySyncResponse(slug!, requested,
            states.Select(s => new RepositorySyncRuleState(s.Rule.TargetValue, s.State)).ToList(), decisions, identifications));
    }

    private static IResult Invalid(string field, string message) =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });
}
