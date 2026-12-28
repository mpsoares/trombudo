using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>Rules that say which license the packages a pattern matches have (plan/specs/package-license-approvals-spec.md §3.1).</summary>
internal static class LicenseIdentificationEndpoints
{
    private const string Route = "/api/v1/license-identification-rules";
    private const string EntityType = "LicenseIdentificationRule";

    public static void MapLicenseIdentificationEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(Route, ListAsync)
            .RequireAuthorization(AuthPolicies.RequireDev).WithName("GetLicenseIdentificationRules").WithTags("Governance")
            .Produces<IReadOnlyList<LicenseIdentificationRuleResponse>>().ProducesProblem(401).ProducesProblem(403);
        endpoints.MapPost(Route + "/preview", PreviewAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("PreviewLicenseIdentificationRule").WithTags("Governance")
            .Produces<LicenseIdentificationPreview>().ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(409);
        endpoints.MapPost(Route, CreateAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("CreateLicenseIdentificationRule").WithTags("Governance")
            .Produces<LicenseIdentificationRuleResponse>(201).ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(409);
        endpoints.MapDelete(Route + "/{id:guid}", DeleteAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("DeleteLicenseIdentificationRule").WithTags("Governance")
            .Produces(204).ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);
    }

    private static async Task<IResult> ListAsync(TrombaDbContext db, CancellationToken ct)
    {
        var rules = await db.LicenseIdentificationRules.AsNoTracking().OrderBy(r => r.Ecosystem).ThenBy(r => r.NamePattern).ToListAsync(ct);
        var counts = await CountByRuleAsync(db, ct);
        return Results.Ok(rules.Select(r => ToResponse(r, counts.GetValueOrDefault(r.Id))).ToList());
    }

    private static async Task<IResult> PreviewAsync(LicenseIdentificationRuleRequest request, TrombaDbContext db, CancellationToken ct)
    {
        var (rule, rules, error) = await ReadAsync(request, db, ct);
        if (error is not null) return error;

        var selector = new PackageSelector(rule.Ecosystem, rule.NamePattern, rule.VersionPattern);
        var matched = (await PackageInventory.LoadAsync(db, null, ct)).Where(p => selector.Matches(p.Ecosystem, p.Name, p.Version)).ToList();
        var undeclared = matched.Where(p => p.Undeclared).ToList();
        // A more specific rule may already cover some of them.
        var identified = undeclared.Where(p => EffectiveLicense.Identify([.. rules, rule], p.Ecosystem, p.Name, p.Version) == rule).ToList();
        var policy = await db.LicensePolicies.AsNoTracking()
            .Where(p => p.ProjectId == null && p.SpdxId.ToLower() == rule.LicenseId.ToLower())
            .Select(p => (LicenseDecision?)p.Decision).FirstOrDefaultAsync(ct);
        return Results.Ok(new LicenseIdentificationPreview(matched.Count, identified.Count, matched.Count - undeclared.Count,
            PackageInventory.CountProjects(identified), policy, identified.Take(50).Select(p => p.ToSample()).ToList()));
    }

    private static async Task<IResult> CreateAsync(LicenseIdentificationRuleRequest request, ClaimsPrincipal user, TrombaDbContext db,
        ILicenseEvaluationNotifier? notifier = null, CancellationToken ct = default)
    {
        var (rule, _, error) = await ReadAsync(request, db, ct);
        if (error is not null) return error;

        var now = DateTimeOffset.UtcNow;
        rule.Id = Guid.NewGuid();
        rule.CreatedBy = AuditLogger.GetActor(user);
        rule.CreatedAt = now;

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        db.LicenseIdentificationRules.Add(rule);
        AuditLogger.AddEntry(db, user, "LicenseIdentificationRule.Created", EntityType, rule.Id, Details(rule), now);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return Duplicate(rule);
        }

        await PackageIdentification.ApplyAsync(db, null, ct);
        await transaction.CommitAsync(ct);
        notifier?.Requested("PolicyChange");
        return Results.Created($"{Route}/{rule.Id}", ToResponse(rule, (await CountByRuleAsync(db, ct)).GetValueOrDefault(rule.Id)));
    }

    private static async Task<IResult> DeleteAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db,
        ILicenseEvaluationNotifier? notifier = null, CancellationToken ct = default)
    {
        var rule = await db.LicenseIdentificationRules.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (rule is null)
            return Results.Problem(title: "Rule not found", detail: $"Identification rule '{id}' was not found.", statusCode: 404);

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        db.LicenseIdentificationRules.Remove(rule);
        AuditLogger.AddEntry(db, user, "LicenseIdentificationRule.Deleted", EntityType, id, Details(rule), DateTimeOffset.UtcNow);
        await db.SaveChangesAsync(ct);
        await PackageIdentification.ApplyAsync(db, null, ct);
        await transaction.CommitAsync(ct);
        notifier?.Requested("PolicyChange");
        return Results.NoContent();
    }

    private static async Task<(LicenseIdentificationRule Rule, List<LicenseIdentificationRule> Existing, IResult? Error)> ReadAsync(
        LicenseIdentificationRuleRequest request, TrombaDbContext db, CancellationToken ct)
    {
        var selector = PackageSelector.Parse(request.Ecosystem, request.NamePattern, request.VersionPattern);
        var license = request.LicenseId?.Trim() ?? "";
        var errors = selector.Validate();
        if (license.Length is 0 or > 100 || !char.IsAsciiLetterOrDigit(license[0])
            || license.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '+'))
            || LicenseExpressionEvaluator.IsUnknownMarker(license)
            || license.ToUpperInvariant() is "LICENSEREF-" or "OR" or "AND" or "WITH")
            errors["licenseId"] = ["Enter one license ID, such as LicenseRef-DevExpress or MIT."];
        if (request.Category is not { } category || !Enum.IsDefined(category))
            errors["category"] = ["Choose a category."];
        if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Trim().Length > 1000)
            errors["reason"] = ["Enter a reason of 1 to 1000 characters."];
        if (request.Reference?.Trim().Length > 500)
            errors["reference"] = ["Use 500 characters or fewer."];
        var rule = new LicenseIdentificationRule
        {
            Ecosystem = selector.Ecosystem, NamePattern = selector.NamePattern, VersionPattern = selector.VersionPattern,
            LicenseId = license, Category = request.Category ?? default, Reason = request.Reason?.Trim() ?? "",
            Reference = string.IsNullOrWhiteSpace(request.Reference) ? null : request.Reference.Trim()
        };
        if (errors.Count > 0) return (rule, [], Results.ValidationProblem(errors));

        var existing = await db.LicenseIdentificationRules.AsNoTracking().ToListAsync(ct);
        return (rule, existing, existing.Any(r => new PackageSelector(r.Ecosystem, r.NamePattern, r.VersionPattern).Key == selector.Key)
            ? Duplicate(rule) : null);
    }

    private static async Task<Dictionary<Guid, int>> CountByRuleAsync(TrombaDbContext db, CancellationToken ct) =>
        (await PackageInventory.LoadAsync(db, null, ct)).Where(p => p.Undeclared && p.RuleId is not null)
            .GroupBy(p => p.RuleId!.Value).ToDictionary(g => g.Key, g => g.Count());

    private static object Details(LicenseIdentificationRule r) =>
        new { r.Ecosystem, r.NamePattern, r.VersionPattern, r.LicenseId, r.Category, r.Reason, r.Reference };

    private static IResult Duplicate(LicenseIdentificationRule r) => Results.Problem(title: "Rule already exists",
        detail: $"A rule for {r.Ecosystem}:{r.NamePattern} with the same version already exists. Delete it first to change it.", statusCode: 409);

    private static LicenseIdentificationRuleResponse ToResponse(LicenseIdentificationRule r, int packages) =>
        new(r.Id, r.Ecosystem, r.NamePattern, r.VersionPattern, r.LicenseId, r.Category, r.Reason, r.Reference, r.CreatedBy, r.CreatedAt, packages);
}
