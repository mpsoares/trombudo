using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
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

/// <summary>The package audit queue and the decisions behind it (plan/specs/package-license-approvals-spec.md §3.2 to §3.4).</summary>
internal static class PackageApprovalEndpoints
{
    private const string EntityType = "PackageDecision";
    private const int MaxPackages = 500;

    public static void MapPackageApprovalEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/package-approvals", QueueAsync)
            .RequireAuthorization(AuthPolicies.RequireDev).WithName("GetPackageApprovals").WithTags("Governance")
            .Produces<PackageApprovalsResponse>().ProducesProblem(401).ProducesProblem(403);
        endpoints.MapPost("/api/v1/package-approvals/review", ReviewAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("ReviewPackages").WithTags("Governance")
            .Produces<ReviewPackagesResponse>().ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(409);
        endpoints.MapGet("/api/v1/package-decisions", ListAsync)
            .RequireAuthorization(AuthPolicies.RequireDev).WithName("GetPackageDecisions").WithTags("Governance")
            .Produces<GovernancePagedResponse<PackageDecisionResponse>>().ProducesProblem(401).ProducesProblem(403);
        endpoints.MapPost("/api/v1/package-decisions/preview", PreviewAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("PreviewPackageDecision").WithTags("Governance")
            .Produces<PackageDecisionPreview>().ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403);
        endpoints.MapPost("/api/v1/package-decisions", CreateAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("CreatePackageDecision").WithTags("Governance")
            .Produces<PackageDecisionResponse>(201).ProducesValidationProblem().ProducesProblem(401).ProducesProblem(403).ProducesProblem(409);
        endpoints.MapDelete("/api/v1/package-decisions/{id:guid}", RevokeAsync)
            .RequireAuthorization(AuthPolicies.RequireLicenseAuditor).WithName("RevokePackageDecision").WithTags("Governance")
            .Produces(204).ProducesProblem(401).ProducesProblem(403).ProducesProblem(404);
    }

    private static async Task<IResult> QueueAsync(TrombaDbContext db, PackageAuditStatus? status = null,
        PackagePermissionDecision? permission = null, string? ecosystem = null, string? license = null, Guid? projectId = null,
        string? search = null, int? page = null, int? pageSize = null, CancellationToken ct = default)
    {
        var size = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / size);
        var (all, _) = await LoadAsync(db, projectId, ct);
        // The status counts follow every other filter, so the status choices show what each would list.
        var scoped = Filter(all, new PackageReviewFilter(null, permission, ecosystem, license, search)).ToList();
        var items = status is null ? scoped : scoped.Where(r => r.AuditStatus == status).ToList();
        var slugs = await db.Projects.AsNoTracking().ToDictionaryAsync(p => p.Id, p => p.Slug, ct);
        int Count(PackageAuditStatus s) => scoped.Count(r => r.AuditStatus == s);
        return Results.Ok(new PackageApprovalsResponse(
            items.Skip((currentPage - 1) * size).Take(size).Select(r => new PackageApprovalItem(r.Package.Id, r.Package.Ecosystem,
                r.Package.Name, r.Package.Version, r.Package.Licenses, r.Package is { Undeclared: true, RuleId: not null },
                r.Package.ProjectIds.Length, r.Permission, r.DecidedBy, r.AuditStatus,
                r.Decision is { } d ? ToResponse(d, d.ProjectId is { } p ? slugs.GetValueOrDefault(p) : null) : null, Token([r]))).ToList(),
            items.Count, currentPage, size, Count(PackageAuditStatus.Pending), Count(PackageAuditStatus.Approved), Count(PackageAuditStatus.Denied), Token(items)));
    }

    private static async Task<IResult> ReviewAsync(ReviewPackagesRequest request, ClaimsPrincipal user, TrombaDbContext db,
        ILicenseEvaluationNotifier? notifier = null, CancellationToken ct = default)
    {
        var errors = await ValidateAsync(request.Decision, request.ProjectId, request.Notes, request.EvidenceRef, db, ct);
        if (request.Scope is { } s && !Enum.IsDefined(s)) errors["scope"] = ["Choose this version or all versions."];
        if ((request.Packages is null) == (request.Filter is null))
            errors["packages"] = ["Send either packages or a filter."];
        else if (request.Packages is { } sent && (sent.Count is 0 or > MaxPackages || sent.Any(p => string.IsNullOrWhiteSpace(p?.ReviewToken))))
            errors["packages"] = [$"Choose 1 to {MaxPackages} packages, each with its reviewToken."];
        else if (request.Filter is not null && string.IsNullOrWhiteSpace(request.ReviewToken))
            errors["reviewToken"] = ["Send the reviewToken of the list you reviewed."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var (all, known) = await LoadAsync(db, request.ProjectId, ct);
        List<InventoryPackage> chosen;
        if (request.Packages is { } picked)
        {
            var seen = picked.DistinctBy(p => p.PackageId).ToDictionary(p => p.PackageId, p => p.ReviewToken);
            var rows = all.Where(r => seen.ContainsKey(r.Package.Id)).ToList();
            chosen = rows.Select(r => r.Package).ToList();
            if (chosen.Count != seen.Count)
                return Invalid("packages", "Some packages are no longer in use. Refresh the list and try again.");
            if (rows.Any(r => Token([r]) != seen[r.Package.Id]))
                return Changed("A license or decision of the chosen packages changed since you opened the list.");
        }
        else
        {
            var listed = Filter(all, request.Filter!).ToList();
            if (Token(listed) != request.ReviewToken)
                return Changed($"The filter now matches {listed.Count} packages, or their licenses or decisions changed.");
            chosen = listed.Select(r => r.Package).ToList();
            if (chosen.Count == 0) return Invalid("filter", "The filter matches no packages.");
        }

        var allVersions = request.Scope == PackageReviewScope.AllVersions;
        // Only the licenses of the chosen versions: another version with a different license still needs its own review.
        var targets = allVersions
            ? chosen.GroupBy(NameKey).Select(g => (new PackageSelector(g.First().Ecosystem, g.First().Name, null), g.SelectMany(p => p.Licenses)))
            : chosen.Select(p => (new PackageSelector(p.Ecosystem, p.Name, p.Version), p.Licenses.AsEnumerable()));
        var (saved, error) = await SaveAsync(db, user, targets.ToList(), request.Decision!.Value, request.ProjectId, request.Notes, request.EvidenceRef, known, ct);
        if (error is not null) return error;
        notifier?.Requested("PolicyChange");
        return Results.Ok(new ReviewPackagesResponse(chosen.Count, saved.Count));

        static (string, string) NameKey(InventoryPackage p) => (p.Ecosystem, PackageSelector.NameKey(p.Ecosystem, p.Name));
    }

    private static async Task<IResult> ListAsync(TrombaDbContext db, bool? includeHistory = null, Guid? projectId = null,
        PackageDecisionKind? decision = null, string? search = null, int? page = null, int? pageSize = null, CancellationToken ct = default)
    {
        var size = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / size);
        var query = db.PackageDecisions.AsNoTracking();
        if (includeHistory != true) query = query.Where(d => d.RevokedAt == null);
        if (projectId is not null) query = query.Where(d => d.ProjectId == projectId);
        if (decision is not null) query = query.Where(d => d.Decision == decision);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{AuditLogger.EscapeLike(search.Trim())}%";
            query = query.Where(d => EF.Functions.ILike(d.NamePattern, pattern, "\\"));
        }

        var total = await query.CountAsync(ct);
        var rows = await query.OrderByDescending(d => d.ReviewedAt).ThenBy(d => d.Id).Skip((currentPage - 1) * size).Take(size)
            .Select(d => new { Decision = d, Slug = d.Project != null ? d.Project.Slug : null }).ToListAsync(ct);
        return Results.Ok(new GovernancePagedResponse<PackageDecisionResponse>(
            rows.Select(r => ToResponse(r.Decision, r.Slug)).ToList(), total, currentPage, size));
    }

    private static async Task<IResult> PreviewAsync(PackageDecisionRequest request, TrombaDbContext db, CancellationToken ct)
    {
        var (_, matched, _, error) = await ReadAsync(request, db, ct);
        if (error is not null) return error;
        var packages = matched.Select(r => r.Package).ToList();
        return Results.Ok(new PackageDecisionPreview(matched.Count, PackageInventory.CountProjects(packages),
            matched.Count(r => r is { Permission: PackagePermissionDecision.Denied, DecidedBy: PackagePermissionSource.License }),
            Licenses(packages.SelectMany(p => p.Licenses)), packages.Take(50).Select(p => p.ToSample()).ToList(), Token(matched)));
    }

    private static async Task<IResult> CreateAsync(PackageDecisionRequest request, ClaimsPrincipal user, TrombaDbContext db,
        ILicenseEvaluationNotifier? notifier = null, CancellationToken ct = default)
    {
        var (selector, matched, known, error) = await ReadAsync(request, db, ct);
        if (error is not null) return error;
        if (matched.Count == 0 && request.Decision == PackageDecisionKind.Approved)
            return Invalid("namePattern", "No package in use matches. An approval covers the licenses it was given for, so there must be one to review.");

        if (string.IsNullOrWhiteSpace(request.ReviewToken)) return Invalid("reviewToken", "Send the reviewToken of the preview.");
        if (Token(matched) != request.ReviewToken) return Changed("The matching packages, their licenses or decisions changed since the preview.");

        (var saved, error) = await SaveAsync(db, user, [(selector, matched.SelectMany(r => r.Package.Licenses))], request.Decision!.Value,
            request.ProjectId, request.Notes, request.EvidenceRef, known, ct);
        if (error is not null) return error;
        notifier?.Requested("PolicyChange");
        var slug = request.ProjectId is null ? null : await db.Projects.Where(p => p.Id == request.ProjectId).Select(p => p.Slug).FirstAsync(ct);
        return Results.Created($"/api/v1/package-decisions/{saved[0].Id}", ToResponse(saved[0], slug));
    }

    private static async Task<IResult> RevokeAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db,
        ILicenseEvaluationNotifier? notifier = null, CancellationToken ct = default)
    {
        var decision = await db.PackageDecisions.FirstOrDefaultAsync(d => d.Id == id && d.RevokedAt == null, ct);
        if (decision is null)
            return Results.Problem(title: "Decision not found", detail: $"No package decision '{id}' is in force.", statusCode: 404);
        var now = DateTimeOffset.UtcNow;
        decision.RevokedAt = now;
        decision.RevokedBy = AuditLogger.GetActor(user);
        AuditLogger.AddEntry(db, user, "PackageDecision.Revoked", EntityType, id, Details(decision, null), now);
        await db.SaveChangesAsync(ct);
        notifier?.Requested("PolicyChange");
        return Results.NoContent();
    }

    /// <param name="Applicable">Every decision that covers the package, also the ones a stronger decision hides.</param>
    /// <param name="Undecided">Its licenses that no rule approves or denies.</param>
    internal sealed record Reviewed(InventoryPackage Package, PackagePermissionDecision Permission, PackagePermissionSource DecidedBy,
        PackageAuditStatus AuditStatus, PackageDecision? Decision, Guid[] Applicable, string[] Undecided);

    internal static async Task<(List<Reviewed> Rows, List<PackageDecision> Decisions)> LoadAsync(TrombaDbContext db, Guid? projectId, CancellationToken ct)
    {
        var packages = await PackageInventory.LoadAsync(db, projectId, ct);
        var rules = LicenseRuleSet.Build(
            await db.LicensePolicies.AsNoTracking().Where(p => p.ProjectId == null || p.ProjectId == projectId).ToListAsync(ct), projectId);
        var inForce = await db.PackageDecisions.AsNoTracking()
            .Where(d => d.RevokedAt == null && (d.ProjectId == null || d.ProjectId == projectId)).ToListAsync(ct);
        var decisions = new PackageDecisionIndex(inForce);
        var rows = packages.Select(p =>
        {
            var answers = p.Licenses
                .Select(l => (License: l, Result: PackagePermission.Decide(p.Ecosystem, p.Name, p.Version, l, projectId, decisions.For(p.Ecosystem, p.Name), rules)))
                .ToList();
            // Projects can report different licenses for one package; the answer that needs the most attention stands for it.
            var worst = answers.Select(a => a.Result)
                .OrderBy(r => r.Decision switch { PackagePermissionDecision.Denied => 0, PackagePermissionDecision.Pending => 1, _ => 2 })
                .ThenBy(r => r.AuditStatus == PackageAuditStatus.Pending ? 0 : 1)
                .ToList();
            var pending = worst.Any(r => r.AuditStatus == PackageAuditStatus.Pending);
            return new Reviewed(p, worst[0].Decision, worst[0].DecidedBy,
                pending ? PackageAuditStatus.Pending : worst[0].AuditStatus, pending ? null : worst[0].PackageDecision,
                decisions.For(p.Ecosystem, p.Name).Where(d => PackagePermission.Selector(d).Matches(p.Ecosystem, p.Name, p.Version))
                    .Select(d => d.Id).Order().ToArray(),
                answers.Where(a => a.Result.Decision == PackagePermissionDecision.Pending).Select(a => a.License).ToArray());
        }).ToList();
        return (rows, inForce);
    }

    private static IEnumerable<Reviewed> Filter(IEnumerable<Reviewed> rows, PackageReviewFilter filter)
    {
        var search = filter.Search?.Trim();
        var license = filter.License?.Trim();
        return rows.Where(r =>
            (filter.Status is null || r.AuditStatus == filter.Status)
            && (filter.Permission is null || r.Permission == filter.Permission)
            && (string.IsNullOrWhiteSpace(filter.Ecosystem) || r.Package.Ecosystem.Equals(filter.Ecosystem.Trim(), StringComparison.OrdinalIgnoreCase))
            && (string.IsNullOrEmpty(license) || r.Package.Licenses.Any(l => l.Contains(license, StringComparison.OrdinalIgnoreCase)))
            && (string.IsNullOrEmpty(search) || $"{r.Package.Name}@{r.Package.Version}".Contains(search, StringComparison.OrdinalIgnoreCase)));
    }

    private static async Task<(PackageSelector Selector, List<Reviewed> Matched, List<PackageDecision> Known, IResult? Error)> ReadAsync(
        PackageDecisionRequest request, TrombaDbContext db, CancellationToken ct)
    {
        var selector = PackageSelector.Parse(request.Ecosystem, request.NamePattern, request.VersionPattern);
        var errors = await ValidateAsync(request.Decision, request.ProjectId, request.Notes, request.EvidenceRef, db, ct);
        foreach (var (field, messages) in selector.Validate()) errors[field] = messages;
        if (errors.Count > 0) return (selector, [], [], Results.ValidationProblem(errors));
        var (rows, known) = await LoadAsync(db, request.ProjectId, ct);
        return (selector, rows.Where(r => selector.Matches(r.Package.Ecosystem, r.Package.Name, r.Package.Version)).ToList(), known, null);
    }

    private static async Task<Dictionary<string, string[]>> ValidateAsync(PackageDecisionKind? decision, Guid? projectId, string? notes,
        string? evidence, TrombaDbContext db, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        if (decision is not { } d || !Enum.IsDefined(d)) errors["decision"] = ["Decision must be Approved or Denied."];
        if (notes?.Trim().Length > 2000) errors["notes"] = ["Use 2000 characters or fewer."];
        if (evidence?.Trim().Length > 500) errors["evidenceRef"] = ["Use 500 characters or fewer."];
        if (projectId is not null && !await db.Projects.AnyAsync(p => p.Id == projectId && !p.IsArchived, ct))
            errors["projectId"] = ["Choose an active project."];
        return errors;
    }

    /// <summary>Saves one decision per selector and retires the ones they replace, all or nothing.</summary>
    private static async Task<(List<PackageDecision> Saved, IResult? Error)> SaveAsync(TrombaDbContext db, ClaimsPrincipal user,
        List<(PackageSelector Selector, IEnumerable<string> Licenses)> targets, PackageDecisionKind kind, Guid? projectId,
        string? notes, string? evidence, IReadOnlyCollection<PackageDecision> known, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var actor = AuditLogger.GetActor(user);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var active = (await db.PackageDecisions.Where(d => d.RevokedAt == null && d.ProjectId == projectId).ToListAsync(ct))
            .ToDictionary(d => PackagePermission.Selector(d).Key);
        var replaced = targets.Select(t => active.GetValueOrDefault(t.Selector.Key)).ToList();
        // Decided while this request was checking: the reviewer has not seen it. By ID, because a slow transaction can commit
        // a decision that carries an earlier time.
        var knownIds = known.Select(d => d.Id).ToHashSet();
        if (replaced.Any(d => d is not null && !knownIds.Contains(d.Id))) return ([], Changed("Another reviewer just decided on one of these packages."));
        foreach (var old in replaced.OfType<PackageDecision>())
        {
            old.RevokedAt = now;
            old.RevokedBy = actor;
        }

        try
        {
            // The old decision must be retired before the unique index accepts the new one.
            await db.SaveChangesAsync(ct);
            var saved = targets.Select(t => new PackageDecision
            {
                Id = Guid.NewGuid(), ProjectId = projectId, Ecosystem = t.Selector.Ecosystem, NamePattern = t.Selector.NamePattern,
                VersionPattern = t.Selector.VersionPattern, Decision = kind, LicensesAtReview = Licenses(t.Licenses),
                Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim(),
                EvidenceRef = string.IsNullOrWhiteSpace(evidence) ? null : evidence.Trim(), ReviewedBy = actor, ReviewedAt = now
            }).ToList();
            db.PackageDecisions.AddRange(saved);
            for (var i = 0; i < saved.Count; i++)
                AuditLogger.AddEntry(db, user, $"PackageDecision.{kind}", EntityType, saved[i].Id, Details(saved[i], replaced[i]?.Id), now);
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return (saved, null);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return ([], Results.Problem(title: "Someone else just decided", statusCode: 409,
                detail: "Another reviewer decided on one of these packages at the same time. Refresh the list and try again."));
        }
    }

    private static string[] Licenses(IEnumerable<string> licenses) =>
        licenses.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray();

    private static object Details(PackageDecision d, Guid? replaces) => new
    {
        d.ProjectId, d.Ecosystem, d.NamePattern, d.VersionPattern, d.Decision, d.LicensesAtReview, d.Notes, d.EvidenceRef, Replaces = replaces
    };

    private static PackageDecisionResponse ToResponse(PackageDecision d, string? slug) => new(d.Id, d.ProjectId, slug, d.Ecosystem,
        d.NamePattern, d.VersionPattern, d.Decision, d.LicensesAtReview, d.Notes, d.EvidenceRef, d.ReviewedBy, d.ReviewedAt, d.RevokedAt, d.RevokedBy);

    /// <summary>What a reviewer saw. Changes when a package joins or leaves, or its licenses, permission or any decision on it change.</summary>
    private static string Token(IEnumerable<Reviewed> rows) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
        string.Join('\n', rows.OrderBy(r => r.Package.Id).Select(r => $"{r.Package.Id:N}|{r.Permission}|{r.DecidedBy}|{r.AuditStatus}|{string.Join(',', r.Applicable)}|{string.Join('|', r.Package.Licenses)}")))));

    private static IResult Changed(string detail) =>
        Results.Problem(title: "The list changed", statusCode: 409, detail: detail + " Refresh and review it again.");

    private static IResult Invalid(string field, string message) =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });
}
