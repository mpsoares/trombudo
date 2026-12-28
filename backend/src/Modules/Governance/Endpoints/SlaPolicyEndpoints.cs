using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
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

internal static class SlaPolicyEndpoints
{
    internal static void MapSlaPolicies(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/sla-policies").WithTags("Governance");
        group.MapGet("", GetAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetSlaPolicies").Produces<SlaPolicyView>().ProducesProblem(400).ProducesProblem(404);
        group.MapPut("", UpdateAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("UpdateSlaPolicies").Produces<SlaPolicyView>().ProducesProblem(400)
            .ProducesProblem(403).ProducesProblem(404).ProducesProblem(409);
    }

    private static async Task<IResult> GetAsync(TrombaDbContext db, CancellationToken ct,
        Guid? projectId = null, ProjectCriticalityTier? tier = null)
    {
        if (InvalidScope(projectId, tier)) return Invalid("Select either a project or a tier.");
        var scope = await LoadAsync(db, projectId, tier, ct);
        return scope is null ? MissingProject() : Results.Ok(scope.View);
    }

    private static async Task<IResult> UpdateAsync(UpdateSlaPolicy request, ClaimsPrincipal user,
        TrombaDbContext db, CancellationToken ct)
    {
        var project = request.ProjectId;
        var tier = request.Tier;
        if (InvalidScope(project, tier)) return Invalid("Select either a project or a tier.");
        if (request.Rules is not { Length: > 0 and <= 5 } || request.Rules.Any(r => r is null) ||
            request.Rules.DistinctBy(r => r.Condition).Count() != request.Rules.Length)
            return Invalid("Supply one edit per changed condition.");
        foreach (var edit in request.Rules)
        {
            if (!Enum.IsDefined(edit.Condition)) return Invalid("Unknown condition.");
            if (edit.Inherit && project is null && tier is null)
                return Invalid("Organization defaults cannot inherit.");
            if (edit.RemediationHours > 876000 || edit.UnreachableHours > 876000)
                return Invalid("Windows cannot exceed 876,000 hours.");
            if (edit.Inherit) continue;
            try { _ = new SlaPolicy([ToRule(edit, project, tier)]); }
            catch (ArgumentException ex) { return Invalid($"{edit.Condition} · {ex.Message}"); }
        }

        // Serialize the short settings transaction, including first-time overrides that have no row to lock.
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(76190, 2)", ct);
        var scope = await LoadAsync(db, project, tier, ct);
        if (scope is null) return MissingProject();
        if (scope.View.Revision != request.Revision)
            return Results.Problem(statusCode: 409, title: "SLA settings changed. Reload before saving.");

        if (request.Rules.Any(edit => edit.Inherit &&
            scope.View.Rules.Single(row => row.Condition == edit.Condition).Inherited is null))
            return Invalid("Set a parent rule before removing this override.");

        var now = DateTimeOffset.UtcNow;
        foreach (var edit in request.Rules)
        {
            var entry = scope.Local.SingleOrDefault(r => r.Condition == edit.Condition);
            var before = entry?.ToRule();
            var after = edit.Inherit ? null : ToRule(edit, project, tier);
            if (before == after) continue;
            if (after is null)
            {
                db.Remove(entry!);
            }
            else
            {
                if (entry is null)
                {
                    entry = new SlaPolicyEntry { Id = Guid.NewGuid(), ProjectId = project, Tier = tier, Condition = edit.Condition };
                    db.Add(entry);
                }
                else db.Attach(entry);
                entry.RemediationHours = after.RemediationHours;
                entry.WarningBeforePercent = after.WarningBeforePercent;
                entry.Unreachable = after.Unreachable;
                entry.UnreachableHours = after.UnreachableHours;
                entry.UpdatedBy = AuditLogger.GetActor(user);
                entry.UpdatedAt = now;
            }
            AuditLogger.AddEntry(db, user, "SlaPolicy.Updated", "SlaPolicy", entry!.Id,
                new { Before = before, After = after }, now);
        }
        await SlaRecorder.SaveAsync(db, now, ct, refresh: true, projectId: project);
        var updated = await LoadAsync(db, project, tier, ct);
        await tx.CommitAsync(ct);
        return Results.Ok(updated!.View);
    }

    private sealed record Scope(SlaPolicyView View, SlaPolicyEntry[] Local);

    private static async Task<Scope?> LoadAsync(TrombaDbContext db, Guid? project, ProjectCriticalityTier? tier, CancellationToken ct)
    {
        var effectiveTier = tier;
        if (project is not null)
        {
            effectiveTier = await db.Projects.Where(p => p.Id == project && !p.IsArchived)
                .Select(p => (ProjectCriticalityTier?)p.CriticalityTier).SingleOrDefaultAsync(ct);
            if (effectiveTier is null) return null;
        }
        var entries = await db.Set<SlaPolicyEntry>().AsNoTracking()
            .Where(e => (e.ProjectId == null && (e.Tier == null || e.Tier == effectiveTier)) ||
                (project != null && e.ProjectId == project)).ToArrayAsync(ct);
        var local = entries.Where(e => e.ProjectId == project && e.Tier == tier).ToArray();
        var rows = Enum.GetValues<SlaCondition>().Select(condition =>
        {
            var own = local.SingleOrDefault(e => e.Condition == condition);
            var fallback = entries.Where(e => e.Condition == condition && e != own)
                .OrderByDescending(e => e.Tier.HasValue).FirstOrDefault();
            return new SlaRuleRow(condition, own?.ToRule(), fallback?.ToRule(), own?.UpdatedBy, own?.UpdatedAt);
        }).ToArray();
        var revision = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            new { project, tier, effectiveTier, rows })));
        return new Scope(new SlaPolicyView(project, tier, revision, rows), local);
    }

    private static SlaRule ToRule(SlaRuleEdit edit, Guid? project, ProjectCriticalityTier? tier) =>
        new(edit.Condition, edit.RemediationHours, project, tier, edit.WarningBeforePercent, edit.Unreachable, edit.UnreachableHours);

    private static bool InvalidScope(Guid? project, ProjectCriticalityTier? tier) =>
        tier.HasValue && (project.HasValue || !Enum.IsDefined(tier.Value));

    private static IResult Invalid(string message) => Results.Problem(statusCode: 400, title: message);
    private static IResult MissingProject() => Results.Problem(statusCode: 404, title: "Active project not found.");
}
