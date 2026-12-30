using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using NuGet.Versioning;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Usage = TrombaPortal.Modules.Ingestion.Services.UpgradeCampaignProgress.Usage;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>Version sprawl across the organization and the upgrade campaigns that track its cleanup.</summary>
internal static class UpgradeEndpoints
{
    private const string FragmentationTag = "Dependency Fragmentation";
    private const string CampaignTag = "Upgrade Campaigns";

    internal static IEndpointRouteBuilder MapUpgradeEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/dependencies/fragmentation", GetFragmentationAsync)
            .RequireAuthorization(AuthPolicies.RequireDev).WithTags(FragmentationTag).WithName("GetDependencyFragmentation")
            .WithSummary("List packages used at more than one version by active projects.")
            .Produces<FragmentationResponse>();
        endpoints.MapGet("/api/v1/dependencies/fragmentation/versions", GetVersionBreakdownAsync)
            .RequireAuthorization(AuthPolicies.RequireDev).WithTags(FragmentationTag).WithName("GetPackageVersionBreakdown")
            .WithSummary("Show which projects use each version of one package.")
            .Produces<PackageVersionBreakdown>().ProducesProblem(400).ProducesProblem(404);

        var group = endpoints.MapGroup("/api/v1/upgrade-campaigns").WithTags(CampaignTag);
        group.MapGet("", ListCampaignsAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetUpgradeCampaigns").Produces<IReadOnlyList<UpgradeCampaignSummary>>();
        group.MapGet("/{id:guid}", GetCampaignAsync).RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetUpgradeCampaign").Produces<UpgradeCampaignDetail>().ProducesProblem(404);
        group.MapPost("", CreateCampaignAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("CreateUpgradeCampaign").Produces<UpgradeCampaignDetail>(201)
            .ProducesValidationProblem().ProducesProblem(403).ProducesProblem(409);
        group.MapPut("/{id:guid}", UpdateCampaignAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("UpdateUpgradeCampaign").Produces<UpgradeCampaignDetail>()
            .ProducesValidationProblem().ProducesProblem(403).ProducesProblem(404).ProducesProblem(409);
        group.MapPost("/{id:guid}/close", CloseCampaignAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("CloseUpgradeCampaign").Produces<UpgradeCampaignDetail>()
            .ProducesProblem(403).ProducesProblem(404).ProducesProblem(409);
        group.MapPost("/{id:guid}/reopen", ReopenCampaignAsync).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .WithName("ReopenUpgradeCampaign").Produces<UpgradeCampaignDetail>()
            .ProducesProblem(403).ProducesProblem(404).ProducesProblem(409);
        return endpoints;
    }

    // ---- Fragmentation ----

    private static async Task<IResult> GetFragmentationAsync(string? ecosystem, string? search, string? team,
        ProjectCriticalityTier? tier, Guid? groupId, int? minVersions, int? page, int? pageSize,
        TrombaDbContext db, CancellationToken ct)
    {
        var rows = db.ProjectDependencies.AsNoTracking().Where(d => !d.Project.IsArchived);
        if (!string.IsNullOrWhiteSpace(ecosystem))
        {
            var eco = ecosystem.Trim().ToLowerInvariant();
            rows = rows.Where(d => d.Package.Ecosystem.ToLower() == eco);
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            var text = search.Trim().ToLowerInvariant();
            rows = rows.Where(d => d.Package.Name.ToLower().Contains(text));
        }
        if (!string.IsNullOrWhiteSpace(team))
        {
            var name = team.Trim();
            rows = name.Equals(UpgradeCampaignProgress.Unassigned, StringComparison.OrdinalIgnoreCase)
                ? rows.Where(d => d.Project.OwnerTeam == null || d.Project.OwnerTeam.Trim() == "")
                : rows.Where(d => d.Project.OwnerTeam != null && d.Project.OwnerTeam.Trim().ToLower() == name.ToLowerInvariant());
        }
        if (tier is { } projectTier) rows = rows.Where(d => d.Project.CriticalityTier == projectTier);
        if (groupId is { } productGroup) rows = rows.Where(d => d.Project.GroupId == productGroup);

        var minimum = Math.Clamp(minVersions ?? 2, 2, 1000);
        var size = Math.Clamp(pageSize ?? 25, 1, 100);
        var current = Math.Max(page ?? 1, 1);
        // Distinct rows first, then a plain count. Written as distinct counts inside one GroupBy, EF turns each into a
        // subquery per package that reads the whole table again.
        var versionCounts = rows
            .Select(d => new { Ecosystem = d.Package.Ecosystem.ToLower(), Key = d.Package.Name.ToLower(), d.Package.Version }).Distinct()
            .GroupBy(d => new { d.Ecosystem, d.Key })
            .Select(g => new { g.Key.Ecosystem, g.Key.Key, Count = g.Count() })
            .Where(g => g.Count >= minimum);
        var projectCounts = rows
            .Select(d => new { Ecosystem = d.Package.Ecosystem.ToLower(), Key = d.Package.Name.ToLower(), d.ProjectId }).Distinct()
            .GroupBy(d => new { d.Ecosystem, d.Key })
            .Select(g => new { g.Key.Ecosystem, g.Key.Key, Count = g.Count() });
        var fragmented = await versionCounts
            .Join(projectCounts, v => new { v.Ecosystem, v.Key }, p => new { p.Ecosystem, p.Key },
                (v, p) => new { v.Ecosystem, v.Key, Versions = v.Count, Projects = p.Count })
            .OrderByDescending(g => g.Versions).ThenByDescending(g => g.Projects).ThenBy(g => g.Key).ThenBy(g => g.Ecosystem)
            .ToListAsync(ct);

        var offset = (int)Math.Min((current - 1L) * size, fragmented.Count);
        var pageRows = fragmented.Skip(offset).Take(size).ToList();
        var keys = pageRows.Select(r => r.Key).Distinct().ToArray();

        // The name and newest version are organization-wide, so they ignore the filters above.
        var versionRows = await db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && keys.Contains(d.Package.Name.ToLower()))
            .Select(d => new { Ecosystem = d.Package.Ecosystem.ToLower(), Key = d.Package.Name.ToLower(), d.Package.Name, d.Package.Version })
            .Distinct().ToListAsync(ct);
        var names = versionRows.GroupBy(v => (v.Ecosystem, v.Key))
            .ToDictionary(g => g.Key, g => g.Select(v => v.Name).Order(StringComparer.Ordinal).First());
        var latest = versionRows.GroupBy(v => (v.Ecosystem, v.Key))
            .ToDictionary(g => g.Key, g => UpgradeCampaignProgress.Latest(g.Select(v => v.Version)));
        var active = (await db.UpgradeCampaigns.AsNoTracking()
            .Where(c => c.Status == UpgradeCampaignStatus.Active && keys.Contains(c.PackageKey)).ToListAsync(ct))
            .ToDictionary(c => (c.Ecosystem, c.PackageKey));

        var items = pageRows.Select(r =>
        {
            active.TryGetValue((r.Ecosystem, r.Key), out var campaign);
            return new FragmentedPackageItem(r.Ecosystem, names.GetValueOrDefault((r.Ecosystem, r.Key), r.Key), r.Versions, r.Projects,
                latest.GetValueOrDefault((r.Ecosystem, r.Key)), campaign?.Id, campaign?.TargetVersion);
        }).ToList();
        return Results.Ok(new FragmentationResponse(fragmented.Count, fragmented.Sum(r => r.Versions - 1), current, size, items));
    }

    private static async Task<IResult> GetVersionBreakdownAsync(string? ecosystem, string? name, TrombaDbContext db, CancellationToken ct)
    {
        var eco = ecosystem?.Trim().ToLowerInvariant();
        var key = name?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(eco) || string.IsNullOrEmpty(key))
            return Results.Problem(statusCode: 400, title: "Supply the ecosystem and package name.");

        var rows = await LoadUsagesAsync(db, eco, [key], ct);
        var uses = rows.GetValueOrDefault((eco, key)) ?? [];
        if (uses.Count == 0) return Results.Problem(statusCode: 404, title: "No active project uses this package.");

        var latest = UpgradeCampaignProgress.Latest(uses.Select(u => u.Version));
        var versions = UpgradeCampaignProgress.SortNewestFirst(uses.Select(u => u.Version)).Select(version =>
        {
            var projects = uses.Where(u => u.Version == version)
                .OrderBy(u => u.Tier).ThenBy(u => u.ProjectSlug, StringComparer.Ordinal)
                .Select(u => new PackageVersionProject(u.ProjectId, u.ProjectSlug, u.OwnerTeam, u.Tier, u.IsTransitive)).ToList();
            return new PackageVersionUsage(version, version == latest, projects.Count, projects);
        }).ToList();
        var display = await db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && d.Package.Ecosystem.ToLower() == eco && d.Package.Name.ToLower() == key)
            .Select(d => d.Package.Name).Distinct().ToListAsync(ct);
        return Results.Ok(new PackageVersionBreakdown(eco, display.Order(StringComparer.Ordinal).First(), latest,
            uses.Select(u => u.ProjectId).Distinct().Count(), versions));
    }

    // ---- Campaigns ----

    private static async Task<IResult> ListCampaignsAsync(UpgradeCampaignStatus? status, TrombaDbContext db, CancellationToken ct)
    {
        var query = db.UpgradeCampaigns.AsNoTracking();
        if (status is { } wanted) query = query.Where(c => c.Status == wanted);
        var campaigns = (await query.ToListAsync(ct))
            .OrderBy(c => c.Status).ThenBy(c => c.DueDate).ThenBy(c => c.PackageName, StringComparer.OrdinalIgnoreCase).ToList();
        var usages = await LoadUsagesAsync(db, campaigns, ct);
        var today = Today();
        return Results.Ok(campaigns.Select(c => Build(c, usages, today).Campaign).ToList());
    }

    private static async Task<IResult> GetCampaignAsync(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        var campaign = await db.UpgradeCampaigns.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
        return campaign is null ? NotFound() : Results.Ok(await BuildAsync(db, campaign, ct));
    }

    private static async Task<IResult> CreateCampaignAsync(CreateUpgradeCampaignRequest request, ClaimsPrincipal user,
        TrombaDbContext db, CancellationToken ct)
    {
        var ecosystem = request.Ecosystem?.Trim().ToLowerInvariant() ?? "";
        var name = request.PackageName?.Trim() ?? "";
        var target = request.TargetVersion?.Trim() ?? "";
        var notes = NormalizeNotes(request.Notes);
        var errors = ValidateCommon(target, request.DueDate, notes, Today());
        if (!UpgradeCampaignProgress.IsSupportedEcosystem(ecosystem)) errors["ecosystem"] = ["Use npm or nuget."];
        if (name.Length is 0 or > 300) errors["packageName"] = ["Enter the package name, up to 300 characters."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var key = name.ToLowerInvariant();
        var spellings = await db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && d.Package.Ecosystem.ToLower() == ecosystem && d.Package.Name.ToLower() == key)
            .Select(d => d.Package.Name).Distinct().ToListAsync(ct);
        if (spellings.Count == 0)
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["packageName"] = ["No active project uses this package."] });
        if (await db.UpgradeCampaigns.AnyAsync(c => c.Ecosystem == ecosystem && c.PackageKey == key &&
                c.Status == UpgradeCampaignStatus.Active, ct))
            return AlreadyActive();

        var now = DateTimeOffset.UtcNow;
        var actor = Actor(user);
        var campaign = new UpgradeCampaign
        {
            Id = Guid.NewGuid(), Ecosystem = ecosystem, PackageName = spellings.Order(StringComparer.Ordinal).First(),
            PackageKey = key, TargetVersion = target, DueDate = request.DueDate, Notes = notes,
            Status = UpgradeCampaignStatus.Active, CreatedBy = actor, CreatedAt = now, UpdatedBy = actor, UpdatedAt = now
        };
        db.UpgradeCampaigns.Add(campaign);
        AddAudit(db, actor, "UpgradeCampaign.Created", campaign, new { campaign.Ecosystem, campaign.PackageName, target, request.DueDate }, now);
        if (!await TrySaveAsync(db, ct)) return AlreadyActive();

        var detail = await BuildAsync(db, campaign, ct);
        return Results.Created($"/api/v1/upgrade-campaigns/{campaign.Id}", detail);
    }

    private static async Task<IResult> UpdateCampaignAsync(Guid id, UpdateUpgradeCampaignRequest request, ClaimsPrincipal user,
        TrombaDbContext db, CancellationToken ct)
    {
        var campaign = await db.UpgradeCampaigns.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (campaign is null) return NotFound();
        if (campaign.Status != UpgradeCampaignStatus.Active)
            return Results.Problem(statusCode: 409, title: "Reopen the campaign before changing it.");

        var target = request.TargetVersion?.Trim() ?? "";
        var notes = NormalizeNotes(request.Notes);
        // An unchanged past date may stay, so an overdue campaign can still be retargeted or annotated.
        var errors = ValidateCommon(target, request.DueDate, notes, request.DueDate == campaign.DueDate ? request.DueDate : Today());
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        var before = new { campaign.TargetVersion, campaign.DueDate, campaign.Notes };
        var now = DateTimeOffset.UtcNow;
        campaign.TargetVersion = target;
        campaign.DueDate = request.DueDate;
        campaign.Notes = notes;
        campaign.UpdatedBy = Actor(user);
        campaign.UpdatedAt = now;
        AddAudit(db, campaign.UpdatedBy, "UpgradeCampaign.Updated", campaign,
            new { campaign.Ecosystem, campaign.PackageName, Before = before, After = new { target, request.DueDate, notes } }, now);
        await db.SaveChangesAsync(ct);
        return Results.Ok(await BuildAsync(db, campaign, ct));
    }

    private static async Task<IResult> CloseCampaignAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var campaign = await db.UpgradeCampaigns.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (campaign is null) return NotFound();
        if (campaign.Status == UpgradeCampaignStatus.Closed)
            return Results.Problem(statusCode: 409, title: "This campaign is already closed.");

        var progress = (await BuildAsync(db, campaign, ct)).Campaign;
        var now = DateTimeOffset.UtcNow;
        campaign.Status = UpgradeCampaignStatus.Closed;
        campaign.ClosedAt = now;
        campaign.UpdatedBy = Actor(user);
        campaign.UpdatedAt = now;
        AddAudit(db, campaign.UpdatedBy, "UpgradeCampaign.Closed", campaign,
            new { campaign.Ecosystem, campaign.PackageName, progress.ProjectCount, progress.DoneCount }, now);
        await db.SaveChangesAsync(ct);
        return Results.Ok(await BuildAsync(db, campaign, ct));
    }

    private static async Task<IResult> ReopenCampaignAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var campaign = await db.UpgradeCampaigns.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (campaign is null) return NotFound();
        if (campaign.Status == UpgradeCampaignStatus.Active)
            return Results.Problem(statusCode: 409, title: "This campaign is already active.");
        if (await db.UpgradeCampaigns.AnyAsync(c => c.Id != id && c.Ecosystem == campaign.Ecosystem &&
                c.PackageKey == campaign.PackageKey && c.Status == UpgradeCampaignStatus.Active, ct))
            return AlreadyActive();

        var now = DateTimeOffset.UtcNow;
        campaign.Status = UpgradeCampaignStatus.Active;
        campaign.ClosedAt = null;
        campaign.UpdatedBy = Actor(user);
        campaign.UpdatedAt = now;
        AddAudit(db, campaign.UpdatedBy, "UpgradeCampaign.Reopened", campaign, new { campaign.Ecosystem, campaign.PackageName }, now);
        if (!await TrySaveAsync(db, ct)) return AlreadyActive();
        return Results.Ok(await BuildAsync(db, campaign, ct));
    }

    // ---- Helpers ----

    private static DateOnly Today() => DateOnly.FromDateTime(DateTime.UtcNow);

    private static string Actor(ClaimsPrincipal user) =>
        user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static string? NormalizeNotes(string? notes) => string.IsNullOrWhiteSpace(notes) ? null : notes.Trim();

    private static Dictionary<string, string[]> ValidateCommon(string target, DateOnly dueDate, string? notes, DateOnly earliestDue)
    {
        var errors = new Dictionary<string, string[]>();
        if (target.Length is 0 or > 100 || UpgradeCampaignProgress.ParseVersion(target) is null)
            errors["targetVersion"] = ["Enter a version such as 4.17.21."];
        if (dueDate < earliestDue) errors["dueDate"] = ["Choose today or a later date."];
        if (notes is { Length: > 1000 }) errors["notes"] = ["Use at most 1000 characters."];
        return errors;
    }

    private static IResult NotFound() => Results.Problem(statusCode: 404, title: "Upgrade campaign not found.");

    private static IResult AlreadyActive() => Results.Problem(statusCode: 409,
        title: "An upgrade campaign for this package is already active. Update or close it first.");

    private static void AddAudit(TrombaDbContext db, string actor, string action, UpgradeCampaign campaign, object details, DateTimeOffset at) =>
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = action, EntityType = "UpgradeCampaign",
            EntityId = campaign.Id.ToString(), DetailsJson = JsonSerializer.Serialize(details), Timestamp = at
        });

    // Two auditors racing to start the same campaign are stopped by the unique index on active campaigns.
    private static async Task<bool> TrySaveAsync(TrombaDbContext db, CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException e) when (e.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return false;
        }
    }

    private static async Task<Dictionary<(string Ecosystem, string Key), List<Usage>>> LoadUsagesAsync(
        TrombaDbContext db, IReadOnlyCollection<UpgradeCampaign> campaigns, CancellationToken ct)
    {
        var keys = campaigns.Select(c => c.PackageKey).Distinct().ToArray();
        return keys.Length == 0 ? [] : await LoadUsagesAsync(db, null, keys, ct);
    }

    /// <summary>Current inventory of active projects, grouped by ecosystem and lower-case package name.</summary>
    private static async Task<Dictionary<(string Ecosystem, string Key), List<Usage>>> LoadUsagesAsync(
        TrombaDbContext db, string? ecosystem, string[] keys, CancellationToken ct)
    {
        var query = db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && keys.Contains(d.Package.Name.ToLower()));
        if (ecosystem is not null) query = query.Where(d => d.Package.Ecosystem.ToLower() == ecosystem);
        var rows = await query.Select(d => new
        {
            Ecosystem = d.Package.Ecosystem.ToLower(), Key = d.Package.Name.ToLower(),
            Usage = new Usage(d.ProjectId, d.Project.Slug, d.Project.OwnerTeam, d.Project.CriticalityTier,
                d.Package.Version, d.IsTransitive)
        }).ToListAsync(ct);
        // Case variants can have distinct package IDs. Count a project only once per
        // version, preferring direct usage if both kinds occur in its inventory.
        return rows.GroupBy(r => (r.Ecosystem, r.Key)).ToDictionary(g => g.Key, g => g
            .Select(r => r.Usage)
            .OrderBy(u => u.IsTransitive)
            .DistinctBy(u => (u.ProjectId, u.Version))
            .ToList());
    }

    private static async Task<UpgradeCampaignDetail> BuildAsync(TrombaDbContext db, UpgradeCampaign campaign, CancellationToken ct) =>
        Build(campaign, await LoadUsagesAsync(db, [campaign], ct), Today());

    private static UpgradeCampaignDetail Build(UpgradeCampaign campaign,
        Dictionary<(string Ecosystem, string Key), List<Usage>> usages, DateOnly today)
    {
        var uses = usages.GetValueOrDefault((campaign.Ecosystem, campaign.PackageKey)) ?? [];
        var active = campaign.Status == UpgradeCampaignStatus.Active;
        var (projects, teams) = UpgradeCampaignProgress.Evaluate(uses, UpgradeCampaignProgress.ParseVersion(campaign.TargetVersion)!,
            campaign.DueDate, today, active);
        var done = projects.Count(p => p.Status == CampaignProjectStatus.Done);
        var summary = new UpgradeCampaignSummary(campaign.Id, campaign.Ecosystem, campaign.PackageName, campaign.TargetVersion,
            campaign.DueDate, campaign.Notes, campaign.Status, projects.Count, done,
            projects.Count(p => p.Status == CampaignProjectStatus.Overdue),
            projects.Count == 0 ? null : UpgradeCampaignProgress.Percent(done, projects.Count),
            active && campaign.DueDate < today && done < projects.Count,
            campaign.CreatedBy, campaign.CreatedAt, campaign.UpdatedAt, campaign.ClosedAt, teams);
        return new UpgradeCampaignDetail(summary, projects);
    }
}
