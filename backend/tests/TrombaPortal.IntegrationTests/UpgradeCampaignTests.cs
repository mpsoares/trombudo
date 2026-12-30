using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// Fragmentation is organization-wide, so each test runs against its own empty schema.
public sealed class UpgradeCampaignTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Fragmentation = "/api/v1/dependencies/fragmentation";
    private const string Campaigns = "/api/v1/upgrade-campaigns";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "campaign_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start()
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
        return app;
    }

    private static HttpClient Client(WebApplicationFactory<Program> app, string role)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@campaign.test");
        return client;
    }

    private static async Task<T> Read<T>(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK)
    {
        Assert.Equal(expected, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    /// <summary>
    /// core-api (Tier1, Core), web (Tier2, Web), legacy (Tier3, no team) and an archived project, with
    /// Newtonsoft.Json at 12.0.1 / 13.0.3 / 13.0.1 / 9.0.0 and left-pad at 1.0.0 / 1.3.0.
    /// </summary>
    private sealed class Inventory(TrombaDbContext db)
    {
        private readonly Dictionary<string, Project> projects = [];
        private readonly Dictionary<(string, string), Package> packages = [];
        private readonly Dictionary<string, Scan> scans = [];

        public Guid Id(string slug) => projects[slug].Id;

        public async Task SeedAsync()
        {
            AddProject("core-api", "Core", ProjectCriticalityTier.Tier1);
            AddProject("web", "Web", ProjectCriticalityTier.Tier2);
            AddProject("legacy", null, ProjectCriticalityTier.Tier3);
            AddProject("retired", "Core", ProjectCriticalityTier.Tier2, archived: true);
            Use("core-api", "nuget", "Newtonsoft.Json", "12.0.1");
            Use("core-api", "nuget", "Newtonsoft.Json", "13.0.3");
            Use("web", "nuget", "Newtonsoft.Json", "13.0.3", transitive: true);
            Use("legacy", "nuget", "Newtonsoft.Json", "13.0.1");
            Use("retired", "nuget", "Newtonsoft.Json", "9.0.0");
            Use("core-api", "npm", "left-pad", "1.0.0");
            Use("web", "npm", "left-pad", "1.3.0");
            Use("core-api", "npm", "lodash", "4.17.21");
            await db.SaveChangesAsync();
        }

        private void AddProject(string slug, string? team, ProjectCriticalityTier tier, bool archived = false)
        {
            var now = DateTimeOffset.UtcNow;
            var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = now,
                OwnerTeam = team, CriticalityTier = tier, IsArchived = archived };
            projects[slug] = project;
            scans[slug] = new Scan { Id = Guid.NewGuid(), Project = project, Branch = "main", CommitSha = "abc", ScannedAt = now };
        }

        private Package Pkg(string ecosystem, string name, string version)
        {
            if (!packages.TryGetValue((name, version), out var package))
                packages[(name, version)] = package = new Package { Id = Guid.NewGuid(), Ecosystem = ecosystem, Name = name, Version = version };
            return package;
        }

        public void Use(string slug, string ecosystem, string name, string version, bool transitive = false) =>
            db.ProjectDependencies.Add(new ProjectDependency { Project = projects[slug], Package = Pkg(ecosystem, name, version),
                LastSeenScan = scans[slug], IsTransitive = transitive });

        /// <summary>Moves a project to a new version, as the next scan would.</summary>
        public async Task UpgradeAsync(string slug, string name, string from, string to)
        {
            var old = await db.ProjectDependencies.Include(d => d.Package)
                .SingleAsync(d => d.ProjectId == projects[slug].Id && d.Package.Name == name && d.Package.Version == from);
            db.ProjectDependencies.Remove(old);
            var target = await db.Packages.FirstOrDefaultAsync(p => p.Name == name && p.Version == to);
            if (target is null)
                db.Packages.Add(target = new Package { Id = Guid.NewGuid(), Ecosystem = old.Package.Ecosystem, Name = name, Version = to });
            // A project that already uses the target version just stops using the old one.
            if (!await db.ProjectDependencies.AnyAsync(d => d.ProjectId == old.ProjectId && d.PackageId == target.Id))
                db.ProjectDependencies.Add(new ProjectDependency { ProjectId = old.ProjectId, PackageId = target.Id,
                    LastSeenScanId = old.LastSeenScanId, IsTransitive = old.IsTransitive });
            await db.SaveChangesAsync();
        }
    }

    private static async Task<Inventory> SeedAsync(WebApplicationFactory<Program> app, IServiceScope scope)
    {
        var inventory = new Inventory(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
        await inventory.SeedAsync();
        return inventory;
    }

    [Fact]
    public async Task Fragmentation_CountsVersionsAndProjects_AppliesFilters_AndIgnoresArchivedProjects()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        await SeedAsync(app, scope);
        using var dev = Client(app, AuthRoles.Dev);

        var all = await Read<FragmentationResponse>(await dev.GetAsync(Fragmentation));
        Assert.Equal(2, all.Total);
        Assert.Equal(3, all.ExtraVersions);
        var newtonsoft = all.Items[0];
        Assert.Equal(("nuget", "Newtonsoft.Json", 3, 3, "13.0.3"),
            (newtonsoft.Ecosystem, newtonsoft.Name, newtonsoft.VersionCount, newtonsoft.ProjectCount, newtonsoft.LatestVersion));
        Assert.Equal(("npm", "left-pad", 2, 2, "1.3.0"),
            (all.Items[1].Ecosystem, all.Items[1].Name, all.Items[1].VersionCount, all.Items[1].ProjectCount, all.Items[1].LatestVersion));
        Assert.DoesNotContain(all.Items, i => i.Name == "lodash");

        Assert.Equal("left-pad", Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?ecosystem=NPM"))).Items).Name);
        Assert.Equal("Newtonsoft.Json", Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?search=NEWTON"))).Items).Name);
        Assert.Equal("Newtonsoft.Json", Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?minVersions=3"))).Items).Name);
        Assert.Equal("left-pad", Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?pageSize=1&page=2"))).Items).Name);

        // A team sees only its own spread. Core uses two Newtonsoft versions in one project, Web and Unassigned use one.
        var core = Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?team=core"))).Items);
        Assert.Equal((2, 1, "13.0.3"), (core.VersionCount, core.ProjectCount, core.LatestVersion));
        Assert.Equal(0, (await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?team=Unassigned"))).Total);
        Assert.Equal(0, (await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?tier=Tier3"))).Total);

        var breakdown = await Read<PackageVersionBreakdown>(await dev.GetAsync($"{Fragmentation}/versions?ecosystem=nuget&name=newtonsoft.json"));
        Assert.Equal(("Newtonsoft.Json", "13.0.3", 3), (breakdown.Name, breakdown.LatestVersion, breakdown.ProjectCount));
        Assert.Equal(["13.0.3", "13.0.1", "12.0.1"], breakdown.Versions.Select(v => v.Version));
        Assert.Equal([true, false, false], breakdown.Versions.Select(v => v.IsLatest));
        Assert.Equal(["core-api", "web"], breakdown.Versions[0].Projects.Select(p => p.ProjectSlug));
        Assert.Equal([false, true], breakdown.Versions[0].Projects.Select(p => p.IsTransitive));
        Assert.Equal(HttpStatusCode.NotFound, (await dev.GetAsync($"{Fragmentation}/versions?ecosystem=nuget&name=missing")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync($"{Fragmentation}/versions?ecosystem=nuget")).StatusCode);
    }

    [Fact]
    public async Task CaseVariantsCountOneProjectAndOneDirectUsePerVersion()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var inventory = await SeedAsync(app, scope);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        inventory.Use("core-api", "nuget", "newtonsoft.json", "12.0.1", transitive: true);
        await db.SaveChangesAsync();
        using var client = Client(app, AuthRoles.Auditor);
        var breakdown = await Read<PackageVersionBreakdown>(await client.GetAsync(
            $"{Fragmentation}/versions?ecosystem=nuget&name=newtonsoft.json"));
        var old = breakdown.Versions.Single(v => v.Version == "12.0.1");
        Assert.Equal(1, old.ProjectCount);
        Assert.False(Assert.Single(old.Projects).IsTransitive);

        var request = new CreateUpgradeCampaignRequest("nuget", "Newtonsoft.Json", "13.0.3",
            DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1), null);
        var created = await Read<UpgradeCampaignDetail>(await client.PostAsJsonAsync(Campaigns, request), HttpStatusCode.Created);
        var core = created.Projects.Single(p => p.ProjectSlug == "core-api");
        Assert.Equal((1, 0), (core.DirectBehind, core.TransitiveBehind));
    }

    [Fact]
    public async Task Fragmentation_TrimsStoredTeamsLikeCampaignProgress()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var inventory = await SeedAsync(app, scope);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        (await db.Projects.SingleAsync(p => p.Id == inventory.Id("core-api"))).OwnerTeam = " Core ";
        await db.SaveChangesAsync();
        using var client = Client(app, AuthRoles.Dev);
        var page = await Read<FragmentationResponse>(await client.GetAsync($"{Fragmentation}?team=core"));
        Assert.Equal("Newtonsoft.Json", Assert.Single(page.Items).Name);
    }

    [Fact]
    public async Task Fragmentation_PagesTiedEcosystemsAndDoesNotWrapLargeOffsets()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var inventory = await SeedAsync(app, scope);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        inventory.Use("web", "nuget", "left-pad", "2.0.0");
        inventory.Use("core-api", "nuget", "left-pad", "3.0.0");
        await db.SaveChangesAsync();
        using var client = Client(app, AuthRoles.Dev);
        var beyond = await Read<FragmentationResponse>(await client.GetAsync($"{Fragmentation}?pageSize=2&page={int.MaxValue}"));
        Assert.Equal(3, beyond.Total);
        Assert.Empty(beyond.Items);
        var first = await Read<FragmentationResponse>(await client.GetAsync($"{Fragmentation}?search=left-pad&pageSize=1"));
        var second = await Read<FragmentationResponse>(await client.GetAsync($"{Fragmentation}?search=left-pad&pageSize=1&page=2"));
        Assert.Equal("npm", Assert.Single(first.Items).Ecosystem);
        Assert.Equal("nuget", Assert.Single(second.Items).Ecosystem);
    }

    [Fact]
    public async Task Campaign_EnforcesRoles_Validates_TracksLiveProgress_AndAuditsEveryChange()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var inventory = await SeedAsync(app, scope);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var admin = Client(app, AuthRoles.Admin);
        var due = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(14);
        var request = new CreateUpgradeCampaignRequest("NuGet", "newtonsoft.json", "13.0.3", due, "  Move to the patched release  ");

        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync(Campaigns, request)).StatusCode);
        foreach (var bad in new[]
        {
            request with { Ecosystem = "pypi" }, request with { PackageName = "no-such-package" },
            request with { TargetVersion = "latest" }, request with { DueDate = due.AddDays(-30) },
            request with { Notes = new string('x', 1001) }
        })
            Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PostAsJsonAsync(Campaigns, bad)).StatusCode);

        var created = await Read<UpgradeCampaignDetail>(await auditor.PostAsJsonAsync(Campaigns, request), HttpStatusCode.Created);
        var campaign = created.Campaign;
        Assert.Equal(("nuget", "Newtonsoft.Json", "13.0.3", UpgradeCampaignStatus.Active, "Move to the patched release"),
            (campaign.Ecosystem, campaign.PackageName, campaign.TargetVersion, campaign.Status, campaign.Notes));
        // Only active projects count. core-api and legacy are behind, web is done, the archived project is ignored.
        Assert.Equal((3, 1, 33, false), (campaign.ProjectCount, campaign.DoneCount, campaign.CompletionPercent, campaign.IsOverdue));
        Assert.Equal([("Core", 1, 0, 0), ("Web", 1, 1, 100), ("Unassigned", 1, 0, 0)],
            campaign.Teams.Select(t => (t.Team, t.Total, t.Done, t.CompletionPercent)));
        var coreApi = created.Projects.Single(p => p.ProjectSlug == "core-api");
        Assert.Equal((CampaignProjectStatus.Behind, 1), (coreApi.Status, coreApi.DirectBehind));
        Assert.Equal(["13.0.3", "12.0.1"], coreApi.Versions);
        Assert.Equal(["12.0.1"], coreApi.BehindVersions);

        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync(Campaigns, request)).StatusCode);
        var listed = await Read<List<UpgradeCampaignSummary>>(await dev.GetAsync(Campaigns));
        Assert.Equal(campaign.Id, Assert.Single(listed).Id);
        Assert.Equal(33, (await Read<UpgradeCampaignDetail>(await dev.GetAsync($"{Campaigns}/{campaign.Id}"))).Campaign.CompletionPercent);
        Assert.Equal(HttpStatusCode.NotFound, (await dev.GetAsync($"{Campaigns}/{Guid.NewGuid()}")).StatusCode);
        var item = Assert.Single((await Read<FragmentationResponse>(await dev.GetAsync($"{Fragmentation}?search=newtonsoft"))).Items);
        Assert.Equal((campaign.Id, "13.0.3"), (item.ActiveCampaignId, item.ActiveCampaignTarget));

        // Progress follows the inventory with no extra bookkeeping.
        await inventory.UpgradeAsync("core-api", "Newtonsoft.Json", "12.0.1", "13.0.3");
        await inventory.UpgradeAsync("legacy", "Newtonsoft.Json", "13.0.1", "13.0.4");
        var finished = (await Read<UpgradeCampaignDetail>(await dev.GetAsync($"{Campaigns}/{campaign.Id}"))).Campaign;
        Assert.Equal((3, 3, 100), (finished.ProjectCount, finished.DoneCount, finished.CompletionPercent));
        await db.Projects.Where(p => p.Slug == "legacy").ExecuteUpdateAsync(s => s.SetProperty(p => p.IsArchived, true));
        Assert.Equal(2, (await Read<UpgradeCampaignDetail>(await dev.GetAsync($"{Campaigns}/{campaign.Id}"))).Campaign.ProjectCount);

        // Raising the target reopens the work, and a past due date is rejected unless it is unchanged.
        var raise = new UpdateUpgradeCampaignRequest("13.0.4", due, null);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PutAsJsonAsync($"{Campaigns}/{campaign.Id}", raise)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PutAsJsonAsync($"{Campaigns}/{campaign.Id}", raise with { DueDate = due.AddDays(-30) })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PutAsJsonAsync($"{Campaigns}/{campaign.Id}", raise with { TargetVersion = "" })).StatusCode);
        var raised = (await Read<UpgradeCampaignDetail>(await auditor.PutAsJsonAsync($"{Campaigns}/{campaign.Id}", raise))).Campaign;
        Assert.Equal(("13.0.4", 0, (int?)0), (raised.TargetVersion, raised.DoneCount, raised.CompletionPercent));
        Assert.Null(raised.Notes);

        // Closing keeps the history, frees the package for a new campaign and blocks edits until reopened.
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsync($"{Campaigns}/{campaign.Id}/close", null)).StatusCode);
        var closed = (await Read<UpgradeCampaignDetail>(await auditor.PostAsync($"{Campaigns}/{campaign.Id}/close", null))).Campaign;
        Assert.Equal(UpgradeCampaignStatus.Closed, closed.Status);
        Assert.NotNull(closed.ClosedAt);
        Assert.Equal(HttpStatusCode.Conflict, (await auditor.PostAsync($"{Campaigns}/{campaign.Id}/close", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await auditor.PutAsJsonAsync($"{Campaigns}/{campaign.Id}", raise)).StatusCode);
        var successor = await Read<UpgradeCampaignDetail>(await admin.PostAsJsonAsync(Campaigns, request with { TargetVersion = "13.0.4" }), HttpStatusCode.Created);
        Assert.Equal(HttpStatusCode.Conflict, (await auditor.PostAsync($"{Campaigns}/{campaign.Id}/reopen", null)).StatusCode);
        Assert.Equal([successor.Campaign.Id, campaign.Id], (await Read<List<UpgradeCampaignSummary>>(await dev.GetAsync(Campaigns))).Select(c => c.Id));
        Assert.Equal([campaign.Id], (await Read<List<UpgradeCampaignSummary>>(await dev.GetAsync($"{Campaigns}?status=Closed"))).Select(c => c.Id));

        await auditor.PostAsync($"{Campaigns}/{successor.Campaign.Id}/close", null);
        var reopened = (await Read<UpgradeCampaignDetail>(await auditor.PostAsync($"{Campaigns}/{campaign.Id}/reopen", null))).Campaign;
        Assert.Equal((UpgradeCampaignStatus.Active, (DateTimeOffset?)null), (reopened.Status, reopened.ClosedAt));
        Assert.Equal(HttpStatusCode.Conflict, (await auditor.PostAsync($"{Campaigns}/{campaign.Id}/reopen", null)).StatusCode);

        var audit = await db.AuditLogs.Where(a => a.EntityType == "UpgradeCampaign" && a.EntityId == campaign.Id.ToString())
            .OrderBy(a => a.Timestamp).ToListAsync();
        Assert.Equal(["UpgradeCampaign.Created", "UpgradeCampaign.Updated", "UpgradeCampaign.Closed", "UpgradeCampaign.Reopened"],
            audit.Select(a => a.Action));
        Assert.Equal("auditor@campaign.test", audit[0].Actor);
        Assert.Equal(1, await db.UpgradeCampaigns.CountAsync(c => c.Status == UpgradeCampaignStatus.Active));
    }

    [Fact]
    public async Task Campaign_PastDue_MarksBehindProjectsOverdue_OnlyWhileActive()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        await SeedAsync(app, scope);
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var yesterday = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1);
        var now = DateTimeOffset.UtcNow;
        var overdue = new UpgradeCampaign { Id = Guid.NewGuid(), Ecosystem = "nuget", PackageName = "Newtonsoft.Json",
            PackageKey = "newtonsoft.json", TargetVersion = "13.0.3", DueDate = yesterday, Status = UpgradeCampaignStatus.Active,
            CreatedBy = "seed", CreatedAt = now, UpdatedBy = "seed", UpdatedAt = now };
        var finished = new UpgradeCampaign { Id = Guid.NewGuid(), Ecosystem = "npm", PackageName = "left-pad",
            PackageKey = "left-pad", TargetVersion = "1.3.0", DueDate = yesterday, Status = UpgradeCampaignStatus.Closed,
            CreatedBy = "seed", CreatedAt = now, UpdatedBy = "seed", UpdatedAt = now, ClosedAt = now };
        db.UpgradeCampaigns.AddRange(overdue, finished);
        await db.SaveChangesAsync();
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);

        var late = await Read<UpgradeCampaignDetail>(await dev.GetAsync($"{Campaigns}/{overdue.Id}"));
        Assert.True(late.Campaign.IsOverdue);
        Assert.Equal(2, late.Campaign.OverdueCount);
        Assert.Equal(["core-api", "legacy", "web"], late.Projects.Select(p => p.ProjectSlug));
        Assert.Equal([CampaignProjectStatus.Overdue, CampaignProjectStatus.Overdue, CampaignProjectStatus.Done], late.Projects.Select(p => p.Status));

        var history = (await Read<UpgradeCampaignDetail>(await dev.GetAsync($"{Campaigns}/{finished.Id}"))).Campaign;
        Assert.False(history.IsOverdue);
        Assert.Equal(0, history.OverdueCount);

        // A past due date that is left unchanged does not block a retarget or a note.
        var update = await auditor.PutAsJsonAsync($"{Campaigns}/{overdue.Id}", new UpdateUpgradeCampaignRequest("13.0.1", yesterday, "Extended scope"));
        Assert.Equal("Extended scope", (await Read<UpgradeCampaignDetail>(update)).Campaign.Notes);
    }
}
