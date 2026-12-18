using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// Share the isolated schema, role clients and synthetic HTTP handlers with the advisory tests.
public sealed partial class AdvisoryFeedsTests
{
    private const string PreviewPath = "/api/v1/incidents/preview";
    private const string RespondPath = "/api/v1/incidents/respond";
    private const string DispatchPath = "/api/v1/integrations/outbox/dispatch";
    private const string Cve = "CVE-2025-1234";
    private const string Ghsa = "GHSA-abcd-1234-5678";
    private static readonly JsonSerializerOptions IncidentJson = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private static async Task<IncidentPreview> Preview(HttpClient client, string text)
    {
        var result = await client.PostAsJsonAsync(PreviewPath, new IncidentRequest(text));
        return (await result.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<IncidentPreview>(IncidentJson))!;
    }

    private static async Task SeedIncidentAsync(TrombaDbContext db)
    {
        var now = DateTimeOffset.UtcNow;
        var pkg = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "@team/lib", Version = "1.9.0" };
        var fixedPkg = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "@team/lib", Version = "1.10.0" };
        foreach (var slug in new[] { "direct", "inventory", "suppressed", "linked", "archived" })
        {
            var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = now,
                CriticalityTier = slug == "direct" ? ProjectCriticalityTier.Tier1 : ProjectCriticalityTier.Tier2,
                OwnerTeam = "Team " + slug, IsArchived = slug == "archived" };
            var scan = new Scan { Id = Guid.NewGuid(), Project = project, Branch = "main", CommitSha = "abc", ScannedAt = now };
            foreach (var p in new[] { pkg, fixedPkg })
                db.ProjectDependencies.Add(new ProjectDependency { Project = project, Package = p, LastSeenScan = scan, IsTransitive = slug != "direct" });
            if (slug != "inventory")
                db.Findings.Add(new Finding { Id = Guid.NewGuid(), Project = project, Package = pkg,
                    ExternalId = Ghsa, Type = FindingType.Vulnerability, FirstSeenAt = now, LastSeenAt = now,
                    WorkItemId = slug == "linked" ? "555" : null,
                    Status = slug == "suppressed" ? FindingStatus.Suppressed : FindingStatus.Open });
            if (slug == "inventory")
                db.ProjectTeamsIntegrations.Add(new ProjectTeamsIntegration { Id = Guid.NewGuid(), Project = project,
                    Enabled = false, WebhookUrl = "https://disabled.test/", UpdatedAt = now });
        }
        db.ProjectTeamsIntegrations.Add(new ProjectTeamsIntegration { Id = Guid.NewGuid(), Enabled = true,
            WebhookUrl = "https://teams.test/example", UpdatedAt = now });
        db.ProjectAzureDevOpsIntegrations.Add(new ProjectAzureDevOpsIntegration { Id = Guid.NewGuid(), Enabled = true,
            AzureProject = "example", OrganizationUrl = "https://azure.test", UpdatedAt = now });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
    }

    [Fact]
    public async Task Incident_CombinesAliasesAndRanges_AdminOnly_QueuesAndDispatchesOnce()
    {
        var tickets = 0;
        var cards = 0;
        await using var app = Start(request => request.RequestUri!.Host switch
        {
            "api.osv.dev" => Json(new { id = Cve, aliases = new[] { Ghsa } }),
            "api.github.com" => Json(new { ghsa_id = Ghsa, cve_id = Cve, vulnerabilities = new[] {
                new { package = new { ecosystem = "npm", name = "@team/lib" }, vulnerable_version_range = ">= 1.0, < 1.10.0" } } }),
            "teams.test" => Json(new { sent = ++cards }),
            "azure.test" when request.RequestUri.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal)
                => Json(new { workItems = Array.Empty<int>() }),
            "azure.test" => Json(new { id = 1000 + ++tickets }),
            _ => throw new InvalidOperationException("Unexpected destination")
        });
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await SeedIncidentAsync(db);
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var admin = Client(app, AuthRoles.Admin);
        var preview = await Preview(dev, Cve);
        Assert.Equal(4, preview.Projects.Length);
        Assert.Equal("direct", preview.Projects[0].ProjectSlug);
        Assert.False(Assert.Single(preview.Projects[0].Packages).IsTransitive);
        Assert.Equal(Ghsa, Assert.Single(preview.Aliases));
        Assert.Equal("Suppressed", preview.Projects.Single(p => p.ProjectSlug == "suppressed").TeamsStatus);
        Assert.Equal("Already linked", preview.Projects.Single(p => p.ProjectSlug == "linked").TicketStatus);
        var inventory = preview.Projects.Single(p => p.ProjectSlug == "inventory");
        Assert.Empty(Assert.Single(inventory.Packages).Findings);
        Assert.Equal("Not configured", inventory.TeamsStatus);
        Assert.Equal(2, preview.TicketsToQueue);
        Assert.Equal(0, preview.AlertsToQueue);
        var command = new IncidentRequest(Cve, preview.PreviewId);
        foreach (var client in new[] { dev, auditor })
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(RespondPath, command)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.PostAsJsonAsync(RespondPath, command with { PreviewId = "stale" })).StatusCode);
        Assert.False(await db.OutboxMessages.AnyAsync());
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsJsonAsync(RespondPath, command)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync(RespondPath, command)).StatusCode);
        Assert.Equal(2, await db.OutboxMessages.CountAsync());
        Assert.Single(await db.AuditLogs.Where(a => a.Action == "Incident.ResponseQueued").ToListAsync());
        Assert.Equal(0, tickets + cards);
        var dispatch = await admin.PostAsync(DispatchPath, null);
        Assert.Equal(new OutboxDispatchResponse(2, 2, 0), await dispatch.Content.ReadFromJsonAsync<OutboxDispatchResponse>());
        (await admin.PostAsync(DispatchPath, null)).EnsureSuccessStatusCode();
        Assert.Equal(2, tickets);
        Assert.Equal(0, cards);
        var after = await Preview(admin, Cve);
        Assert.Equal(0, after.TicketsToQueue + after.AlertsToQueue);
        Assert.NotNull(after.Projects.Single(p => p.ProjectSlug == "inventory").IncidentTicket);
        Assert.NotNull(after.Projects[0].Packages.Single().Findings.Single().WorkItemId);
        Assert.Equal("555", after.Projects.Single(p => p.ProjectSlug == "linked").Packages.Single().Findings.Single().WorkItemId);
        Assert.Equal(4, await db.Findings.CountAsync());
    }

    [Fact]
    public async Task Incident_GroupsProjectsByCriticalityNotTierName()
    {
        await using var app = Start(_ => throw new InvalidOperationException("Package lookups stay local"));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var now = DateTimeOffset.UtcNow;
        var pkg = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "tier-lib", Version = "1.0.0" };
        // Tiers are stored as text, so an alphabetical database sort would place Experimental first.
        foreach (var (slug, tier) in new[] { ("e", ProjectCriticalityTier.Experimental), ("t3", ProjectCriticalityTier.Tier3),
                     ("t1", ProjectCriticalityTier.Tier1), ("t2", ProjectCriticalityTier.Tier2) })
        {
            var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = now, CriticalityTier = tier };
            var scan = new Scan { Id = Guid.NewGuid(), Project = project, Branch = "main", CommitSha = "abc", ScannedAt = now };
            db.ProjectDependencies.Add(new ProjectDependency { Project = project, Package = pkg, LastSeenScan = scan });
        }
        await db.SaveChangesAsync();
        using var dev = Client(app, AuthRoles.Dev);
        var preview = await Preview(dev, "tier-lib@*");
        Assert.Equal(["t1", "t2", "t3", "e"], preview.Projects.Select(p => p.ProjectSlug));
    }

    [Fact]
    public async Task Incident_PackageLookupStaysLocal_RevalidatesScopeAndDestination()
    {
        var sends = 0;
        await using var app = Start(req =>
        {
            ++sends;
            return Json(new { id = 777 });
        });
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await SeedIncidentAsync(db);
        using var admin = Client(app, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync(PreviewPath, new { query = "https://invalid.test" })).StatusCode);
        Assert.Empty((await Preview(admin, "nuget:lib@*")).Projects);
        var impact = await Preview(admin, "npm:@team/lib@>=1.0 <1.10.0");
        Assert.Equal(4, impact.Projects.Length);
        Assert.All(impact.Projects, p => Assert.Equal("1.9.0", Assert.Single(p.Packages).Version));
        Assert.Equal(0, sends);
        var project = await db.Projects.SingleAsync(p => p.Slug == "linked");
        project.IsArchived = true;
        await db.SaveChangesAsync();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync(RespondPath,
            new IncidentRequest(impact.Query, impact.PreviewId))).StatusCode);
        var fresh = await Preview(admin, impact.Query);
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsJsonAsync(RespondPath,
            new IncidentRequest(fresh.Query, fresh.PreviewId))).StatusCode);
        await db.ProjectAzureDevOpsIntegrations.ExecuteUpdateAsync(b => b.SetProperty(p => p.Enabled, false));
        await db.ProjectTeamsIntegrations.ExecuteUpdateAsync(b => b.SetProperty(p => p.UpdatedAt, DateTimeOffset.UtcNow.AddHours(1)));
        var dispatch = await admin.PostAsync(DispatchPath, null);
        var result = await dispatch.Content.ReadFromJsonAsync<OutboxDispatchResponse>();
        Assert.True(result!.Failed > 0);
        Assert.Equal(0, result.Dispatched);
        Assert.Equal(0, sends);
    }
}
