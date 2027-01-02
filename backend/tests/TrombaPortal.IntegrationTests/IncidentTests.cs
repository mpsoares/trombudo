using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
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
        await db.SelectAzureDevOpsAsync();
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
    public async Task Incident_ExportsPackagesThatNoScanReportedYet_AsUnderInvestigation()
    {
        await using var app = Start(WithRange);
        using var scope = app.Services.CreateScope();
        await SeedIncidentAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
        using var dev = Client(app, AuthRoles.Dev);

        var response = await dev.PostAsJsonAsync("/api/v1/incidents/export", new { query = Cve, format = "openvex" });
        var text = await response.EnsureSuccessStatusCode().Content.ReadAsStringAsync();
        var schema = global::Json.Schema.JsonSchema.FromText(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "vex", "openvex-0.2.0.schema.json")));
        Assert.True(schema.Evaluate(System.Text.Json.Nodes.JsonNode.Parse(text)).IsValid, text);
        var statements = JsonDocument.Parse(text).RootElement.GetProperty("statements").EnumerateArray().ToList();
        Assert.Equal(4, statements.Count);
        var inventory = Assert.Single(statements, s => s.GetProperty("products")[0].GetProperty("@id").GetString()!.StartsWith("pkg:generic/inventory@", StringComparison.Ordinal));
        Assert.Equal("under_investigation", inventory.GetProperty("status").GetString());

        response = await dev.PostAsJsonAsync("/api/v1/incidents/export", new { query = Cve, format = "csv" });
        var rows = (await response.EnsureSuccessStatusCode().Content.ReadAsStringAsync()).TrimEnd().Split('\n');
        Assert.Contains("Inventory match", Assert.Single(rows, r => r.Contains(",inventory,", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Incident_RespondsOnlyForTheProjectsOfTheFilter()
    {
        await using var app = Start(WithRange);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await SeedIncidentAsync(db);
        await db.Projects.Where(p => p.Slug == "inventory").ExecuteUpdateAsync(s => s
            .SetProperty(p => p.Origin, ProjectOrigin.ThirdParty).SetProperty(p => p.VendorName, "Acme"));
        using var admin = Client(app, AuthRoles.Admin);

        var response = await admin.PostAsJsonAsync(PreviewPath, new IncidentRequest(Cve, Vendor: "acme"));
        var preview = (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<IncidentPreview>(IncidentJson))!;
        Assert.Equal("inventory", Assert.Single(preview.Projects).ProjectSlug);
        foreach (var other in new[] { new IncidentRequest(Cve, preview.PreviewId), new IncidentRequest(Cve, preview.PreviewId, ProjectOrigin.FirstParty) })
            Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync(RespondPath, other, IncidentJson)).StatusCode);
        Assert.False(await db.OutboxMessages.AnyAsync());
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsJsonAsync(RespondPath, new IncidentRequest(Cve, preview.PreviewId, Vendor: "acme"))).StatusCode);
        Assert.Equal(1, await db.OutboxMessages.CountAsync());
    }

    private static HttpResponseMessage WithRange(HttpRequestMessage request) => request.RequestUri!.Host switch
    {
        "api.osv.dev" => Json(new { id = Cve, aliases = new[] { Ghsa } }),
        "api.github.com" => Json(new { ghsa_id = Ghsa, cve_id = Cve, vulnerabilities = new[] {
            new { package = new { ecosystem = "npm", name = "@team/lib" }, vulnerable_version_range = ">= 1.0, < 1.10.0" } } }),
        _ => throw new InvalidOperationException("Unexpected destination")
    };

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

    /// <summary>ADO-03: war room tickets state the earliest SLA deadline of the findings they cover (and omit it when none apply).</summary>
    [Fact]
    public async Task Incident_TicketsStateEarliestSlaDeadlineOfCoveredFindings_AndOmitWhenNoneApply()
    {
        var descriptions = new Dictionary<string, string>(StringComparer.Ordinal);
        var nextId = 2000;
        await using var app = Start(request =>
        {
            if (request.RequestUri!.Host == "api.osv.dev")
                return Json(new { id = Cve, aliases = new[] { Ghsa } });
            if (request.RequestUri.Host == "api.github.com")
                return Json(new { ghsa_id = Ghsa, cve_id = Cve, vulnerabilities = new[] {
                    new { package = new { ecosystem = "npm", name = "@team/lib" }, vulnerable_version_range = ">= 1.0, < 2.0.0" } } });
            if (request.RequestUri.Host == "azure.test" && request.RequestUri.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal))
                return Json(new { workItems = Array.Empty<int>() });
            if (request.RequestUri.Host == "azure.test")
            {
                var patch = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                var ops = JsonDocument.Parse(patch).RootElement.EnumerateArray().ToList();
                var title = ops.Single(o => o.GetProperty("path").GetString() == "/fields/System.Title").GetProperty("value").GetString()!;
                var desc = ops.Single(o => o.GetProperty("path").GetString() == "/fields/System.Description").GetProperty("value").GetString()!;
                descriptions[title] = desc;
                return Json(new { id = ++nextId });
            }
            throw new InvalidOperationException("Unexpected destination: " + request.RequestUri);
        });

        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var now = DateTimeOffset.UtcNow;

        var pkg1 = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "@team/lib", Version = "1.1.0" };
        var pkg2 = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "@team/lib", Version = "1.2.0" };
        db.Packages.AddRange(pkg1, pkg2);
        await db.SelectAzureDevOpsAsync();
        db.ProjectAzureDevOpsIntegrations.Add(new ProjectAzureDevOpsIntegration
        {
            Id = Guid.NewGuid(), Enabled = true, AzureProject = "example", OrganizationUrl = "https://azure.test", UpdatedAt = now
        });

        Project AddProject(string slug, ProjectCriticalityTier tier = ProjectCriticalityTier.Tier2)
        {
            var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = now, CriticalityTier = tier };
            var scan = new Scan { Id = Guid.NewGuid(), Project = project, Branch = "main", CommitSha = "abc", ScannedAt = now };
            db.Projects.Add(project);
            db.Scans.Add(scan);
            db.ProjectDependencies.Add(new ProjectDependency { Project = project, Package = pkg1, LastSeenScan = scan });
            return project;
        }

        // 1. Multiple open findings with different deadlines -> earliest deadline wins.
        var multi = AddProject("multi", ProjectCriticalityTier.Tier1);
        var multiScan = db.Scans.Local.Single(s => s.Project == multi);
        db.ProjectDependencies.Add(new ProjectDependency { Project = multi, Package = pkg2, LastSeenScan = multiScan });
        var laterFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = multi, Package = pkg1, ExternalId = Cve, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.Medium, Status = FindingStatus.Open, FirstSeenAt = now, LastSeenAt = now
        };
        var earlierFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = multi, Package = pkg2, ExternalId = Ghsa, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.Critical, Status = FindingStatus.Open, FirstSeenAt = now.AddHours(-2), LastSeenAt = now
        };
        db.Findings.AddRange(laterFinding, earlierFinding);

        // 2. Breached finding + on-track finding -> earliest (breached) deadline with ", already overdue".
        var overdue = AddProject("overdue", ProjectCriticalityTier.Tier1);
        var overdueScan = db.Scans.Local.Single(s => s.Project == overdue);
        db.ProjectDependencies.Add(new ProjectDependency { Project = overdue, Package = pkg2, LastSeenScan = overdueScan });
        var breachedFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = overdue, Package = pkg1, ExternalId = Cve, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.Critical, Status = FindingStatus.Open, FirstSeenAt = now.AddDays(-400), LastSeenAt = now
        };
        var freshFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = overdue, Package = pkg2, ExternalId = Ghsa, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.High, Status = FindingStatus.Open, FirstSeenAt = now, LastSeenAt = now
        };
        db.Findings.AddRange(breachedFinding, freshFinding);

        // 3. Open finding whose SLA clock is paused by an approved suppression.
        var paused = AddProject("paused");
        var pausedFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = paused, Package = pkg1, ExternalId = Cve, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.High, Status = FindingStatus.Open, FirstSeenAt = now, LastSeenAt = now
        };
        db.Findings.Add(pausedFinding);

        // 4. Non-production finding excluded from SLA.
        var nonProd = AddProject("nonprod");
        var nonProdFinding = new Finding
        {
            Id = Guid.NewGuid(), Project = nonProd, Package = pkg1, ExternalId = Cve, Type = FindingType.Vulnerability,
            Severity = FindingSeverity.Critical, Status = FindingStatus.Open, IsNonProduction = true, FirstSeenAt = now, LastSeenAt = now
        };
        db.Findings.Add(nonProdFinding);

        // 5. Inventory-only match (no findings recorded).
        _ = AddProject("invonly");

        await SlaRecorder.SaveAsync(db, now, CancellationToken.None);

        using var admin = Client(app, AuthRoles.Admin);
        (await admin.PostAsJsonAsync("/api/v1/suppressions", new
        {
            projectId = paused.Id, targetType = "Cve", targetValue = Cve, reasonType = "Mitigated",
            justification = "WAF rule active", expiresAt = now.AddDays(30)
        })).EnsureSuccessStatusCode();

        async Task<string> PortalDueAsync(Guid findingId) =>
            (await admin.GetFromJsonAsync<JsonElement>($"/api/v1/findings/{findingId}"))
                .GetProperty("slaDueAt").GetDateTimeOffset().ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);

        var expectedMultiDue = await PortalDueAsync(earlierFinding.Id);
        var expectedOverdueDue = await PortalDueAsync(breachedFinding.Id);

        var preview = await Preview(admin, Cve);
        Assert.Equal(5, preview.TicketsToQueue);
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsJsonAsync(RespondPath, new IncidentRequest(Cve, preview.PreviewId))).StatusCode);
        var dispatch = await admin.PostAsync(DispatchPath, null);
        Assert.Equal(new OutboxDispatchResponse(5, 5, 0), await dispatch.Content.ReadFromJsonAsync<OutboxDispatchResponse>());

        var multiDesc = descriptions[$"[Tromba] Investigate {Cve} (multi)"];
        Assert.Contains($"<p><strong>Fix by:</strong> {expectedMultiDue} (SLA when this ticket was created)</p>", multiDesc);

        var overdueDesc = descriptions[$"[Tromba] Investigate {Cve} (overdue)"];
        Assert.Contains($"<p><strong>Fix by:</strong> {expectedOverdueDue}, already overdue (SLA when this ticket was created)</p>", overdueDesc);

        var pausedDesc = descriptions[$"[Tromba] Investigate {Cve} (paused)"];
        Assert.Contains("<p><strong>Fix by:</strong> SLA paused by a suppression when this ticket was created</p>", pausedDesc);

        var nonProdDesc = descriptions[$"[Tromba] Investigate {Cve} (nonprod)"];
        Assert.DoesNotContain("Fix by:", nonProdDesc);

        var invOnlyDesc = descriptions[$"[Tromba] Investigate {Cve} (invonly)"];
        Assert.DoesNotContain("Fix by:", invOnlyDesc);

        // 6. Package-range investigation covers no findings -> omits Fix by.
        var rangePreview = await Preview(admin, "npm:@team/lib@>=1.0 <2.0.0");
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsJsonAsync(RespondPath, new IncidentRequest(rangePreview.Query, rangePreview.PreviewId))).StatusCode);
        (await admin.PostAsync(DispatchPath, null)).EnsureSuccessStatusCode();
        var rangeMultiDesc = descriptions[$"[Tromba] Investigate {rangePreview.Query} (multi)"];
        Assert.DoesNotContain("Fix by:", rangeMultiDesc);
    }
}
