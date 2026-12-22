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
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

// Badges are fetched without credentials, so these tests use a bare client for the public route.
public sealed class ProjectBadgeTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "badge_" + Guid.NewGuid().ToString("N");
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
            builder.UseSetting("Badges:CacheSeconds", "0");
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
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@badge.test");
        return client;
    }

    private static string Url(string slug, string? token, string? badge = null) =>
        $"/api/v1/badges/{slug}.svg" + (token is null ? "" : $"?token={Uri.EscapeDataString(token)}") +
        (badge is null ? "" : (token is null ? "?" : "&") + $"badge={badge}");

    private static async Task<Project> AddProjectAsync(TrombaDbContext db, string slug, DateTimeOffset? lastScan, bool archived = false)
    {
        var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = DateTimeOffset.UtcNow,
            LastScanAt = lastScan, IsArchived = archived };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        return project;
    }

    private static Finding AddFinding(TrombaDbContext db, Project project, Package package, string id,
        FindingSeverity severity, FindingStatus status = FindingStatus.Open, FindingType type = FindingType.Vulnerability, bool kev = false)
    {
        var finding = new Finding { Id = Guid.NewGuid(), Project = project, Package = package, ExternalId = id, Type = type,
            Severity = severity, Status = status, IsKev = kev, FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow };
        db.Findings.Add(finding);
        return finding;
    }

    private static async Task<string> EnableAsync(HttpClient admin, Guid projectId)
    {
        var response = await admin.PutAsync($"/api/v1/projects/{projectId}/badges", null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<BadgeSettingsResponse>(Json))!.Token!;
    }

    private static void AddPackage(TrombaDbContext db, Project project, string name, string? license)
    {
        var scan = new Scan { Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "abc", ScannedAt = DateTimeOffset.UtcNow, SummaryJson = "{}" };
        db.Scans.Add(scan);
        db.ProjectDependencies.Add(new ProjectDependency { ProjectId = project.Id, LastSeenScanId = scan.Id, License = license,
            Package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = "1.0.0" } });
    }

    [Fact]
    public async Task AProjectWithoutData_IsNeverGraded_AndDoesNotLiftTheScores()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        // Scanned, but the portal holds no packages and no findings for it.
        var empty = await AddProjectAsync(db, "empty", DateTimeOffset.UtcNow);
        empty.OwnerTeam = "empty-team";
        var risky = await AddProjectAsync(db, "risky", DateTimeOffset.UtcNow);
        AddPackage(db, risky, "lib-risky", "UNKNOWN");
        AddFinding(db, risky, new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "bad", Version = "1.0.0" }, "CVE-1", FindingSeverity.Critical);
        var clean = await AddProjectAsync(db, "clean", DateTimeOffset.UtcNow);
        AddPackage(db, clean, "lib-clean", "MIT");
        await db.SaveChangesAsync();
        using var admin = Client(app, AuthRoles.Admin);
        using var anonymous = app.CreateClient();

        async Task<string> Badge(Project project, string badge) => await (await anonymous.GetAsync(
            Url(project.Slug, await EnableAsync(admin, project.Id), badge))).Content.ReadAsStringAsync();
        foreach (var badge in new[] { "health", "findings", "licenses" })
            Assert.Contains("no data", await Badge(empty, badge));
        Assert.Contains("A · 100", await Badge(clean, "health"));
        Assert.Contains("compliant", await Badge(clean, "licenses"));
        // Nothing violates a policy, but nobody knows what this package's license is.
        Assert.Contains("1 unknown", await Badge(risky, "licenses"));

        var overview = await admin.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview");
        // (88 + 100) / 2. Counting the empty project as 100 would give 96.
        Assert.Equal(94, overview.GetProperty("healthScore").GetInt32());
        Assert.Equal(1, overview.GetProperty("noDataProjectsCount").GetInt32());
        Assert.Equal(["risky", "clean"], overview.GetProperty("atRiskProjects").EnumerateArray().Select(p => p.GetProperty("slug").GetString()));
        var team = overview.GetProperty("byTeam").EnumerateArray().Single(t => t.GetProperty("name").GetString() == "empty-team");
        Assert.Equal(JsonValueKind.Null, team.GetProperty("healthScore").ValueKind);
        Assert.Equal(JsonValueKind.Null, team.GetProperty("healthGrade").ValueKind);

        var onlyEmpty = await admin.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview?team=empty-team");
        Assert.Equal(JsonValueKind.Null, onlyEmpty.GetProperty("healthScore").ValueKind);
        var noProjects = await admin.GetFromJsonAsync<JsonElement>("/api/v1/dashboard/overview?team=nobody");
        Assert.Equal(JsonValueKind.Null, noProjects.GetProperty("healthScore").ValueKind);

        var digest = await scope.ServiceProvider.GetRequiredService<ExecutiveDigestService>().BuildSnapshotAsync(14, default);
        Assert.Equal(94, digest.HealthScore);
    }

    [Fact]
    public async Task Management_IsAdminOnly_TokenRotatesAndRevokes_AndTheAuditTrailNeverHoldsTheToken()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = await AddProjectAsync(db, "badge-app", DateTimeOffset.UtcNow);
        using var anonymous = app.CreateClient();
        using var dev = Client(app, AuthRoles.Dev);
        using var auditor = Client(app, AuthRoles.Auditor);
        using var admin = Client(app, AuthRoles.Admin);
        var path = $"/api/v1/projects/{project.Id}/badges";

        foreach (var client in new[] { dev, auditor })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsync(path, null)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(path + "/rotate", null)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync(path)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/projects/{Guid.NewGuid()}/badges")).StatusCode);

        var disabled = (await admin.GetFromJsonAsync<BadgeSettingsResponse>(path, Json))!;
        Assert.Equal((false, "badge-app", null), (disabled.Enabled, disabled.Slug, disabled.Token));
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync(path + "/rotate", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync(Url("badge-app", "tbg_guess"))).StatusCode);

        var first = await EnableAsync(admin, project.Id);
        Assert.StartsWith("tbg_", first);
        Assert.True(first.Length >= 30);
        Assert.Equal(first, await EnableAsync(admin, project.Id));
        Assert.Equal(first, (await admin.GetFromJsonAsync<BadgeSettingsResponse>(path, Json))!.Token);
        Assert.Equal(HttpStatusCode.OK, (await anonymous.GetAsync(Url("badge-app", first))).StatusCode);

        var rotated = (await Read(await admin.PostAsync(path + "/rotate", null)))!;
        Assert.NotEqual(first, rotated.Token);
        Assert.NotNull(rotated.RotatedAt);
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync(Url("badge-app", first))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await anonymous.GetAsync(Url("badge-app", rotated.Token))).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync(Url("badge-app", rotated.Token))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(path)).StatusCode);
        Assert.False((await admin.GetFromJsonAsync<BadgeSettingsResponse>(path, Json))!.Enabled);

        var audit = await db.AuditLogs.Where(a => a.Action.StartsWith("Badge.")).OrderBy(a => a.Timestamp).ToListAsync();
        Assert.Equal(["Badge.Enabled", "Badge.TokenRotated", "Badge.Disabled"], audit.Select(a => a.Action));
        Assert.All(audit, a => Assert.Equal("admin@badge.test", a.Actor));
        Assert.DoesNotContain(audit, a => a.DetailsJson.Contains(first) || a.DetailsJson.Contains(rotated.Token!));

        // Deleting the project takes its badge settings with it.
        await EnableAsync(admin, project.Id);
        db.ChangeTracker.Clear();
        db.Projects.Remove(await db.Projects.SingleAsync(p => p.Id == project.Id));
        await db.SaveChangesAsync();
        Assert.False(await db.ProjectBadges.AnyAsync());
    }

    private static async Task<BadgeSettingsResponse?> Read(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<BadgeSettingsResponse>(Json);
    }

    [Fact]
    public async Task PublicBadge_ShowsLiveGrade_MatchesTheDashboard_AndHidesEveryFailureBehindOneAnswer()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = await AddProjectAsync(db, "shop-api", DateTimeOffset.UtcNow);
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "lib", Version = "1.0.0" };
        db.Packages.Add(package);
        var critical = AddFinding(db, project, package, "CVE-2026-0001", FindingSeverity.Critical);
        AddFinding(db, project, package, "CVE-2026-0002", FindingSeverity.High);
        AddFinding(db, project, package, "GPL-3.0-only", FindingSeverity.Medium, type: FindingType.License);
        AddFinding(db, project, package, "CVE-2026-0003", FindingSeverity.Critical, FindingStatus.Suppressed);
        AddFinding(db, project, package, "CVE-2026-0004", FindingSeverity.High, FindingStatus.Resolved);
        var quiet = await AddProjectAsync(db, "quiet", DateTimeOffset.UtcNow);
        AddPackage(db, quiet, "quiet-lib", "MIT");
        await db.SaveChangesAsync();
        using var anonymous = app.CreateClient();
        using var admin = Client(app, AuthRoles.Admin);
        using var dev = Client(app, AuthRoles.Dev);
        var token = await EnableAsync(admin, project.Id);
        await EnableAsync(admin, quiet.Id);

        async Task<string> Body(string slug, string? tokenValue, string? badge = null) =>
            await (await anonymous.GetAsync(Url(slug, tokenValue, badge))).Content.ReadAsStringAsync();

        var health = await anonymous.GetAsync(Url("shop-api", token));
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal("image/svg+xml", health.Content.Headers.ContentType!.MediaType);
        Assert.Equal("nosniff", health.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("default-src 'none'; style-src 'unsafe-inline'", health.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("public, max-age=300", health.Headers.CacheControl!.ToString());
        // 100 - 12 (Critical) - 4 (High) - 1 (Medium) - 6 (license). Suppressed and resolved findings are ignored.
        Assert.Contains("C · 77", await health.Content.ReadAsStringAsync());
        Assert.Contains("1 / 1", await Body("shop-api", token, "findings"));
        Assert.Contains("1 violation", await Body("shop-api", token, "licenses"));
        Assert.Contains("A · 100", await Body("quiet", await EnableAsync(admin, quiet.Id)));

        // The badge and the dashboard grade a project identically.
        var overview = (await dev.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", Json))!;
        var listed = overview.AtRiskProjects.Single(p => p.Slug == "shop-api");
        Assert.Equal((77, "C"), (listed.HealthScore, listed.HealthGrade));

        // Every way to be refused looks the same, so a slug cannot be probed.
        var refused = new List<HttpResponseMessage>
        {
            await anonymous.GetAsync(Url("shop-api", "tbg_wrong")), await anonymous.GetAsync(Url("shop-api", null)),
            await anonymous.GetAsync(Url("no-such-project", token)), await anonymous.GetAsync(Url("shop-api", "")),
            await anonymous.GetAsync(Url("shop-api", token + "x"))
        };
        Assert.All(refused, r => Assert.Equal(HttpStatusCode.NotFound, r.StatusCode));
        Assert.All(refused, r => Assert.Equal("no-store", r.Headers.CacheControl!.ToString()));
        Assert.Single((await Task.WhenAll(refused.Select(r => r.Content.ReadAsStringAsync()))).Distinct());
        Assert.Contains("unavailable", await Body("shop-api", "tbg_wrong"));
        Assert.DoesNotContain("shop-api", await Body("shop-api", "tbg_wrong"));
        // A mistyped badge name is only reported to someone who holds the token.
        Assert.Equal(HttpStatusCode.BadRequest, (await anonymous.GetAsync(Url("shop-api", token, "bogus"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync(Url("shop-api", "tbg_wrong", "bogus"))).StatusCode);

        // It is live. Resolving the Critical finding moves the grade on the next request.
        db.ChangeTracker.Clear();
        await db.Findings.Where(f => f.Id == critical.Id).ExecuteUpdateAsync(s => s.SetProperty(f => f.Status, FindingStatus.Resolved));
        Assert.Contains("B · 89", await Body("shop-api", token));
        Assert.Contains("0 / 1", await Body("shop-api", token, "findings"));

        await db.Projects.Where(p => p.Id == project.Id).ExecuteUpdateAsync(s => s.SetProperty(p => p.IsArchived, true));
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync(Url("shop-api", token))).StatusCode);
    }

    [Fact]
    public async Task PublicBadge_NeverGradesAProjectThatIsUnscannedOrStale()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var fresh = await AddProjectAsync(db, "fresh", DateTimeOffset.UtcNow.AddDays(-13));
        var unscanned = await AddProjectAsync(db, "unscanned", null);
        var stale = await AddProjectAsync(db, "stale", DateTimeOffset.UtcNow.AddDays(-15));
        AddPackage(db, fresh, "fresh-lib", "MIT");
        AddPackage(db, stale, "stale-lib", "MIT");
        await db.SaveChangesAsync();
        using var anonymous = app.CreateClient();
        using var admin = Client(app, AuthRoles.Admin);

        async Task<string> Text(Project project, string badge = "health")
        {
            var token = await EnableAsync(admin, project.Id);
            var response = await anonymous.GetAsync(Url(project.Slug, token, badge));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.Content.ReadAsStringAsync();
        }

        Assert.Contains("A · 100", await Text(fresh));
        Assert.DoesNotContain("stale", await Text(fresh));
        Assert.Contains("not scanned", await Text(unscanned));
        Assert.DoesNotContain("A · 100", await Text(unscanned));
        Assert.Contains("not scanned", await Text(unscanned, "licenses"));
        Assert.Contains("A · 100 · stale", await Text(stale));
        Assert.Contains("0 / 0 · stale", await Text(stale, "findings"));
        Assert.Contains("compliant · stale", await Text(stale, "licenses"));
    }
}
