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
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed partial class FindingReachabilityTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "reach_" + Guid.NewGuid().ToString("N");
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

    private sealed record Harness(WebApplicationFactory<Program> App, HttpClient Client, string ApiKey);

    private async Task<Harness> StartAsync()
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        var apiKey = ApiKeyHasher.Generate();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(), Name = "reach-test", KeyPrefix = apiKey.Prefix, KeyHash = apiKey.Hash,
                CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Dev);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "dev@reach.test");
        return new Harness(app, client, apiKey.RawKey);
    }

    private static ScanFindingInput Finding(string id, FindingSeverity severity, ReachabilityInput? reachability, bool kev = false) =>
        new("npm", "lib-" + id.ToLowerInvariant(), "1.0.0", FindingType.Vulnerability, id, severity, IsKev: kev, Reachability: reachability);

    private static async Task<HttpResponseMessage> TryUploadAsync(Harness h, string slug, string branch, DateTimeOffset at,
        params ScanFindingInput[] findings)
    {
        var body = new CreateScanRequest(slug, "Reach app", "main", "https://example.test/reach", branch,
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, at,
            findings.Select(f => new ScanPackageInput(f.Ecosystem, f.PackageName, f.PackageVersion)).Distinct().ToList(), findings, CreateProject: true);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans") { Content = JsonContent.Create(body, options: Json) };
        request.Headers.Add(AuthHeaders.ApiKey, h.ApiKey);
        return await h.Client.SendAsync(request);
    }

    private static async Task<CreateScanResponse> UploadScanAsync(Harness h, string slug, string branch, DateTimeOffset at, params ScanFindingInput[] findings)
    {
        var response = await TryUploadAsync(h, slug, branch, at, findings);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
    }

    private static async Task<Guid> UploadAsync(Harness h, string slug, string branch, DateTimeOffset at, params ScanFindingInput[] findings) =>
        (await UploadScanAsync(h, slug, branch, at, findings)).ProjectId;

    private static async Task<PagedResponse<FindingListItem>> ProjectFindings(Harness h, Guid projectId, string? reachability = null) =>
        (await h.Client.GetFromJsonAsync<PagedResponse<FindingListItem>>(
            $"/api/v1/projects/{projectId}/findings?pageSize=100" + (reachability is null ? "" : $"&reachability={reachability}"), Json))!;

    private static async Task<PagedResponse<GlobalFindingListItem>> GlobalFindings(Harness h, string? reachability = null, string extra = "") =>
        (await h.Client.GetFromJsonAsync<PagedResponse<GlobalFindingListItem>>(
            "/api/v1/findings?pageSize=100" + (reachability is null ? "" : $"&reachability={reachability}") + extra, Json))!;

    private static string[] Ids(PagedResponse<FindingListItem> page) => page.Items.Select(f => f.ExternalId).Order().ToArray();
    private static string[] Ids(PagedResponse<GlobalFindingListItem> page) => page.Items.Select(f => f.ExternalId).Order().ToArray();

    private const string PolicyUrl = "/api/v1/sla-policies";

    private static Task<HttpResponseMessage> Save(HttpClient client, SlaPolicyView view, params SlaRuleEdit[] edits) =>
        client.PutAsJsonAsync(PolicyUrl, new UpdateSlaPolicy(view.ProjectId, view.Tier, view.Revision, edits), Json);

    [Fact]
    public async Task TierRules_MatchSeed_ProtectKev_AndRejectStaleOrUnauthorizedChanges()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        foreach (var group in SlaPolicy.InitialRules().GroupBy(r => r.Tier))
        {
            var view = await client.GetFromJsonAsync<SlaPolicyView>($"{PolicyUrl}?tier={group.Key}", Json);
            Assert.Equal(group, view!.Rules.Select(r => r.Local));
        }

        var tier = (await client.GetFromJsonAsync<SlaPolicyView>($"{PolicyUrl}?tier=Tier2", Json))!;
        var edit = new SlaRuleEdit(SlaCondition.Kev, false, 36, 75, UnreachableBehavior.Default);
        Assert.Equal(HttpStatusCode.Forbidden, (await Save(client, tier, edit)).StatusCode);
        client.DefaultRequestHeaders.Remove(AuthHeaders.DevRole);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
        Assert.Equal(HttpStatusCode.BadRequest, (await Save(client, tier, edit with { RemediationHours = null })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Save(client, tier, edit with { Unreachable = UnreachableBehavior.Exclude })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Save(client, tier, edit, edit)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync($"{PolicyUrl}?tier=Tier2&projectId={Guid.NewGuid()}")).StatusCode);
        var saved = await Save(client, tier, edit);
        saved.EnsureSuccessStatusCode();
        var updated = (await saved.Content.ReadFromJsonAsync<SlaPolicyView>(Json))!;
        Assert.Equal(36, updated.Rules.Single(r => r.Condition == SlaCondition.Kev).Local!.RemediationHours);
        Assert.Equal(HttpStatusCode.Conflict, (await Save(client, tier, edit)).StatusCode);

        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var audit = await db.AuditLogs.SingleAsync(a => a.Action == "SlaPolicy.Updated");
        Assert.Contains("dev@reach.test", audit.Actor);
        Assert.Contains("remediationHours", audit.DetailsJson);
    }

    [Fact]
    public async Task RemovingATierOverride_InheritsTheOrganizationWindow()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        client.DefaultRequestHeaders.Remove(AuthHeaders.DevRole);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        var tierUrl = $"{PolicyUrl}?tier=Tier2";
        var tier = (await client.GetFromJsonAsync<SlaPolicyView>(tierUrl, Json))!;
        var edit = new SlaRuleEdit(SlaCondition.Kev, false, 24, 80, UnreachableBehavior.Default);
        var inherit = edit with { Inherit = true };
        var org = (await client.GetFromJsonAsync<SlaPolicyView>(PolicyUrl, Json))!;
        Assert.Equal(HttpStatusCode.BadRequest, (await Save(client, org, inherit)).StatusCode);
        Assert.Equal(new int?[] { 48, 168, 720, 2160, null }, org.Rules.Select(r => r.Local!.RemediationHours));
        Assert.Equal(48, tier.Rules.Single(r => r.Condition == SlaCondition.Kev).Inherited!.RemediationHours);
        (await Save(client, org, edit)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await Save(client, tier, inherit)).StatusCode);
        tier = (await client.GetFromJsonAsync<SlaPolicyView>(tierUrl, Json))!;
        var saved = await Save(client, tier, inherit);
        saved.EnsureSuccessStatusCode();
        var updated = (await saved.Content.ReadFromJsonAsync<SlaPolicyView>(Json))!;
        var kev = updated.Rules.Single(r => r.Condition == SlaCondition.Kev);
        Assert.Null(kev.Local);
        Assert.Equal(24, kev.Inherited!.RemediationHours);
        var id = await UploadAsync(h, "org", "main", DateTimeOffset.UtcNow.AddHours(-25),
            Finding("CVE-K", FindingSeverity.Medium, new ReachabilityInput("unreachable"), kev: true));
        Assert.True((await GlobalFindings(h)).Items.Single(f => f.ProjectId == id).IsOverdueSla);
    }

    [Fact]
    public async Task ProjectOverride_ChangesOnlyUnreachableNonKev_AndRestoresInheritedDeadline()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var id = await UploadAsync(h, "policy", "main", DateTimeOffset.UtcNow.AddDays(-50),
            Finding("CVE-H", FindingSeverity.High, new ReachabilityInput("unreachable")),
            Finding("CVE-K", FindingSeverity.High, new ReachabilityInput("unreachable"), kev: true),
            Finding("CVE-R", FindingSeverity.High, new ReachabilityInput("reachable")));
        async Task<SlaPolicyView> View() =>
            (await client.GetFromJsonAsync<SlaPolicyView>($"{PolicyUrl}?projectId={id}", Json))!;
        async Task Check(params string[] expected)
        {
            Assert.Equal(expected, Ids(await GlobalFindings(h, extra: "&overdueSlaOnly=true")));
            var overview = await client.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", Json);
            Assert.Equal(expected.Length, overview!.OverdueSlaCount);
        }
        await Check("CVE-H", "CVE-K", "CVE-R");
        client.DefaultRequestHeaders.Remove(AuthHeaders.DevRole);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        var edit = new SlaRuleEdit(SlaCondition.High, false, 1080, 80, UnreachableBehavior.Extend, 1440);
        var initial = await View();
        Assert.Equal(HttpStatusCode.BadRequest, (await Save(client, initial, edit with { UnreachableHours = 1080 })).StatusCode);
        (await Save(client, initial, edit)).EnsureSuccessStatusCode();
        await Check("CVE-K", "CVE-R");
        var high = (await ProjectFindings(h, id)).Items.Single(f => f.ExternalId == "CVE-H");
        Assert.Equal(high.FirstSeenAt.AddHours(1440), high.SlaDueAt);
        Assert.Equal(SlaStatus.AtRisk, high.Sla!.Status);
        (await Save(client, await View(), edit with { Unreachable = UnreachableBehavior.Exclude, UnreachableHours = null })).EnsureSuccessStatusCode();
        Assert.Null((await ProjectFindings(h, id)).Items.Single(f => f.ExternalId == "CVE-H").SlaDueAt);
        await Check("CVE-K", "CVE-R");
        (await Save(client, await View(), edit with { Inherit = true })).EnsureSuccessStatusCode();
        await Check("CVE-H", "CVE-K", "CVE-R");
    }

    [Fact]
    public async Task Verdicts_AreStoredReturnedInBothLists_AndFilterable()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var scan = await UploadScanAsync(h, "reach-app", "main", DateTimeOffset.UtcNow.AddMinutes(-5),
            Finding("CVE-A", FindingSeverity.Critical, new ReachabilityInput("reachable", "symbol", ["Vuln.Do"], ["Program.Main -> Foo.Run -> Vuln.Do"], "called")),
            Finding("CVE-B", FindingSeverity.High, new ReachabilityInput("package-reachable", "package", null, ["imported at src/a.ts:3"])),
            Finding("CVE-C", FindingSeverity.Medium, new ReachabilityInput("unreachable", "symbol", ["Vuln.Other"], ["none of 1 vulnerable symbol(s) is reached"])),
            Finding("CVE-D", FindingSeverity.Low, null),
            Finding("CVE-E", FindingSeverity.Critical, new ReachabilityInput("unreachable"), kev: true),
            Finding("CVE-F", FindingSeverity.Low, new ReachabilityInput("unknown")));
        var projectId = scan.ProjectId;

        // The scan diff lists newly introduced findings. It must carry the real verdict, not a blanket "not analysed".
        var diff = (await h.Client.GetFromJsonAsync<ScanDiffResponse>($"/api/v1/projects/{projectId}/scans/{scan.ScanId}/diff", Json))!;
        Assert.Equal(6, diff.IntroducedFindings.Count);
        Assert.Equal(ReachabilityStatus.Reachable, diff.IntroducedFindings.Single(f => f.ExternalId == "CVE-A").Reachability!.Status);
        Assert.Equal(["Program.Main -> Foo.Run -> Vuln.Do"], diff.IntroducedFindings.Single(f => f.ExternalId == "CVE-A").Reachability!.Evidence);
        Assert.Equal(ReachabilityStatus.Unreachable, diff.IntroducedFindings.Single(f => f.ExternalId == "CVE-E").Reachability!.Status);
        Assert.Null(diff.IntroducedFindings.Single(f => f.ExternalId == "CVE-D").Reachability);

        var all = await ProjectFindings(h, projectId);
        var a = all.Items.Single(f => f.ExternalId == "CVE-A").Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, ReachabilityLevel.Symbol, "called"), (a.Status, a.Level, a.Reason));
        Assert.Equal(["Vuln.Do"], a.Symbols);
        Assert.Equal(["Program.Main -> Foo.Run -> Vuln.Do"], a.Evidence);
        var b = all.Items.Single(f => f.ExternalId == "CVE-B").Reachability!;
        Assert.Equal((ReachabilityStatus.PackageReachable, ReachabilityLevel.Package, 0, 1), (b.Status, b.Level, b.Symbols.Count, b.Evidence.Count));
        Assert.Equal(ReachabilityStatus.Unknown, all.Items.Single(f => f.ExternalId == "CVE-F").Reachability!.Status);
        // Never analysed is null, which is not the same thing as Unknown.
        Assert.Null(all.Items.Single(f => f.ExternalId == "CVE-D").Reachability);

        Assert.Equal(["CVE-A"], Ids(await ProjectFindings(h, projectId, "reachable")));
        Assert.Equal(["CVE-A", "CVE-B"], Ids(await ProjectFindings(h, projectId, "reachable,package-reachable")));
        Assert.Equal(["CVE-C", "CVE-E"], Ids(await ProjectFindings(h, projectId, "Unreachable")));
        Assert.Equal(["CVE-D"], Ids(await ProjectFindings(h, projectId, "not-analysed")));
        Assert.Equal(["CVE-D", "CVE-F"], Ids(await ProjectFindings(h, projectId, "unknown,not-analysed")));
        // "Hide unreachable" is every value except unreachable.
        Assert.Equal(["CVE-A", "CVE-B", "CVE-D", "CVE-F"], Ids(await ProjectFindings(h, projectId, "reachable,package-reachable,unknown,not-analysed")));
        Assert.Equal(6, (await ProjectFindings(h, projectId, "")).TotalCount);

        var global = await GlobalFindings(h);
        Assert.Equal(ReachabilityStatus.Reachable, global.Items.Single(f => f.ExternalId == "CVE-A").Reachability!.Status);
        Assert.Null(global.Items.Single(f => f.ExternalId == "CVE-D").Reachability);
        Assert.Equal(["CVE-A", "CVE-B"], Ids(await GlobalFindings(h, "reachable,package-reachable")));
        Assert.Equal(["CVE-D"], Ids(await GlobalFindings(h, "not-analysed")));
        Assert.Equal(["CVE-C", "CVE-E"], Ids(await GlobalFindings(h, "unreachable")));
        // Filters combine with the existing ones.
        Assert.Equal(["CVE-E"], Ids(await GlobalFindings(h, "unreachable", "&isKev=true")));

        foreach (var url in new[] { $"/api/v1/projects/{projectId}/findings?reachability=bogus", "/api/v1/findings?reachability=reachable,bogus" })
        {
            var response = await h.Client.GetAsync(url);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("reachability", await response.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task EachDefaultBranchScanReplacesTheVerdict_AScanWithoutOneClearsIt_AndOtherBranchesLeaveItAlone()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var projectId = await UploadAsync(h, "reach-app", "main", DateTimeOffset.UtcNow.AddMinutes(-30),
            Finding("CVE-A", FindingSeverity.High, new ReachabilityInput("unreachable", "symbol", null, ["old evidence"])));
        Assert.Equal(ReachabilityStatus.Unreachable, (await ProjectFindings(h, projectId)).Items.Single().Reachability!.Status);

        // The code changed and the same advisory is now reached.
        await UploadAsync(h, "reach-app", "main", DateTimeOffset.UtcNow.AddMinutes(-20),
            Finding("CVE-A", FindingSeverity.High, new ReachabilityInput("reachable", "symbol", null, ["new evidence"])));
        var updated = (await ProjectFindings(h, projectId)).Items.Single().Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, "new evidence"), (updated.Status, updated.Evidence.Single()));

        // A feature branch never changes what the default branch shows.
        await UploadAsync(h, "reach-app", "feature/x", DateTimeOffset.UtcNow.AddMinutes(-10),
            Finding("CVE-A", FindingSeverity.High, new ReachabilityInput("unreachable")));
        Assert.Equal(ReachabilityStatus.Reachable, (await ProjectFindings(h, projectId)).Items.Single().Reachability!.Status);

        // A scan that did not run reachability must not leave the old verdict showing as if it were current.
        await UploadAsync(h, "reach-app", "main", DateTimeOffset.UtcNow.AddMinutes(-5), Finding("CVE-A", FindingSeverity.High, null));
        var cleared = (await ProjectFindings(h, projectId)).Items.Single();
        Assert.Null(cleared.Reachability);
        Assert.Equal(["CVE-A"], Ids(await ProjectFindings(h, projectId, "not-analysed")));
    }

    [Fact]
    public async Task BadStatusOrLevelIsRejected_FreeTextIsBounded_AndDuplicatesNeverLookSafer()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var now = DateTimeOffset.UtcNow.AddMinutes(-5);

        var bad = await TryUploadAsync(h, "reach-app", "main", now,
            Finding("CVE-A", FindingSeverity.High, new ReachabilityInput("maybe")),
            Finding("CVE-B", FindingSeverity.High, new ReachabilityInput("reachable", "deep")));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var errors = JsonDocument.Parse(await bad.Content.ReadAsStringAsync()).RootElement.GetProperty("errors");
        Assert.True(errors.TryGetProperty("Findings[0].Reachability.Status", out _));
        Assert.True(errors.TryGetProperty("Findings[1].Reachability.Level", out _));
        await using (var scope = h.App.Services.CreateAsyncScope())
            Assert.False(await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Scans.AnyAsync());

        var longText = Enumerable.Range(0, 40).Select(i => $"{i}:" + new string('x', 3000)).ToList();
        var duplicate = Finding("CVE-C", FindingSeverity.High, new ReachabilityInput("unreachable", "symbol", ["S1"], ["first"]));
        var projectId = await UploadAsync(h, "reach-app", "main", now,
            Finding("CVE-A", FindingSeverity.High, new ReachabilityInput("reachable", "symbol", Enumerable.Range(0, 80).Select(i => "Sym" + i).ToList(), longText, new string('r', 2000))),
            duplicate,
            duplicate with { Reachability = new ReachabilityInput("reachable", "package", ["S2"], ["second"]) },
            Finding("CVE-D", FindingSeverity.High, new ReachabilityInput("unreachable")),
            Finding("CVE-D", FindingSeverity.High, null));

        var items = (await ProjectFindings(h, projectId)).Items;
        var long_ = items.Single(f => f.ExternalId == "CVE-A").Reachability!;
        Assert.Equal(10, long_.Evidence.Count);
        Assert.All(long_.Evidence, e => Assert.True(e.Length <= 500));
        Assert.Equal(25, long_.Symbols.Count);
        Assert.Equal(500, long_.Reason!.Length);

        var merged = items.Single(f => f.ExternalId == "CVE-C").Reachability!;
        Assert.Equal((ReachabilityStatus.Reachable, ReachabilityLevel.Package), (merged.Status, merged.Level));
        Assert.Equal(["S1", "S2"], merged.Symbols);
        Assert.Equal(["first", "second"], merged.Evidence);
        // One side was never analysed, so the finding is Unknown rather than Unreachable.
        Assert.Equal(ReachabilityStatus.Unknown, items.Single(f => f.ExternalId == "CVE-D").Reachability!.Status);
    }

    [Fact]
    public async Task Reachability_ByDefaultDoesNotChangeSeverityScoreSlaOrAlerts_SoAKevThatIsUnreachableStillCountsEverywhere()
    {
        var h = await StartAsync();
        await using var app = h.App;
        using var client = h.Client;
        var fifteenDaysAgo = DateTimeOffset.UtcNow.AddDays(-15); // Beyond the Tier 2 critical window.

        ScanFindingInput[] Findings(Func<ReachabilityInput?> verdict) =>
        [
            Finding("CVE-KEV", FindingSeverity.Critical, verdict(), kev: true),
            Finding("CVE-CRIT", FindingSeverity.Critical, verdict()),
            Finding("CVE-HIGH", FindingSeverity.High, verdict())
        ];

        async Task<(DashboardOverviewResponse Overview, PagedResponse<GlobalFindingListItem> Overdue, GlobalFindingListItem Kev)> Snapshot()
        {
            var overview = (await h.Client.GetFromJsonAsync<DashboardOverviewResponse>("/api/v1/dashboard/overview", Json))!;
            var overdue = await GlobalFindings(h, null, "&overdueSlaOnly=true");
            var kev = (await GlobalFindings(h)).Items.Single(f => f.ExternalId == "CVE-KEV");
            return (overview, overdue, kev);
        }

        await UploadAsync(h, "reach-app", "main", fifteenDaysAgo, Findings(() => null));
        var before = await Snapshot();
        Assert.True(before.Kev.IsOverdueSla);
        Assert.True(before.Overview.KevOpenCount == 1 && before.Overview.OverdueSlaCount >= 1);

        // The same findings, every one now judged unreachable.
        await UploadAsync(h, "reach-app", "main", DateTimeOffset.UtcNow.AddMinutes(-1),
            Findings(() => new ReachabilityInput("unreachable", "symbol", null, ["no call path from first-party code"])));
        var after = await Snapshot();

        Assert.All((await GlobalFindings(h)).Items, f => Assert.Equal(ReachabilityStatus.Unreachable, f.Reachability!.Status));
        Assert.Equal((before.Overview.HealthScore, before.Overview.HealthGrade, before.Overview.KevOpenCount, before.Overview.OverdueSlaCount, before.Overview.OpenFindings, before.Overview.FixableOpenCount),
            (after.Overview.HealthScore, after.Overview.HealthGrade, after.Overview.KevOpenCount, after.Overview.OverdueSlaCount, after.Overview.OpenFindings, after.Overview.FixableOpenCount));
        Assert.Equal(before.Overview.AtRiskProjects.Select(p => (p.HealthScore, p.KevCount, p.OverdueSlaCount)),
            after.Overview.AtRiskProjects.Select(p => (p.HealthScore, p.KevCount, p.OverdueSlaCount)));
        Assert.Equal(Ids(before.Overdue), Ids(after.Overdue));
        Assert.Contains("CVE-KEV", Ids(after.Overdue));
        Assert.Equal((before.Kev.Severity, before.Kev.IsKev, before.Kev.SlaDueAt, before.Kev.IsOverdueSla),
            (after.Kev.Severity, after.Kev.IsKev, after.Kev.SlaDueAt, after.Kev.IsOverdueSla));
    }
}
