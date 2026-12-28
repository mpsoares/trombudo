using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>B3-APP: license identification rules, package decisions, the audit queue and the answer the CLI asks for.</summary>
public sealed class PackageApprovalTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "pkgappr_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;
    private WebApplicationFactory<Program> app = null!;
    private HttpClient client = null!;
    private string apiKey = null!;
    private readonly BeforeSecondDecisionRead beforeSecondRead = new();

    /// <summary>Runs once, just before the second query for package decisions after it was set.</summary>
    private sealed class BeforeSecondDecisionRead : DbCommandInterceptor
    {
        private int reads;
        public Func<Task>? Action { get; set; }

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken ct = default)
        {
            if (Action is { } action && command.CommandText.Contains("FROM package_decisions", StringComparison.Ordinal) && ++reads == 2)
            {
                Action = null;
                await action();
            }

            return result;
        }
    }

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
                { SearchPath = schema, Pooling = false }.ConnectionString;
        }

        await SqlAsync($"CREATE SCHEMA {schema}");
        app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.ConfigureServices(services => services.ConfigureDbContext<TrombaDbContext>(o => o.AddInterceptors(beforeSecondRead)));
        });
        client = app.CreateClient();
        apiKey = await AddKeyAsync(null);
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await SqlAsync($"DROP SCHEMA {schema} CASCADE");
    }

    private async Task SqlAsync(string command)
    {
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(command, sql).ExecuteNonQueryAsync();
    }

    private async Task<T> DbAsync<T>(Func<TrombaDbContext, Task<T>> work)
    {
        using var scope = app.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
    }

    private async Task<string> AddKeyAsync(Guid? projectId)
    {
        var key = ApiKeyHasher.Generate();
        await DbAsync(db =>
        {
            db.ApiKeys.Add(new ApiKey { Id = Guid.NewGuid(), Name = "k" + key.Prefix, KeyPrefix = key.Prefix, KeyHash = key.Hash,
                ProjectId = projectId, CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow });
            return db.SaveChangesAsync();
        });
        return key.RawKey;
    }

    private async Task<HttpResponseMessage> Send(HttpMethod method, string url, object? body = null, string role = AuthRoles.Auditor, string? key = null)
    {
        var request = new HttpRequestMessage(method, "/api/v1/" + url);
        if (key is null)
        {
            request.Headers.Add(AuthHeaders.DevRole, role);
            request.Headers.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@approval.test");
        }
        else request.Headers.Add(AuthHeaders.ApiKey, key);
        if (body is not null) request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        return await client.SendAsync(request);
    }

    private async Task<T> Call<T>(HttpMethod method, string url, object? body = null, HttpStatusCode expected = HttpStatusCode.OK, string? key = null, string role = AuthRoles.Auditor)
    {
        var response = await Send(method, url, body, role, key);
        Assert.True(expected == response.StatusCode, $"{url}: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private async Task<Guid> Scan(string slug, ScanFindingInput[]? findings, params (string Eco, string Name, string Version, string? License)[] packages)
    {
        var body = new CreateScanRequest(slug, slug, "main", "https://example.test/" + slug, "main",
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, DateTimeOffset.UtcNow,
            packages.Select(p => new ScanPackageInput(p.Eco, p.Name, p.Version, License: p.License)).ToList(), findings ?? [], CreateProject: true);
        return (await Call<CreateScanResponse>(HttpMethod.Post, "scans", body, HttpStatusCode.Created, apiKey)).ProjectId;
    }

    private Task<LicenseIdentificationRuleResponse> Identify(string pattern, string license, string eco = "nuget") =>
        Call<LicenseIdentificationRuleResponse>(HttpMethod.Post, "license-identification-rules",
            new LicenseIdentificationRuleRequest(eco, pattern, license, LicenseCategory.Proprietary, "Company licence"), HttpStatusCode.Created);

    private Task<LicensePolicyResponse> Policy(string license, LicenseDecision decision) =>
        Call<LicensePolicyResponse>(HttpMethod.Post, "license-policies", new CreateLicensePolicyRequest(license, null, decision, "Policy set for test"), HttpStatusCode.Created);

    private async Task<PackageDecisionResponse> Decide(string pattern, PackageDecisionKind decision, Guid? project = null, string? version = null)
    {
        var request = new PackageDecisionRequest("nuget", pattern, decision, version, project);
        var preview = await Call<PackageDecisionPreview>(HttpMethod.Post, "package-decisions/preview", request);
        return await Call<PackageDecisionResponse>(HttpMethod.Post, "package-decisions", request with { ReviewToken = preview.ReviewToken }, HttpStatusCode.Created);
    }

    private Task<PackageApprovalsResponse> Queue(string query = "") =>
        Call<PackageApprovalsResponse>(HttpMethod.Get, "package-approvals?pageSize=200" + query);

    private async Task<PackagePermissionAnswer> Ask(string name, string version, string? license, string? project = null, string eco = "nuget") =>
        (await Call<PackagePermissionsResponse>(HttpMethod.Post, "policy/packages" + (project is null ? "" : "?project=" + project),
            new PackagePermissionsRequest([new(eco, name, version, license)]), key: apiKey)).Packages.Single();

    private async Task<string?> InventoryLicense(string name, string version) =>
        (await Call<PagedResponse<LicenseInventoryItem>>(HttpMethod.Get, "licenses/inventory?search=" + name)).Items
            .First(i => i.Name == name && i.Version == version).License;

    [Fact]
    public async Task ARule_IdentifiesExistingAndLaterPackages_SurvivesARescan_AndIsUndoneByDeletingIt()
    {
        await Policy("LicenseRef-DevExpress", LicenseDecision.Approved);
        await Scan("shop", null, ("nuget", "DevExpress.Xpo", "26.1.3", "UNKNOWN"), ("nuget", "DevExpress.Data", "26.1.3", null),
            ("nuget", "DevExpress.Oss", "1.0.0", "MIT"), ("nuget", "Other", "1.0.0", "UNKNOWN"));

        var request = new LicenseIdentificationRuleRequest("nuget", "devexpress.*", "LicenseRef-DevExpress", LicenseCategory.Proprietary, "Company licence");
        var preview = await Call<LicenseIdentificationPreview>(HttpMethod.Post, "license-identification-rules/preview", request);
        Assert.Equal((3, 2, 1, 1), (preview.Matched, preview.Identified, preview.Declared, preview.ProjectCount));
        Assert.Equal(LicenseDecision.Approved, preview.LicensePolicy);
        Assert.Equal("UNKNOWN", await InventoryLicense("DevExpress.Xpo", "26.1.3"));

        var rule = await Identify("DevExpress.*", "LicenseRef-DevExpress");
        Assert.Equal(2, rule.PackageCount);
        Assert.Equal("LicenseRef-DevExpress", await InventoryLicense("DevExpress.Xpo", "26.1.3"));
        Assert.Equal("LicenseRef-DevExpress", await InventoryLicense("DevExpress.Data", "26.1.3"));
        Assert.Equal("MIT", await InventoryLicense("DevExpress.Oss", "1.0.0"));

        // A new version in a new project, and a rescan that replaces the first project's dependency rows.
        await Scan("crm", null, ("nuget", "DevExpress.Xpo", "27.1.1", "UNKNOWN"));
        await Scan("shop", null, ("nuget", "DevExpress.Xpo", "26.1.3", "UNKNOWN"), ("nuget", "Other", "1.0.0", "UNKNOWN"));
        Assert.Equal("LicenseRef-DevExpress", await InventoryLicense("DevExpress.Xpo", "27.1.1"));
        Assert.Equal("LicenseRef-DevExpress", await InventoryLicense("DevExpress.Xpo", "26.1.3"));

        // Permitted by the license policy, and still waiting for an audit.
        var item = (await Queue("&search=27.1.1")).Items.Single();
        Assert.True(item.LicenseIdentified);
        Assert.Equal((PackagePermissionDecision.Approved, PackageAuditStatus.Pending), (item.Permission, item.AuditStatus));

        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "license-identification-rules", request)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await Send(HttpMethod.Delete, "license-identification-rules/" + rule.Id)).StatusCode);
        Assert.Equal("UNKNOWN", await InventoryLicense("DevExpress.Xpo", "27.1.1"));
        var actions = await DbAsync(db => db.AuditLogs.Where(a => a.EntityId == rule.Id.ToString()).OrderBy(a => a.Timestamp).Select(a => a.Action).ToListAsync());
        Assert.Equal(["LicenseIdentificationRule.Created", "LicenseIdentificationRule.Deleted"], actions);
    }

    [Fact]
    public async Task EveryLicenseView_ShowsTheIdentifiedLicense()
    {
        var project = await Scan("views", null, ("nuget", "DevExpress.Xpo", "26.1.3", "UNKNOWN"));
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        foreach (var url in new[]
        {
            $"projects/{project}", $"projects/{project}/dependencies?license=devexpress", $"reports/sbom/{project}?format=cyclonedx-json",
            $"reports/third-party-notices/{project}", "dashboard/overview", "licenses/inventory?license=devexpress"
        })
        {
            var response = await Send(HttpMethod.Get, url);
            var text = await response.Content.ReadAsStringAsync();
            Assert.True(response.StatusCode == HttpStatusCode.OK && text.Contains("LicenseRef-DevExpress", StringComparison.Ordinal), $"{url}: {(int)response.StatusCode} " + text[..Math.Min(300, text.Length)]);
        }

        var dependency = (await Call<PagedResponse<ProjectDependencyItem>>(HttpMethod.Get, $"projects/{project}/dependencies")).Items.Single();
        Assert.Equal(("LicenseRef-DevExpress", EffectiveLicense.RuleSource), (dependency.EffectiveLicense, dependency.EffectiveLicenseSource));
        var simulation = await Call<LicensePolicySimulation>(HttpMethod.Post, "license-policies/simulate",
            new { spdxId = "LicenseRef-DevExpress", decision = "Denied", remove = false });
        Assert.Equal(1, simulation.MatchingUses);
    }

    [Fact]
    public async Task TheAnswer_SeparatesPermissionFromAudit()
    {
        await Policy("MIT", LicenseDecision.Approved);
        await Policy("GPL-3.0-only", LicenseDecision.Denied);
        await Scan("gate", null, ("nuget", "Acme.Known", "1.0.0", "MIT"));

        var fresh = await Ask("Brand.New", "1.0.0", "MIT", "gate");
        Assert.Equal((PackagePermissionDecision.Approved, true, PackagePermissionSource.License), (fresh.Decision, fresh.NeedsReview, fresh.DecidedBy));
        Assert.Equal(PackagePermissionDecision.Denied, (await Ask("Brand.New", "1.0.0", "GPL-3.0-only", "gate")).Decision);
        var unknown = await Ask("Brand.New", "1.0.0", null, "gate");
        Assert.Equal((PackagePermissionDecision.Pending, true), (unknown.Decision, unknown.NeedsReview));
        Assert.Equal("MIT", (await Ask("acme.known", "1.0.0", "UNKNOWN", "gate")).EffectiveLicense);
        Assert.False(await DbAsync(db => db.Packages.AnyAsync(p => p.Name == "Brand.New")));

        await Decide("Brand.*", PackageDecisionKind.Denied);
        var denied = await Ask("Brand.New", "1.0.0", "MIT", "gate");
        Assert.Equal((PackagePermissionDecision.Denied, false, PackagePermissionSource.Package), (denied.Decision, denied.NeedsReview, denied.DecidedBy));

        await Identify("DevExpress.*", "GPL-3.0-only");
        var identified = await Ask("DevExpress.New", "9.0.0", "UNKNOWN");
        Assert.Equal((PackagePermissionDecision.Denied, "GPL-3.0-only"), (identified.Decision, identified.EffectiveLicense));
    }

    [Fact]
    public async Task ProjectDecisions_WinOverGlobalOnes_AndAScopedKeySeesOnlyItsProject()
    {
        var one = await Scan("one", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        await Scan("two", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        await Decide("Acme.*", PackageDecisionKind.Denied);
        await Decide("Acme.Grid", PackageDecisionKind.Approved, one);
        Assert.Equal(PackagePermissionDecision.Approved, (await Ask("Acme.Grid", "1.0.0", "MIT", "one")).Decision);
        Assert.Equal(PackagePermissionDecision.Denied, (await Ask("Acme.Grid", "1.0.0", "MIT", "two")).Decision);
        Assert.Equal(PackageAuditStatus.Denied, (await Queue()).Items.Single().AuditStatus);
        Assert.Equal(PackageAuditStatus.Approved, (await Queue("&projectId=" + one)).Items.Single().AuditStatus);

        var scoped = await AddKeyAsync(one);
        var body = new PackagePermissionsRequest([new("nuget", "Acme.Grid", "1.0.0")]);
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Post, "policy/packages?project=one", body, key: scoped)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "policy/packages?project=two", body, key: scoped)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "policy/packages", body, key: scoped)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Post, "policy/packages?project=none", body, key: apiKey)).StatusCode);
    }

    [Fact]
    public async Task AnApproval_CoversLaterVersionsWithTheSameLicense_LeavesVulnerabilitiesAlone_AndKeepsHistory()
    {
        ScanFindingInput[] findings = [new("nuget", "Acme.Grid", "1.0.0", FindingType.Vulnerability, "CVE-2026-1", FindingSeverity.Critical)];
        await Scan("app", findings, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        var first = await Decide("Acme.*", PackageDecisionKind.Approved);
        Assert.Equal(["MIT"], first.LicensesAtReview);
        await Scan("app", findings, ("nuget", "Acme.Grid", "1.0.0", "MIT"), ("nuget", "Acme.Grid", "2.0.0", "MIT"), ("nuget", "Acme.Grid", "3.0.0", "BUSL-1.1"));

        var status = (await Queue()).Items.ToDictionary(i => i.Version, i => i.AuditStatus);
        Assert.Equal(PackageAuditStatus.Approved, status["1.0.0"]);
        Assert.Equal(PackageAuditStatus.Approved, status["2.0.0"]);
        Assert.Equal(PackageAuditStatus.Pending, status["3.0.0"]);
        var finding = await DbAsync(db => db.Findings.SingleAsync());
        Assert.Equal((FindingStatus.Open, FindingSeverity.Critical), (finding.Status, finding.Severity));

        var second = await Decide("acme.*", PackageDecisionKind.Denied);
        Assert.Equal(second.Id, (await Call<GovernancePagedResponse<PackageDecisionResponse>>(HttpMethod.Get, "package-decisions")).Items.Single().Id);
        Assert.Equal(HttpStatusCode.NoContent, (await Send(HttpMethod.Delete, "package-decisions/" + second.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Delete, "package-decisions/" + second.Id)).StatusCode);
        var history = await Call<GovernancePagedResponse<PackageDecisionResponse>>(HttpMethod.Get, "package-decisions?includeHistory=true");
        Assert.Equal(2, history.TotalCount);
        Assert.All(history.Items, d => Assert.NotNull(d.RevokedAt));
        Assert.Equal(3, (await Queue("&status=Pending")).TotalCount);
    }

    [Fact]
    public async Task AScanThatFindsNoLicense_KeepsTheKnownOne_AndItsApproval()
    {
        await Scan("first", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        await Decide("Acme.Grid", PackageDecisionKind.Approved);
        foreach (var missing in new[] { "UNKNOWN", "NOASSERTION", null })
            await Scan("second", null, ("nuget", "Acme.Grid", "1.0.0", missing));

        var item = (await Queue()).Items.Single();
        Assert.Equal(["MIT"], item.Licenses);
        Assert.Equal(PackageAuditStatus.Approved, item.AuditStatus);

        // Another license is news, so it still counts.
        await Scan("second", null, ("nuget", "Acme.Grid", "1.0.0", "GPL-3.0-only"));
        Assert.Equal(PackageAuditStatus.Pending, (await Queue()).Items.Single().AuditStatus);
    }

    [Fact]
    public async Task ARule_BeatsWhatAnotherProjectClaims_ButNotTheRegistry()
    {
        await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Policy("MIT", LicenseDecision.Approved);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        await Scan("honest", null, ("nuget", "DevExpress.Xpo", "1.0.0", "UNKNOWN"));
        await Scan("other", null, ("nuget", "DevExpress.Xpo", "1.0.0", "MIT"));

        Assert.Equal((PackagePermissionDecision.Denied, "LicenseRef-DevExpress"), await Answer("honest"));
        Assert.Equal(["LicenseRef-DevExpress", "MIT"], (await Queue()).Items.Single().Licenses);

        await DbAsync(db => db.Packages.ExecuteUpdateAsync(s => s.SetProperty(p => p.License, "MIT").SetProperty(p => p.LicenseSource, "registry")));
        await Scan("honest", null, ("nuget", "DevExpress.Xpo", "1.0.0", "UNKNOWN"));
        Assert.Equal((PackagePermissionDecision.Approved, "MIT"), await Answer("honest"));
        Assert.Equal(["MIT"], (await Queue()).Items.Single().Licenses);

        async Task<(PackagePermissionDecision, string?)> Answer(string project)
        {
            var answer = await Ask("DevExpress.Xpo", "1.0.0", "UNKNOWN", project);
            return (answer.Decision, answer.EffectiveLicense);
        }
    }

    [Fact]
    public async Task APatternApproval_WarnsAboutDeniedLicenses_AndRefusesOnesThePreviewDidNotShow()
    {
        await Policy("GPL-3.0-only", LicenseDecision.Denied);
        await Scan("pattern", null, ("nuget", "Acme.A", "1.0.0", "MIT"));
        var request = new PackageDecisionRequest("nuget", "Acme.*", PackageDecisionKind.Approved);
        var before = await Call<PackageDecisionPreview>(HttpMethod.Post, "package-decisions/preview", request);
        await Scan("pattern", null, ("nuget", "Acme.A", "1.0.0", "MIT"), ("nuget", "Acme.B", "1.0.0", "GPL-3.0-only"));

        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-decisions", request with { ReviewToken = before.ReviewToken })).StatusCode);
        var after = await Call<PackageDecisionPreview>(HttpMethod.Post, "package-decisions/preview", request);
        Assert.Equal((0, 1), (before.LicenseDenied, after.LicenseDenied));
        await Call<PackageDecisionResponse>(HttpMethod.Post, "package-decisions", request with { ReviewToken = after.ReviewToken }, HttpStatusCode.Created);
        Assert.Equal(2, (await Queue()).Approved);
    }

    [Fact]
    public async Task AnApproval_FromAnOldList_DoesNotOverturnAColleaguesDenial()
    {
        await Scan("race", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        var old = (await Queue()).Items.Single();
        var pattern = new PackageDecisionRequest("nuget", "Acme.Grid", PackageDecisionKind.Approved, "1.0.0");
        var oldPreview = await Call<PackageDecisionPreview>(HttpMethod.Post, "package-decisions/preview", pattern);
        await Decide("Acme.Grid", PackageDecisionKind.Denied, version: "1.0.0");

        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-approvals/review",
            new ReviewPackagesRequest(PackageDecisionKind.Approved, [new(old.PackageId, old.ReviewToken)]))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-decisions", pattern with { ReviewToken = oldPreview.ReviewToken })).StatusCode);
        Assert.Equal(1, (await Queue()).Denied);
    }

    [Fact]
    public async Task AnApproval_DoesNotOverturnADenialCommittedWhileItWasChecking()
    {
        await Scan("slow", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        var row = (await Queue()).Items.Single();
        // Stamped before the approval arrives, and visible only after the approval has read the list.
        beforeSecondRead.Action = () => DbAsync(db =>
        {
            db.PackageDecisions.Add(new PackageDecision { Id = Guid.NewGuid(), Ecosystem = "nuget", NamePattern = "Acme.Grid", VersionPattern = "1.0.0",
                Decision = PackageDecisionKind.Denied, LicensesAtReview = ["MIT"], ReviewedBy = "colleague", ReviewedAt = DateTimeOffset.UtcNow.AddSeconds(-5) });
            return db.SaveChangesAsync();
        });
        var approval = await Send(HttpMethod.Post, "package-approvals/review",
            new ReviewPackagesRequest(PackageDecisionKind.Approved, [new(row.PackageId, row.ReviewToken)]));
        Assert.Null(beforeSecondRead.Action);
        Assert.Equal(HttpStatusCode.Conflict, approval.StatusCode);
        Assert.Equal(1, (await Queue()).Denied);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ApprovingAllVersions_FromAnOldList_DoesNotOverturnADenialHiddenByAnotherOne(bool byFilter)
    {
        await Scan("hidden", null, ("nuget", "Acme.Grid", "1.0.0", "MIT"));
        await Decide("Acme.Grid", PackageDecisionKind.Denied, version: "1.0.0");
        var list = await Queue();
        // The list keeps showing the denial for 1.0.0, so nothing visible changes.
        await Decide("Acme.Grid", PackageDecisionKind.Denied);

        var request = new ReviewPackagesRequest(PackageDecisionKind.Approved, Scope: PackageReviewScope.AllVersions);
        request = byFilter ? request with { Filter = new PackageReviewFilter(), ReviewToken = list.ReviewToken }
            : request with { Packages = [new(list.Items.Single().PackageId, list.Items.Single().ReviewToken)] };
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-approvals/review", request)).StatusCode);
        Assert.Equal(PackagePermissionDecision.Denied, (await Ask("Acme.Grid", "2.0.0", "MIT")).Decision);
    }

    [Fact]
    public async Task ApprovingAllVersions_CoversOnlyTheLicensesOfTheChosenOnes()
    {
        await Scan("versions", null, ("npm", "a", "1.0.0", "MIT"), ("npm", "a", "2.0.0", "GPL-3.0-only"));
        var chosen = (await Queue()).Items.Single(i => i.Version == "1.0.0");
        await Call<ReviewPackagesResponse>(HttpMethod.Post, "package-approvals/review",
            new ReviewPackagesRequest(PackageDecisionKind.Approved, [new(chosen.PackageId, chosen.ReviewToken)], Scope: PackageReviewScope.AllVersions));
        Assert.Equal("2.0.0", (await Queue("&status=Pending")).Items.Single().Version);
    }

    [Fact]
    public async Task BulkReview_WorksByIdAndByFilter_AndRefusesWhatTheReviewerDidNotSee()
    {
        await Scan("bulk", null, ("npm", "a", "1.0.0", "MIT"), ("npm", "a", "2.0.0", "MIT"), ("npm", "b", "1.0.0", "MIT"), ("nuget", "C", "1.0.0", "ISC"));
        var a1 = (await Queue("&search=a")).Items.First(i => i is { Name: "a", Version: "1.0.0" });
        var byId = await Call<ReviewPackagesResponse>(HttpMethod.Post, "package-approvals/review",
            new ReviewPackagesRequest(PackageDecisionKind.Approved, [new(a1.PackageId, a1.ReviewToken)], Notes: "ok", EvidenceRef: "SEC-1"));
        Assert.Equal(new ReviewPackagesResponse(1, 1), byId);
        var reviewed = (await Queue("&status=Approved")).Items.Single();
        Assert.Equal(("1.0.0", "ok", "SEC-1", "auditor@approval.test"),
            (reviewed.Version, reviewed.Decision!.Notes, reviewed.Decision.EvidenceRef, reviewed.Decision.ReviewedBy));

        var filter = new PackageReviewFilter(PackageAuditStatus.Pending, License: "MIT");
        const string filterQuery = "&status=Pending&license=MIT";
        var stale = new ReviewPackagesRequest(PackageDecisionKind.Approved, Filter: filter, ReviewToken: (await Queue(filterQuery)).ReviewToken);
        // The same two packages, but one now has a license that contains MIT and is not MIT.
        await Scan("bulk", null, ("npm", "a", "1.0.0", "MIT"), ("npm", "a", "2.0.0", "MIT"), ("npm", "b", "1.0.0", "MIT AND GPL-3.0-only"), ("nuget", "C", "1.0.0", "ISC"));
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-approvals/review", stale)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "package-approvals/review", new ReviewPackagesRequest(
            PackageDecisionKind.Approved, [new((await Queue("&search=b@")).Items.Single().PackageId, "old")]))).StatusCode);
        Assert.Equal(1, (await Queue()).Approved);
        // Every version of a and of b: two decisions for two packages in the filter.
        Assert.Equal(new ReviewPackagesResponse(2, 2), await Call<ReviewPackagesResponse>(HttpMethod.Post, "package-approvals/review",
            stale with { ReviewToken = (await Queue(filterQuery)).ReviewToken, Scope = PackageReviewScope.AllVersions }));
        var queue = await Queue();
        Assert.Equal((1, 3, 0), (queue.Pending, queue.Approved, queue.Denied));
        Assert.Equal(3, await DbAsync(db => db.AuditLogs.CountAsync(l => l.Action == "PackageDecision.Approved")));
    }

    [Fact]
    public async Task InvalidRequests_AreRefused_AndDevCannotWrite()
    {
        await Scan("bad", null, ("nuget", "Acme", "1.0.0", "MIT"));
        var id = (await Queue()).Items.Single().PackageId;
        (string Url, object Body)[] bad =
        [
            ("package-decisions", new { ecosystem = "nuget", namePattern = "Acme" }),
            ("package-decisions", new { ecosystem = "nuget", namePattern = "Acme", decision = 7 }),
            ("package-decisions", new { ecosystem = "nuget", namePattern = "*", decision = "Denied" }),
            ("package-decisions", new { ecosystem = "nuget", namePattern = "Nothing.Matches", decision = "Approved" }),
            ("package-decisions", new { ecosystem = "nuget", namePattern = "Acme", decision = "Denied", projectId = Guid.NewGuid() }),
            ("package-approvals/review", new { packages = new[] { new { packageId = id, reviewToken = "t" } } }),
            ("package-approvals/review", new { decision = "Approved", packages = new[] { new { packageId = id } } }),
            ("package-decisions", new { ecosystem = "nuget", namePattern = "Acme", decision = "Approved" }),
            ("package-approvals/review", new { decision = "Approved" }),
            ("package-approvals/review", new { decision = "Approved", packages = new[] { new { packageId = Guid.NewGuid(), reviewToken = "t" } } }),
            ("package-approvals/review", new { decision = "Approved", filter = new { license = "MIT" } }),
            ("license-identification-rules", new { ecosystem = "nuget", namePattern = "*", licenseId = "X", category = "Proprietary", reason = "r" }),
            ("license-identification-rules", new { ecosystem = "nuget", namePattern = "A.*", licenseId = "UNKNOWN", category = "Proprietary", reason = "r" }),
            ("license-identification-rules", new { ecosystem = "nuget", namePattern = "A.*", licenseId = "MIT OR ISC", category = "Proprietary", reason = "r" }),
            ("license-identification-rules", new { ecosystem = "nuget", namePattern = "A.*", licenseId = "MIT", reason = "r" }),
            ("license-identification-rules", new { ecosystem = "nuget", namePattern = "A.*", licenseId = "MIT", category = "Permissive" }),
            ("policy/packages", new { }),
            ("policy/packages", new { packages = new[] { new { ecosystem = "nuget", name = "", version = "1" } } }),
        ];
        foreach (var (url, body) in bad)
        {
            var response = await Send(HttpMethod.Post, url, body);
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{url} {JsonSerializer.Serialize(body)}: {(int)response.StatusCode}");
        }

        Assert.Equal((0, 0), await DbAsync(async db => (await db.PackageDecisions.CountAsync(), await db.LicenseIdentificationRules.CountAsync())));
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "package-decisions", new { }, AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "package-approvals/review", new { }, AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "license-identification-rules", new { }, AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Get, "package-approvals", role: AuthRoles.Dev)).StatusCode);
    }

    [Fact]
    public async Task ImportFedProjects_GetFindingsFromIdentifiedLicensesAndPackageDecisions()
    {
        var project = await Scan("imported", null, ("nuget", "DevExpress.Xpo", "1.0.0", "UNKNOWN"), ("nuget", "Acme.Bad", "1.0.0", "MIT"), ("nuget", "Acme.Gpl", "1.0.0", "GPL-3.0-only"));
        await DbAsync(db => db.Scans.ExecuteUpdateAsync(s => s.SetProperty(x => x.Source, ScanSource.SbomImport)));
        await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Policy("GPL-3.0-only", LicenseDecision.Denied);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        await Decide("Acme.Bad", PackageDecisionKind.Denied);
        var approval = await Decide("Acme.Gpl", PackageDecisionKind.Approved);

        Assert.Equal(["LicenseRef-DevExpress", PackagePermission.DeniedPackageExternalId], await EvaluateAsync(project));
        await Send(HttpMethod.Delete, "package-decisions/" + approval.Id);
        Assert.Equal(["GPL-3.0-only", "LicenseRef-DevExpress", PackagePermission.DeniedPackageExternalId], await EvaluateAsync(project));
    }

    /// <summary>A scan as the CLI sends it (with components), or as a client that cannot say what it scanned.</summary>
    private async Task Upload(string slug, bool components, ScanFindingInput[] findings, params (string Name, string? License)[] packages)
    {
        var body = new CreateScanRequest(slug, slug, "main", "https://example.test/" + slug, "main",
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, DateTimeOffset.UtcNow,
            packages.Select(p => new ScanPackageInput("nuget", p.Name, "1.0.0", License: p.License,
                Components: components ? [new ScanPackageComponentInput("src/app.csproj")] : null)).ToList(),
            findings, CreateProject: true, ScanRoot: components ? "" : null,
            Components: components ? [new ScanComponentInput("src/app.csproj", "project", "nuget", "app")] : null);
        await Call<CreateScanResponse>(HttpMethod.Post, "scans", body, HttpStatusCode.Created, apiKey);
    }

    private static ScanFindingInput Denial(string package, string externalId, bool suppressed = false) =>
        new("nuget", package, "1.0.0", FindingType.License, externalId, FindingSeverity.High, IsSuppressed: suppressed);

    private Task<Dictionary<string, FindingStatus>> Statuses() =>
        DbAsync(db => db.Findings.Select(f => new { Key = f.Package.Name + " " + f.ExternalId, f.Status }).ToDictionaryAsync(f => f.Key, f => f.Status));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AScanWithoutTheDenials_KeepsThoseInForce_AndResolvesTheRest(bool components)
    {
        (string, string?)[] packages = [("Acme.Bad", "MIT"), ("Acme.Lifted", "MIT"), ("DevExpress.Xpo", "UNKNOWN"), ("Acme.Gpl", "GPL-3.0-only"), ("Acme.Vulnerable", "MIT")];
        await Upload("shop", components, [], packages);
        await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Policy("GPL-3.0-only", LicenseDecision.Denied);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        await Decide("Acme.Bad", PackageDecisionKind.Denied);
        await Decide("Acme.Lifted", PackageDecisionKind.Denied);
        await Upload("shop", components,
            [Denial("Acme.Bad", PackagePermission.DeniedPackageExternalId), Denial("Acme.Lifted", PackagePermission.DeniedPackageExternalId, suppressed: true), Denial("DevExpress.Xpo", "LicenseRef-DevExpress"),
             Denial("Acme.Gpl", "GPL-3.0-only"), new("nuget", "Acme.Vulnerable", "1.0.0", FindingType.Vulnerability, "CVE-2026-0001", FindingSeverity.High)], packages);

        await Suppress("Acme.Lifted");

        // The CLI could not ask the portal, so it reports only what its own license policy finds.
        await Upload("shop", components, [], packages);

        Assert.Equal(new Dictionary<string, FindingStatus>
        {
            ["Acme.Bad package-denied"] = FindingStatus.Open,
            ["Acme.Lifted package-denied"] = FindingStatus.Suppressed,
            ["DevExpress.Xpo LicenseRef-DevExpress"] = FindingStatus.Open,
            // The CLI sees this license itself, so leaving it out means something.
            ["Acme.Gpl GPL-3.0-only"] = FindingStatus.Resolved,
            ["Acme.Vulnerable CVE-2026-0001"] = FindingStatus.Resolved,
        }, await Statuses());
        Assert.False(await DbAsync(db => db.Findings.AnyAsync(f => f.IsUnconfirmed)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADenialNoLongerInForce_IsResolvedByTheNextScan(bool components)
    {
        (string, string?)[] packages = [("Acme.Revoked", "MIT"), ("Acme.Removed", "MIT"), ("Acme.Allowed", "MIT"), ("DevExpress.Xpo", "UNKNOWN")];
        await Upload("shop", components, [], packages);
        var policy = await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        var revoked = await Decide("Acme.Revoked", PackageDecisionKind.Denied);
        await Decide("Acme.Removed", PackageDecisionKind.Denied);
        await Decide("Acme.Allowed", PackageDecisionKind.Denied);
        await Upload("shop", components,
            [Denial("Acme.Revoked", PackagePermission.DeniedPackageExternalId), Denial("Acme.Removed", PackagePermission.DeniedPackageExternalId), Denial("Acme.Allowed", PackagePermission.DeniedPackageExternalId), Denial("DevExpress.Xpo", "LicenseRef-DevExpress")], packages);
        Assert.All(await Statuses(), f => Assert.Equal(FindingStatus.Open, f.Value));

        await Send(HttpMethod.Delete, "package-decisions/" + revoked.Id);
        await Decide("Acme.Allowed", PackageDecisionKind.Approved, await DbAsync(db => db.Projects.Select(p => p.Id).SingleAsync()));
        await Call<LicensePolicyResponse>(HttpMethod.Put, "license-policies/" + policy.Id, new UpdateLicensePolicyRequest(LicenseDecision.Approved, "Approved for test"));
        await Upload("shop", components, [], packages.Where(p => p.Item1 != "Acme.Removed").ToArray());

        Assert.All(await Statuses(), f => Assert.Equal(FindingStatus.Resolved, f.Value));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APackageDenial_IsNotHiddenByALicenseSuppression_OrAnotherLicenseFinding(bool components)
    {
        (string, string?)[] packages = [("DevExpress.Xpo", "UNKNOWN"), ("DevExpress.Win", "UNKNOWN")];
        await Upload("shop", components, [], packages);
        await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        await Call<SuppressionResponse>(HttpMethod.Post, "suppressions", new CreateSuppressionRequest(null, SuppressionTargetType.License, "LicenseRef-DevExpress",
            SuppressionReasonType.Temporary, "Contract is being renewed", DateTimeOffset.UtcNow.AddDays(10)), HttpStatusCode.Created, role: AuthRoles.Admin);
        await Upload("shop", components, [Denial("DevExpress.Xpo", "LicenseRef-DevExpress", suppressed: true), Denial("DevExpress.Win", "LicenseRef-DevExpress", suppressed: true)], packages);
        await Decide("DevExpress.*", PackageDecisionKind.Denied);

        await Upload("shop", components, [Denial("DevExpress.Win", "LicenseRef-Other", suppressed: true)], packages);

        var statuses = await Statuses();
        Assert.Equal((FindingStatus.Open, FindingStatus.Open), (statuses["DevExpress.Xpo LicenseRef-DevExpress"], statuses["DevExpress.Win LicenseRef-DevExpress"]));
    }

    private Task<SuppressionResponse> Suppress(string package) =>
        Call<SuppressionResponse>(HttpMethod.Post, "suppressions", new CreateSuppressionRequest(null, SuppressionTargetType.Package, "nuget:" + package,
            SuppressionReasonType.Temporary, "Accepted until the replacement ships", DateTimeOffset.UtcNow.AddDays(10)), HttpStatusCode.Created, role: AuthRoles.Admin);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AScanWithoutTheDenials_KeepsALicenseOnlyTheRegistryKnows_AndReopensAfterASuppressionExpires(bool components)
    {
        (string, string?)[] packages = [("Acme.Registry", "UNKNOWN"), ("Acme.Lifted", "MIT")];
        await Upload("shop", components, [], packages);
        await DbAsync(db => db.Packages.Where(p => p.Name == "Acme.Registry").ExecuteUpdateAsync(p => p
            .SetProperty(x => x.License, "GPL-3.0-only").SetProperty(x => x.LicenseSource, EffectiveLicense.RegistrySource)));
        await Policy("GPL-3.0-only", LicenseDecision.Denied);
        await Decide("Acme.Lifted", PackageDecisionKind.Denied);
        await Suppress("Acme.Lifted");
        await Upload("shop", components,
            [Denial("Acme.Registry", "GPL-3.0-only"), Denial("Acme.Lifted", PackagePermission.DeniedPackageExternalId, suppressed: true)], packages);
        await DbAsync(db => db.Suppressions.ExecuteUpdateAsync(r => r.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));

        await Upload("shop", components, [], packages);

        Assert.All(await Statuses(), f => Assert.Equal(FindingStatus.Open, f.Value));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADenialWhoseReasonChanged_StaysOpenUntilAScanReportsTheNewReason(bool components)
    {
        (string, string?)[] packages = [("DevExpress.Xpo", "UNKNOWN"), ("DevExpress.Win", "UNKNOWN")];
        await Upload("shop", components, [], packages);
        await Policy("LicenseRef-DevExpress", LicenseDecision.Denied);
        await Identify("DevExpress.*", "LicenseRef-DevExpress");
        var revoked = await Decide("DevExpress.Win", PackageDecisionKind.Denied);
        await Upload("shop", components, [Denial("DevExpress.Xpo", "LicenseRef-DevExpress"), Denial("DevExpress.Win", PackagePermission.DeniedPackageExternalId)], packages);
        await Decide("DevExpress.Xpo", PackageDecisionKind.Denied);
        await Send(HttpMethod.Delete, "package-decisions/" + revoked.Id);

        await Upload("shop", components, [], packages);
        Assert.All(await Statuses(), f => Assert.Equal(FindingStatus.Open, f.Value));

        await Upload("shop", components, [Denial("DevExpress.Xpo", PackagePermission.DeniedPackageExternalId), Denial("DevExpress.Win", "LicenseRef-DevExpress")], packages);
        Assert.Equal(new Dictionary<string, FindingStatus>
        {
            ["DevExpress.Xpo LicenseRef-DevExpress"] = FindingStatus.Resolved,
            ["DevExpress.Win package-denied"] = FindingStatus.Resolved,
            ["DevExpress.Xpo package-denied"] = FindingStatus.Open,
            ["DevExpress.Win LicenseRef-DevExpress"] = FindingStatus.Open,
        }, await Statuses());
    }

    private async Task<List<string>> EvaluateAsync(Guid project)
    {
        using var scope = app.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<LicenseEvaluationCoordinator>().RunOnceAsync(CancellationToken.None, null, "Manual");
        return (await DbAsync(db => db.Findings.Where(f => f.ProjectId == project && f.Status == FindingStatus.Open).Select(f => f.ExternalId).ToListAsync()))
            .Order(StringComparer.Ordinal).ToList();
    }
}
