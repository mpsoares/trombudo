using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>
/// P4-08: assessment status and report view, dev/test/excluded package flags and lockfile digests uploaded by the Tromba CLI.
/// A partial, failed, filtered or split assessment holds findings open instead of resolving them, the production/dev/test split
/// is information only, and Active Scanning still checks every package. Runs in its own schema.
/// </summary>
public sealed class AssessmentMetadataIngestionTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "asmt_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;
    private int clock;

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

    private async Task<Harness> StartAsync(Action<IServiceCollection>? services = null)
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
            if (services is not null)
            {
                builder.ConfigureServices(services);
            }
        });
        var apiKey = ApiKeyHasher.Generate();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(), Name = "asmt-test", KeyPrefix = apiKey.Prefix, KeyHash = apiKey.Hash,
                CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Dev);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "dev@asmt.test");
        return new Harness(app, client, apiKey.RawKey);
    }

    // Each upload is a little later than the one before, so "the latest scan" is always the one just sent.
    private DateTimeOffset Next() => DateTimeOffset.UtcNow.AddHours(-2).AddMinutes(++clock);

    private static readonly string Rev = new('a', 40);
    private static readonly string Sha512 = new('a', 128);
    private static readonly string Sha256 = new('c', 64);

    private static ScanPackageInput Pk(string name, bool? dev = null, bool test = false, bool excluded = false,
        string? excludedBy = null, params PackageHashInput[] hashes) =>
        new("npm", name, "1.0.0", License: "MIT", IsDev: dev, IsTestProject: test, Excluded: excluded, ExcludedBy: excludedBy,
            Hashes: hashes.Length == 0 ? null : hashes);

    private static ScanFindingInput Fd(string package, string id, FindingSeverity severity = FindingSeverity.High, bool kev = false) =>
        new("npm", package, "1.0.0", FindingType.Vulnerability, id, severity, IsKev: kev);

    private static AssessmentInput Asmt(string? status = "complete", string? view = "full", string? id = "run-1") =>
        new(id, Rev, status, view is null ? null : new ReportViewInput(view, 10, view == "full" ? 10 : 4));

    private async Task<HttpResponseMessage> TryUploadAsync(Harness h, string slug, string branch, DateTimeOffset at,
        AssessmentInput? assessment, IReadOnlyList<ScanPackageInput> packages, IReadOnlyList<ScanFindingInput>? findings = null)
    {
        var body = new CreateScanRequest(slug, slug, "main", "https://example.test/" + slug, branch,
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, at, packages, findings ?? [], Assessment: assessment, CreateProject: true);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans") { Content = JsonContent.Create(body, options: Json) };
        request.Headers.Add(AuthHeaders.ApiKey, h.ApiKey);
        return await h.Client.SendAsync(request);
    }

    private async Task<CreateScanResponse> UploadAsync(Harness h, string slug, AssessmentInput? assessment,
        IReadOnlyList<ScanPackageInput> packages, IReadOnlyList<ScanFindingInput>? findings = null, string branch = "main")
    {
        var response = await TryUploadAsync(h, slug, branch, Next(), assessment, packages, findings);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!;
    }

    private static async Task<T> Get<T>(Harness h, string url) => (await h.Client.GetFromJsonAsync<T>(url, Json))!;

    private static Task<ProjectDetailResponse> Detail(Harness h, Guid projectId) => Get<ProjectDetailResponse>(h, $"/api/v1/projects/{projectId}");

    private static async Task<List<FindingListItem>> Findings(Harness h, Guid projectId, string query = "") =>
        (await Get<PagedResponse<FindingListItem>>(h, $"/api/v1/projects/{projectId}/findings?pageSize=100{query}")).Items.ToList();

    private static async Task<List<ProjectDependencyItem>> Dependencies(Harness h, Guid projectId, string query = "") =>
        (await Get<PagedResponse<ProjectDependencyItem>>(h, $"/api/v1/projects/{projectId}/dependencies?pageSize=200{query}")).Items.ToList();

    private static string[] Names(IEnumerable<ProjectDependencyItem> items) => items.Select(d => d.Name).Order().ToArray();
    private static string[] Ids(IEnumerable<FindingListItem> items) => items.Select(f => f.ExternalId).Order().ToArray();

    // ------------------------------------------------------------------------------------------------ stored and returned

    [Fact]
    public async Task Metadata_IsStoredOnTheScanAndTheProjectBaseline_AndReturnedByTheApis()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-meta",
            new AssessmentInput("run-123", Rev.ToUpperInvariant(), "Complete", new ReportViewInput("full", 12, 12)),
            [Pk("prod-lib"), Pk("dev-lib", dev: true), Pk("test-lib", test: true)]);

        Assert.NotNull(scan.Assessment);
        Assert.Equal(AssessmentStatus.Complete, scan.Assessment!.Status);
        Assert.Equal("full", scan.Assessment.ReportView);
        Assert.False(scan.Assessment.Incomplete);
        Assert.False(scan.Assessment.InventoryKept);
        Assert.Equal(0, scan.Assessment.UnconfirmedFindings);
        Assert.Equal(new[] { 1, 1, 1, 0 },
            new[] { scan.Summary.ProductionPackages, scan.Summary.DevPackages, scan.Summary.TestPackages, scan.Summary.ExcludedPackages });

        var detail = await Detail(h, scan.ProjectId);
        var assessment = detail.Assessment!;
        Assert.Equal(AssessmentStatus.Complete, assessment.Status);
        Assert.Equal("full", assessment.ReportView);
        Assert.False(assessment.Incomplete);
        Assert.Equal(scan.ScanId, assessment.ScanId);
        Assert.Equal("run-123", assessment.AssessmentId);
        Assert.Equal(Rev, assessment.SourceRevision);
        Assert.Equal((12, 12), (assessment.ReportViewTotal, assessment.ReportViewVisible));
        Assert.Equal((1, 1, 1, 0), (assessment.Dependencies.Production, assessment.Dependencies.Dev, assessment.Dependencies.Test, assessment.Dependencies.Excluded));

        var scans = await Get<PagedResponse<ScanListItem>>(h, $"/api/v1/projects/{scan.ProjectId}/scans");
        var info = scans.Items.Single().Assessment!;
        Assert.Equal("run-123", info.AssessmentId);
        Assert.Equal(Rev, info.SourceRevision);
        Assert.Equal(AssessmentStatus.Complete, info.Status);
        Assert.False(info.Incomplete);

        var listed = (await Get<PagedResponse<ProjectListItem>>(h, "/api/v1/projects")).Items.Single();
        Assert.Equal(AssessmentStatus.Complete, listed.AssessmentStatus);
        Assert.False(listed.AssessmentIncomplete);
        Assert.Equal(0, listed.UnconfirmedFindings);
    }

    [Fact]
    public async Task ABadAssessmentOrDigest_IsA400NamingTheField_AndStoresNothing()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var response = await TryUploadAsync(h, "asmt-bad", "main", Next(),
            new AssessmentInput("run", "not-a-commit", "done", new ReportViewInput("summary", -1, -2)),
            [Pk("ok-lib"), Pk("bad-lib", hashes: [new PackageHashInput("SHA-256", Sha256), new PackageHashInput("SHA-512", Sha256)])]);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("Assessment.Status", body);
        Assert.Contains("Assessment.SourceRevision", body);
        Assert.Contains("Assessment.ReportView.Kind", body);
        Assert.Contains("Assessment.ReportView.Total", body);
        Assert.Contains("Assessment.ReportView.Visible", body);
        Assert.Contains("Packages[1].Hashes[1]", body);
        Assert.DoesNotContain("Packages[1].Hashes[0]", body);
        Assert.Empty((await Get<PagedResponse<ProjectListItem>>(h, "/api/v1/projects")).Items);
    }

    [Fact]
    public async Task AScanWithoutAnAssessment_BehavesAsBefore_AndNeverCountsAsIncomplete()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var first = await UploadAsync(h, "asmt-legacy", null, [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
        Assert.Null(first.Assessment);
        Assert.Null((await Detail(h, first.ProjectId)).Assessment!.Status);

        // An old client sends no assessment, so a missing finding is read as fixed, exactly as before P4-08.
        var second = await UploadAsync(h, "asmt-legacy", null, [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
        Assert.Equal(1, second.Summary.ResolvedFindings);
        Assert.Equal(0, second.Summary.UnconfirmedFindings);
        Assert.Equal(FindingStatus.Resolved, (await Findings(h, first.ProjectId)).Single(f => f.ExternalId == "CVE-B").Status);
        Assert.False((await Detail(h, first.ProjectId)).Assessment!.Incomplete);
    }

    // ------------------------------------------------------------------------------------------------ hold semantics

    [Fact]
    public async Task APartialFailedFilteredOrSplitScan_NeverResolvesAFindingItDidNotList()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var cases = new (string Slug, string? Status, string? View)[]
        {
            ("hold-partial", "partial", "full"),
            ("hold-failed", "failed", null),
            ("hold-filtered", "complete", "filtered"),
            ("hold-split", "complete", "split"),
        };

        foreach (var (slug, status, view) in cases)
        {
            var baseline = await UploadAsync(h, slug, Asmt(), [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
            var projectId = baseline.ProjectId;
            Assert.Equal(0, baseline.Summary.UnconfirmedFindings);

            // The new upload no longer lists CVE-B. A clean upload would resolve it; this one could not look at everything.
            var held = await UploadAsync(h, slug, Asmt(status, view, "run-2"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
            Assert.Equal(0, held.Summary.ResolvedFindings);
            Assert.Equal(1, held.Summary.UnconfirmedFindings);
            Assert.True(held.Assessment!.Incomplete);
            Assert.Equal(1, held.Assessment.UnconfirmedFindings);

            var afterHold = await Findings(h, projectId);
            var b = afterHold.Single(f => f.ExternalId == "CVE-B");
            Assert.Equal(FindingStatus.Open, b.Status);
            Assert.True(b.IsUnconfirmed);
            Assert.False(afterHold.Single(f => f.ExternalId == "CVE-A").IsUnconfirmed);
            Assert.Equal(new[] { "CVE-B" }, Ids(await Findings(h, projectId, "&unconfirmed=true")));

            var detail = await Detail(h, projectId);
            Assert.True(detail.Assessment!.Incomplete);
            Assert.Equal(1, detail.Assessment.UnconfirmedFindings);
            Assert.True((await Get<PagedResponse<ProjectListItem>>(h, "/api/v1/projects")).Items.Single(p => p.Slug == slug).AssessmentIncomplete);

            // A complete scan that still lacks CVE-B is the first one that can say it is fixed.
            var settled = await UploadAsync(h, slug, Asmt(id: "run-3"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
            Assert.Equal(1, settled.Summary.ResolvedFindings);
            Assert.Equal(0, settled.Summary.UnconfirmedFindings);
            var afterSettle = await Findings(h, projectId);
            Assert.Equal(FindingStatus.Resolved, afterSettle.Single(f => f.ExternalId == "CVE-B").Status);
            Assert.All(afterSettle, f => Assert.False(f.IsUnconfirmed));
            Assert.False((await Detail(h, projectId)).Assessment!.Incomplete);
        }
    }

    [Fact]
    public async Task AHeldFinding_IsConfirmedAgainByTheNextScanThatListsIt()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var baseline = await UploadAsync(h, "asmt-reconfirm", Asmt(), [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
        await UploadAsync(h, "asmt-reconfirm", Asmt("partial"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
        Assert.Equal(new[] { "CVE-B" }, Ids(await Findings(h, baseline.ProjectId, "&unconfirmed=true")));

        // Still partial, but this time CVE-B is back in the report: it was seen, so it is confirmed.
        var back = await UploadAsync(h, "asmt-reconfirm", Asmt("partial", id: "run-3"), [Pk("lib-a"), Pk("lib-b")],
            [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
        Assert.Equal(0, back.Summary.UnconfirmedFindings);
        Assert.Empty(await Findings(h, baseline.ProjectId, "&unconfirmed=true"));
    }

    [Fact]
    public async Task AFindingAlreadyResolved_IsNotFlaggedByALaterPartialScan()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var baseline = await UploadAsync(h, "asmt-resolved", Asmt(), [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
        await UploadAsync(h, "asmt-resolved", Asmt(), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
        Assert.Equal(FindingStatus.Resolved, (await Findings(h, baseline.ProjectId)).Single(f => f.ExternalId == "CVE-B").Status);

        var partial = await UploadAsync(h, "asmt-resolved", Asmt("partial"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);

        Assert.Equal(0, partial.Summary.UnconfirmedFindings);
        Assert.All(await Findings(h, baseline.ProjectId), f => Assert.False(f.IsUnconfirmed));
    }

    [Fact]
    public async Task AFailedScan_KeepsThePreviousDependencyList_APartialOneReplacesIt()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var baseline = await UploadAsync(h, "asmt-inventory", Asmt(), [Pk("lib-a"), Pk("lib-b", dev: true)]);
        var projectId = baseline.ProjectId;

        var licenseText = "MIT License\n\nPermission is hereby granted";
        var failed = await UploadAsync(h, "asmt-inventory", Asmt("failed"),
            [new ScanPackageInput("npm", "lib-c", "1.0.0", License: "MIT", LicenseText: licenseText)]);

        Assert.True(failed.Assessment!.InventoryKept);
        Assert.Equal(new[] { "lib-a", "lib-b" }, Names(await Dependencies(h, projectId)));
        // The failed upload's text is not stored either: it describes an inventory the portal did not accept.
        using (var scope = h.App.Services.CreateScope())
        {
            Assert.Equal(0, await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().LicenseTexts.CountAsync());
        }

        var partial = await UploadAsync(h, "asmt-inventory", Asmt("partial"), [Pk("lib-c")]);
        Assert.False(partial.Assessment!.InventoryKept);
        Assert.Equal(new[] { "lib-c" }, Names(await Dependencies(h, projectId)));
    }

    [Fact]
    public async Task AFeatureBranchScan_NeverChangesTheProjectsAssessment()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var main = await UploadAsync(h, "asmt-branch", Asmt(), [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
        var feature = await UploadAsync(h, "asmt-branch", Asmt("failed", id: "feature-run"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")], branch: "feature/x");

        Assert.False(feature.DefaultBranchUpdated);
        var detail = await Detail(h, main.ProjectId);
        Assert.Equal(AssessmentStatus.Complete, detail.Assessment!.Status);
        Assert.Equal(main.ScanId, detail.Assessment.ScanId);
        Assert.Equal("run-1", detail.Assessment.AssessmentId);
        Assert.Equal(new[] { "lib-a", "lib-b" }, Names(await Dependencies(h, main.ProjectId)));
        Assert.All(await Findings(h, main.ProjectId), f => Assert.False(f.IsUnconfirmed));
        Assert.Equal(2, (await Get<PagedResponse<ScanListItem>>(h, $"/api/v1/projects/{main.ProjectId}/scans")).Items.Count);
    }

    // ------------------------------------------------------------------------------------------------ scope and digests

    [Fact]
    public async Task ScopeFlagsAndDigests_AreKeptPerDependency_SoOneProjectCannotRelabelAnothersPackage()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        // Same package version in both projects, so they share one row in the global packages catalog.
        var a = await UploadAsync(h, "asmt-iso-a", Asmt(), [Pk("shared-lib", dev: true, excluded: true, excludedBy: "npm:shared-*",
            hashes: [new PackageHashInput("sha512", Sha512)])]);
        var b = await UploadAsync(h, "asmt-iso-b", Asmt(), [Pk("shared-lib")]);

        var depA = (await Dependencies(h, a.ProjectId)).Single();
        Assert.Equal(DependencyScope.Dev, depA.Scope);
        Assert.True(depA.IsExcluded);
        Assert.Equal("npm:shared-*", depA.ExcludedBy);
        var hash = Assert.Single(depA.Hashes!);
        Assert.Equal(("SHA-512", Sha512), (hash.Algorithm, hash.Content));

        var depB = (await Dependencies(h, b.ProjectId)).Single();
        Assert.Equal(DependencyScope.Production, depB.Scope);
        Assert.False(depB.IsExcluded);
        Assert.Null(depB.ExcludedBy);
        Assert.Empty(depB.Hashes!);
    }

    [Fact]
    public async Task ADuplicatePackageEntry_CanOnlyMakeAPackageLookMoreLikeProduction()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-dupes", Asmt(),
        [
            Pk("mixed", dev: true), Pk("mixed", dev: false),
            Pk("both-dev", dev: true), Pk("both-dev", dev: true),
            Pk("half-excluded", excluded: true, excludedBy: "npm:half-*"), Pk("half-excluded"),
            Pk("tests-only", test: true), Pk("tests-only", test: true),
            Pk("test-and-dev", test: true), Pk("test-and-dev", dev: true),
        ]);

        var deps = (await Dependencies(h, scan.ProjectId)).ToDictionary(d => d.Name);
        Assert.Equal(DependencyScope.Production, deps["mixed"].Scope);
        Assert.Equal(DependencyScope.Dev, deps["both-dev"].Scope);
        Assert.False(deps["half-excluded"].IsExcluded);
        Assert.Equal(DependencyScope.Test, deps["tests-only"].Scope);
        Assert.Equal(DependencyScope.Production, deps["test-and-dev"].Scope);
    }

    [Fact]
    public async Task Dependencies_FilterByScopeAndExcluded_WithUnclassifiedCountedAsProduction()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-deps", Asmt(),
        [
            Pk("unknown-lib"), Pk("prod-lib", dev: false), Pk("dev-lib", dev: true), Pk("test-lib", test: true),
            Pk("skipped-lib", excluded: true, excludedBy: "npm:skipped-*"),
        ]);
        var id = scan.ProjectId;

        Assert.Equal(new[] { "prod-lib", "skipped-lib", "unknown-lib" }, Names(await Dependencies(h, id, "&scope=production")));
        Assert.Equal(new[] { "dev-lib" }, Names(await Dependencies(h, id, "&scope=dev")));
        Assert.Equal(new[] { "test-lib" }, Names(await Dependencies(h, id, "&scope=test")));
        Assert.Equal(new[] { "dev-lib", "test-lib" }, Names(await Dependencies(h, id, "&scope=dev,test")));
        Assert.Equal(5, (await Dependencies(h, id, "&scope=production,dev,test")).Count);
        Assert.Equal(new[] { "skipped-lib" }, Names(await Dependencies(h, id, "&excluded=true")));
        Assert.Equal(4, (await Dependencies(h, id, "&excluded=false")).Count);

        var response = await h.Client.GetAsync($"/api/v1/projects/{id}/dependencies?scope=nonsense");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("scope", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Findings_CarryTheScopeOfTheirPackage_AndFilterByIt_InBothLists()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-find", Asmt(),
            [Pk("prod-lib"), Pk("dev-lib", dev: true), Pk("test-lib", test: true), Pk("skip-lib", excluded: true, excludedBy: "npm:skip-*")],
            [Fd("prod-lib", "CVE-PROD"), Fd("dev-lib", "CVE-DEV"), Fd("test-lib", "CVE-TEST"), Fd("skip-lib", "CVE-SKIP")]);
        var id = scan.ProjectId;

        var all = (await Findings(h, id)).ToDictionary(f => f.ExternalId);
        Assert.Equal(DependencyScope.Production, all["CVE-PROD"].Scope);
        Assert.Equal(DependencyScope.Dev, all["CVE-DEV"].Scope);
        Assert.Equal(DependencyScope.Test, all["CVE-TEST"].Scope);
        Assert.True(all["CVE-SKIP"].IsExcluded);
        Assert.False(all["CVE-PROD"].IsExcluded);

        Assert.Equal(new[] { "CVE-PROD", "CVE-SKIP" }, Ids(await Findings(h, id, "&scope=production")));
        Assert.Equal(new[] { "CVE-DEV" }, Ids(await Findings(h, id, "&scope=dev")));
        Assert.Equal(new[] { "CVE-DEV", "CVE-TEST" }, Ids(await Findings(h, id, "&scope=dev,test")));

        var global = await Get<PagedResponse<GlobalFindingListItem>>(h, "/api/v1/findings?pageSize=100&scope=dev,test");
        Assert.Equal(new[] { "CVE-DEV", "CVE-TEST" }, global.Items.Select(f => f.ExternalId).Order().ToArray());
        Assert.All(global.Items, f => Assert.NotEqual(DependencyScope.Production, f.Scope));
        var skip = (await Get<PagedResponse<GlobalFindingListItem>>(h, "/api/v1/findings?pageSize=100&scope=production")).Items
            .Single(f => f.ExternalId == "CVE-SKIP");
        Assert.True(skip.IsExcluded);

        foreach (var url in new[] { $"/api/v1/projects/{id}/findings?scope=bogus", "/api/v1/findings?scope=production,bogus" })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await h.Client.GetAsync(url)).StatusCode);
        }
    }

    [Fact]
    public async Task AFindingWhosePackageLeftTheDependencyList_StillCountsAsProduction()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-gone", Asmt(), [Pk("dev-lib", dev: true)], [Fd("dev-lib", "CVE-DEV")]);
        Assert.Equal(new[] { "CVE-DEV" }, Ids(await Findings(h, scan.ProjectId, "&scope=dev")));

        // The package disappears from the dependency list but its finding stays open (a partial scan holds it).
        await UploadAsync(h, "asmt-gone", Asmt("partial"), [Pk("other-lib")]);

        var finding = (await Findings(h, scan.ProjectId)).Single(f => f.ExternalId == "CVE-DEV");
        Assert.Equal(FindingStatus.Open, finding.Status);
        Assert.Equal(DependencyScope.Production, finding.Scope);
        Assert.Equal(new[] { "CVE-DEV" }, Ids(await Findings(h, scan.ProjectId, "&scope=production")));
        Assert.Empty(await Findings(h, scan.ProjectId, "&scope=dev"));
    }

    // ------------------------------------------------------------------------------------------------ information only

    [Fact]
    public async Task ScopeFlagsAndAnIncompleteAssessment_NeverChangeScoreSlaOverdueOrKev()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var fifteenDaysAgo = DateTimeOffset.UtcNow.AddDays(-15); // Beyond the Tier 2 critical window.

        ScanFindingInput[] Findings3() =>
        [
            Fd("lib-kev", "CVE-KEV", FindingSeverity.Critical, kev: true),
            Fd("lib-crit", "CVE-CRIT", FindingSeverity.Critical),
            Fd("lib-high", "CVE-HIGH", FindingSeverity.High),
        ];

        async Task<(DashboardOverviewResponse Overview, string[] Overdue, GlobalFindingListItem Kev)> Snapshot()
        {
            var overview = await Get<DashboardOverviewResponse>(h, "/api/v1/dashboard/overview");
            var overdue = (await Get<PagedResponse<GlobalFindingListItem>>(h, "/api/v1/findings?pageSize=100&overdueSlaOnly=true")).Items
                .Select(f => f.ExternalId).Order().ToArray();
            var kev = (await Get<PagedResponse<GlobalFindingListItem>>(h, "/api/v1/findings?pageSize=100")).Items.Single(f => f.ExternalId == "CVE-KEV");
            return (overview, overdue, kev);
        }

        var first = await TryUploadAsync(h, "asmt-info", "main", fifteenDaysAgo, Asmt(),
            [Pk("lib-kev"), Pk("lib-crit"), Pk("lib-high")], Findings3());
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        var before = await Snapshot();
        Assert.True(before.Kev.IsOverdueSla);
        Assert.Equal(1, before.Overview.KevOpenCount);
        // Ten days is past the KEV (48 hours) and critical (7 days) deadlines but not the high (30 days) one.
        Assert.Equal(new[] { "CVE-CRIT", "CVE-KEV" }, before.Overdue);

        // Same findings, but now every package is flagged dev, test or excluded and the assessment is partial.
        await UploadAsync(h, "asmt-info", Asmt("partial", "filtered", "run-2"),
            [Pk("lib-kev", dev: true), Pk("lib-crit", test: true), Pk("lib-high", dev: true, excluded: true, excludedBy: "npm:lib-*")],
            Findings3());
        var after = await Snapshot();

        Assert.Equal(
            (before.Overview.HealthScore, before.Overview.HealthGrade, before.Overview.KevOpenCount, before.Overview.OverdueSlaCount,
                before.Overview.OpenFindings, before.Overview.FixableOpenCount),
            (after.Overview.HealthScore, after.Overview.HealthGrade, after.Overview.KevOpenCount, after.Overview.OverdueSlaCount,
                after.Overview.OpenFindings, after.Overview.FixableOpenCount));
        Assert.Equal(before.Overview.AtRiskProjects.Select(p => (p.HealthScore, p.KevCount, p.OverdueSlaCount)),
            after.Overview.AtRiskProjects.Select(p => (p.HealthScore, p.KevCount, p.OverdueSlaCount)));
        Assert.Equal(before.Overdue, after.Overdue);
        Assert.Equal((before.Kev.Severity, before.Kev.IsKev, before.Kev.SlaDueAt, before.Kev.IsOverdueSla),
            (after.Kev.Severity, after.Kev.IsKev, after.Kev.SlaDueAt, after.Kev.IsOverdueSla));

        // The information did reach the dashboard, though.
        Assert.Equal(1, after.Overview.AssessmentHealth!.IncompleteProjects);
        Assert.Equal(1, after.Overview.AssessmentHealth.FilteredView + after.Overview.AssessmentHealth.Partial);
        var dependencies = after.Overview.Scope!.Dependencies;
        Assert.Equal((0, 2, 1, 1), (dependencies.Production, dependencies.Dev, dependencies.Test, dependencies.Excluded));
        var findings = after.Overview.Scope.OpenFindings;
        Assert.Equal((0, 2, 1, 1), (findings.Production, findings.Dev, findings.Test, findings.Excluded));
    }

    [Fact]
    public async Task TheDashboard_ShowsWhichProjectsAreAssessedIncompletely_WorstFirst()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        await UploadAsync(h, "dash-complete", Asmt(), [Pk("lib-a")]);
        await UploadAsync(h, "dash-legacy", null, [Pk("lib-a")]);
        foreach (var (slug, status, view) in new[] { ("dash-partial", "partial", "full"), ("dash-failed", "failed", null), ("dash-filtered", "complete", "filtered") })
        {
            await UploadAsync(h, slug, Asmt(), [Pk("lib-a"), Pk("lib-b")], [Fd("lib-a", "CVE-A"), Fd("lib-b", "CVE-B")]);
            await UploadAsync(h, slug, Asmt(status, view, "run-2"), [Pk("lib-a")], [Fd("lib-a", "CVE-A")]);
        }

        var health = (await Get<DashboardOverviewResponse>(h, "/api/v1/dashboard/overview")).AssessmentHealth!;

        Assert.Equal((1, 1, 1, 1, 1), (health.Complete, health.Partial, health.Failed, health.FilteredView, health.NotReported));
        Assert.Equal(3, health.IncompleteProjects);
        Assert.Equal(3, health.UnconfirmedFindings);
        Assert.Equal(new[] { "dash-failed", "dash-partial", "dash-filtered" }, health.Incomplete.Select(i => i.ProjectSlug));
        Assert.All(health.Incomplete, i => Assert.Equal(1, i.UnconfirmedFindings));
        Assert.All(health.Incomplete, i => Assert.NotNull(i.AssessedAt));
    }

    // ------------------------------------------------------------------------------------------------ SBOM

    [Fact]
    public async Task TheCycloneDxExport_CarriesScopeDigestsAndTheAssessmentStatus()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-sbom", Asmt("partial", "filtered", "run-sbom"),
        [
            Pk("prod-lib", hashes: [new PackageHashInput("SHA-256", Sha256), new PackageHashInput("sha512", Sha512)]),
            Pk("dev-lib", dev: true),
            Pk("test-lib", test: true, excluded: true, excludedBy: "npm:test-*"),
        ]);

        using var doc = JsonDocument.Parse(await h.Client.GetStringAsync($"/api/v1/reports/sbom/{scan.ProjectId}?format=cyclonedx-json"));
        var components = doc.RootElement.GetProperty("components").EnumerateArray()
            .ToDictionary(c => c.GetProperty("name").GetString()!);

        string Prop(string component, string name) => components[component].GetProperty("properties").EnumerateArray()
            .Single(p => p.GetProperty("name").GetString() == name).GetProperty("value").GetString()!;

        Assert.Equal("required", components["prod-lib"].GetProperty("scope").GetString());
        Assert.Equal("optional", components["dev-lib"].GetProperty("scope").GetString());
        Assert.Equal("optional", components["test-lib"].GetProperty("scope").GetString());
        Assert.Equal("production", Prop("prod-lib", "tromba:dependency-scope"));
        Assert.Equal("dev", Prop("dev-lib", "tromba:dependency-scope"));
        Assert.Equal("test", Prop("test-lib", "tromba:dependency-scope"));
        Assert.Equal("true", Prop("test-lib", "tromba:excluded"));
        Assert.DoesNotContain(components["prod-lib"].GetProperty("properties").EnumerateArray(),
            p => p.GetProperty("name").GetString() == "tromba:excluded");

        var hashes = components["prod-lib"].GetProperty("hashes").EnumerateArray()
            .Select(x => (x.GetProperty("alg").GetString()!, x.GetProperty("content").GetString()!)).ToArray();
        Assert.Equal(new[] { ("SHA-256", Sha256), ("SHA-512", Sha512) }, hashes);
        Assert.False(components["dev-lib"].TryGetProperty("hashes", out var devHashes));

        var metadata = doc.RootElement.GetProperty("metadata").GetProperty("properties").EnumerateArray()
            .ToDictionary(p => p.GetProperty("name").GetString()!, p => p.GetProperty("value").GetString()!);
        Assert.Equal("partial", metadata["tromba:assessment-status"]);
        Assert.Equal("filtered", metadata["tromba:report-view"]);
        Assert.Equal("run-sbom", metadata["tromba:assessment-id"]);
        Assert.Equal(Rev, metadata["tromba:source-revision"]);
        Assert.Equal("true", metadata["tromba:inventory-incomplete"]);
    }

    [Fact]
    public async Task ABomWithoutAnAssessment_SaysNothingAboutOne()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-sbom-legacy", null, [Pk("lib-a")]);

        using var doc = JsonDocument.Parse(await h.Client.GetStringAsync($"/api/v1/reports/sbom/{scan.ProjectId}?format=cyclonedx-json"));
        Assert.False(doc.RootElement.GetProperty("metadata").TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Array
                     && props.EnumerateArray().Any());
        Assert.Equal("required", doc.RootElement.GetProperty("components")[0].GetProperty("scope").GetString());
    }

    // ------------------------------------------------------------------------------------------------ Active Scanning

    private sealed class RecordingFeed : IVulnerabilityFeedClient
    {
        public ConcurrentBag<string> Queried { get; } = [];

        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct)
        {
            var map = new Dictionary<Guid, IReadOnlyList<FeedAdvisory>>();
            foreach (var p in packages)
            {
                Queried.Add(p.Name);
                if (p.Name == "skipped-lib")
                {
                    map[p.PackageId] = [new FeedAdvisory("CVE-2026-7777", FindingSeverity.High, "2.0.0", "CVE-2026-7777")];
                }
            }

            return Task.FromResult(map);
        }

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) => Task.FromResult(new HashSet<string>());

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct) =>
            Task.FromResult(new Dictionary<string, decimal>());
    }

    [Fact]
    public async Task ActiveScanning_StillChecksExcludedAndDevPackages_AndInheritsTheInventorysAssessment()
    {
        var feed = new RecordingFeed();
        var h = await StartAsync(services =>
        {
            services.RemoveAll<IVulnerabilityFeedClient>();
            services.AddSingleton<IVulnerabilityFeedClient>(feed);
        });
        await using var _ = h.App;

        var scan = await UploadAsync(h, "asmt-active", Asmt("partial"),
        [
            Pk("prod-lib"), Pk("dev-lib", dev: true), Pk("test-lib", test: true),
            Pk("skipped-lib", excluded: true, excludedBy: "npm:skipped-*"),
        ], [Fd("prod-lib", "CVE-HELD-A"), Fd("dev-lib", "CVE-HELD-B")]);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scanning/run");
        request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        request.Headers.Add(AuthHeaders.DevUser, "admin@asmt.test");
        var run = await h.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, run.StatusCode);
        var result = (await run.Content.ReadFromJsonAsync<ActiveScanRunResponse>(Json))!;
        Assert.True(result.LockAcquired);

        // "Exclude" is the CLI's own business. The portal's independent re-check still looks at every package.
        Assert.Equal(new[] { "dev-lib", "prod-lib", "skipped-lib", "test-lib" }, feed.Queried.Distinct().Order().ToArray());
        var created = (await Findings(h, scan.ProjectId)).Single(f => f.ExternalId == "CVE-2026-7777");
        Assert.Equal(FindingStatus.Open, created.Status);
        Assert.True(created.IsExcluded);

        var activeScan = (await Get<PagedResponse<ScanListItem>>(h, $"/api/v1/projects/{scan.ProjectId}/scans?source=ActiveScan")).Items.Single();
        Assert.Equal(AssessmentStatus.Partial, activeScan.Assessment!.Status);
        Assert.True(activeScan.Assessment.Incomplete);
        // The excluded package has no dev or test flag, so it is production as well as excluded.
        Assert.Equal(
            (2, 1, 1, 1),
            (activeScan.Summary.ProductionPackages, activeScan.Summary.DevPackages, activeScan.Summary.TestPackages, activeScan.Summary.ExcludedPackages));
        Assert.Equal(4, activeScan.Summary.TotalPackages);

        // Active Scanning creates and updates findings but never resolves or unconfirms any.
        var detail = await Detail(h, scan.ProjectId);
        Assert.Equal(AssessmentStatus.Partial, detail.Assessment!.Status);
        Assert.Equal(scan.ScanId, detail.Assessment.ScanId);
        Assert.Equal(0, detail.Assessment.UnconfirmedFindings);
    }
}
