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
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>GOV-05: only an approved, unexpired portal suppression hides a finding, whatever the uploaded scan claims.</summary>
public sealed class SuppressionApprovalTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Cve = "CVE-2026-5001";
    private const string Ghsa = "GHSA-aaaa-bbbb-cccc";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "supappr_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private readonly DateTimeOffset expiry = DateTimeOffset.UtcNow.AddDays(30);
    private string connection = null!;
    private WebApplicationFactory<Program> app = null!;
    private HttpClient client = null!;
    private string apiKey = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            connection = new NpgsqlConnectionStringBuilder(scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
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
        });
        client = app.CreateClient();
        var key = ApiKeyHasher.Generate();
        apiKey = key.RawKey;
        await DbAsync(db =>
        {
            db.ApiKeys.Add(new ApiKey { Id = Guid.NewGuid(), Name = "k", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow });
            return db.SaveChangesAsync();
        });
    }

    public async Task DisposeAsync()
    {
        keys.Delete(true);
        await SqlAsync($"DROP SCHEMA {schema} CASCADE");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARepositoryRule_LeavesTheFindingOpen_UntilItsRequestIsApproved(bool components)
    {
        await Scan(components, [Vulnerability()]);
        await Scan(components, [Vulnerability(suppressed: true)], Rule());

        Assert.Equal(FindingStatus.Open, await Status());
        var request = await DbAsync(db => db.Suppressions.SingleAsync());
        Assert.Equal(SuppressionStatus.Pending, request.Status);
        Assert.All(await DbAsync(db => db.ScanFindingLists.Select(l => l.FindingsJson).ToListAsync()),
            json => Assert.DoesNotContain("suppressed\":true", json.Replace(" ", ""), StringComparison.OrdinalIgnoreCase));

        await Call(HttpMethod.Post, $"suppressions/{request.Id}/review", new { decision = "Approve", comment = "ok" });
        await Scan(components, [Vulnerability(suppressed: true)], Rule());
        Assert.Equal(FindingStatus.Suppressed, await Status());

        await Call(HttpMethod.Delete, $"suppressions/{request.Id}");
        await Scan(components, [Vulnerability(suppressed: true)]);
        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ANewFinding_IsNeverCreatedSuppressedWithoutAnApproval(bool components)
    {
        await Scan(components, [Vulnerability(suppressed: true)], Rule());

        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnApproval_AppliesEvenWhenTheClientDidNotKnowIt_AndEndsWhenItExpires(bool components)
    {
        await Approve(SuppressionTargetType.Cve, Cve);
        await Scan(components, [Vulnerability()]);
        Assert.Equal(FindingStatus.Suppressed, await Status());

        await DbAsync(db => db.Suppressions.ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));
        await Scan(components, [Vulnerability(suppressed: true)]);
        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARuleOnAnyBranch_IsRequestedOnce_AndChangesNoFinding(bool components)
    {
        await Scan(components, [Vulnerability()]);
        await Scan(components, [Vulnerability()], Rule(), branch: "feature/a");
        await Scan(components, [Vulnerability()], Rule(), branch: "feature/b");
        await Scan(components, [Vulnerability()], Rule());

        var request = await DbAsync(db => db.Suppressions.AsNoTracking().SingleAsync());
        Assert.Equal((Cve, SuppressionStatus.Pending), (request.TargetValue, request.Status));
        Assert.Equal(FindingStatus.Open, await Status());
        var audit = await DbAsync(db => db.AuditLogs.AsNoTracking().SingleAsync(a => a.Action == "Suppression.ImportedFromCli"));
        Assert.Contains("feature/a", audit.DetailsJson);
        Assert.Equal(1, await DbAsync(db => db.OutboxMessages.CountAsync(m => m.EventType == DomainEventTypes.SuppressionRequested)));
    }

    [Fact]
    public async Task ARequestFromARuleFile_ShowsItsBranch_AndTheClientThatSentIt()
    {
        await Scan(false, [Vulnerability()], Rule() with { Author = "ciso@example.test" }, branch: "feature/a");

        var request = await Request();
        Assert.Equal(("ciso@example.test", "feature/a"), (request.RequestedBy, request.RequestedFromBranch));
        var audit = await DbAsync(db => db.AuditLogs.AsNoTracking().SingleAsync(a => a.Action == "Suppression.ImportedFromCli"));
        Assert.NotEqual("ciso@example.test", audit.Actor);
        Assert.Contains("ciso@example.test", audit.DetailsJson);
        var message = await DbAsync(db => db.OutboxMessages.AsNoTracking().SingleAsync(m => m.EventType == DomainEventTypes.SuppressionRequested));
        Assert.Contains("feature/a", message.PayloadJson);

        var register = await (await Send(HttpMethod.Get, "reports/suppressions/register?format=csv")).Content.ReadAsStringAsync();
        Assert.Contains("ciso@example.test (unverified, from branch feature/a)", register);

        await Approve(SuppressionTargetType.Cve, "CVE-2099-0001");
        Assert.Null(await DbAsync(db => db.Suppressions.Where(s => s.TargetValue == "CVE-2099-0001").Select(s => s.RequestedFromBranch).SingleAsync()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AProtectedBranch_ReplacesTheWaitingRequestOfAnotherBranch(bool components)
    {
        await Scan(components, [Vulnerability()]);
        await Scan(components, [Vulnerability()], Rule() with { Justification = "Written on the branch" }, branch: "feature/a");
        var old = await Request();
        await Scan(components, [Vulnerability()], Rule() with { Justification = "Changed on another branch" }, branch: "feature/b");
        Assert.Equal(old.Id, (await Request()).Id);

        await Scan(components, [Vulnerability()], Rule());

        var request = await Request();
        Assert.Equal((Rule().Justification, "main", SuppressionStatus.Pending), (request.Justification, request.RequestedFromBranch, request.Status));
        // An auditor who still has the old text open must not approve the new one with it.
        await Call(HttpMethod.Post, $"suppressions/{old.Id}/review", new ReviewSuppressionRequest(SuppressionReviewDecision.Approve, "ok"), HttpStatusCode.NotFound);
        Assert.True(await DbAsync(db => db.AuditLogs.AnyAsync(a => a.Action == "Suppression.Replaced" && a.EntityId == old.Id.ToString())));

        await Scan(components, [Vulnerability()], Rule() with { Justification = "Written on the branch" }, branch: "feature/a");
        Assert.Equal(request.Id, (await Request()).Id);
    }

    [Fact]
    public async Task AProtectedBranchWithTheSameRule_KeepsTheRequest()
    {
        await Scan(false, [Vulnerability()], Rule(), branch: "feature/a");
        var old = await Request();
        await Scan(false, [Vulnerability()], Rule());

        var request = await Request();
        Assert.Equal((old.Id, "main"), (request.Id, request.RequestedFromBranch));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AProtectedBranch_ReplacesNoDecisionAndNoRequestMadeInThePortal(bool approved)
    {
        await Scan(false, [Vulnerability()]);
        if (approved) await Approve(SuppressionTargetType.Cve, Cve);
        else await Call(HttpMethod.Post, "suppressions/request", new CreateSuppressionRequest(await DbAsync(db => db.Projects.Select(p => (Guid?)p.Id).SingleAsync()),
            SuppressionTargetType.Cve, Cve, SuppressionReasonType.Temporary, "Asked in the portal", expiry), HttpStatusCode.Created);
        var old = await Request();

        await Scan(false, [Vulnerability()], Rule());

        Assert.Equal((old.Id, old.Justification), ((await Request()).Id, (await Request()).Justification));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARuleOfAnOldScanOfAProtectedBranch_IsNotRequested(bool components)
    {
        await Scan(components, [Vulnerability()]);
        await Scan(components, [Vulnerability()], Rule(), scannedAt: DateTimeOffset.UtcNow.AddDays(-1));

        Assert.False(await DbAsync(db => db.Suppressions.AnyAsync()));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARejectedRequest_StaysRejected_UntilTheRuleChanges(bool components)
    {
        await Scan(components, [Vulnerability(suppressed: true)], Rule());
        var request = await DbAsync(db => db.Suppressions.SingleAsync());
        await Call(HttpMethod.Post, $"suppressions/{request.Id}/review", new { decision = "Reject", comment = "fix it instead" });

        await Scan(components, [Vulnerability(suppressed: true)], Rule());
        Assert.Equal(FindingStatus.Open, await Status());
        Assert.Equal(SuppressionStatus.Rejected, (await DbAsync(db => db.Suppressions.SingleAsync())).Status);

        await Scan(components, [Vulnerability(suppressed: true)], Rule() with { Justification = "New evidence: the code path was removed" });
        Assert.Equal(FindingStatus.Open, await Status());
        Assert.Equal([SuppressionStatus.Pending, SuppressionStatus.Rejected],
            (await DbAsync(db => db.Suppressions.Select(s => s.Status).ToListAsync())).Order());
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task AFindingTheScanDidNotCheck_IsHiddenOnlyWhileItsApprovalLasts(bool components, bool folder)
    {
        await Approve(SuppressionTargetType.Cve, Cve);
        await Scan(components, [Vulnerability()]);
        Task ScanWithout() => folder ? ScanOtherFolder("", ["package.json"]) : Scan(components, [], excluded: true);

        await ScanWithout();
        Assert.Equal((FindingStatus.Suppressed, true), await StatusAndUnconfirmed());

        await DbAsync(db => db.Suppressions.ExecuteDeleteAsync());
        await ScanWithout();
        Assert.Equal((FindingStatus.Open, true), await StatusAndUnconfirmed());
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("edit")]
    [InlineData("expiry")]
    public async Task WhenAnApprovalEnds_ItsFindingOpensWithoutAScan(string how)
    {
        await Approve(SuppressionTargetType.Cve, Ghsa);
        await Scan(true, [Vulnerability(aliases: [Ghsa])]);
        await ReopenEnded();
        Assert.Equal(FindingStatus.Suppressed, await Status());

        var id = await DbAsync(db => db.Suppressions.Select(s => s.Id).SingleAsync());
        if (how == "delete") await Call(HttpMethod.Delete, $"suppressions/{id}");
        else if (how == "edit") await Call(HttpMethod.Put, $"suppressions/{id}", new { reasonType = "Temporary", justification = "No longer accepted", expiresAt = expiry, status = "Rejected" });
        else
        {
            await Expire();
            await ReopenEnded();
        }

        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Fact]
    public async Task AScanOfAnotherFolder_OpensAFindingWhoseApprovalExpired_AndLeavesAnApprovedOne()
    {
        await Approve(SuppressionTargetType.Cve, Ghsa);
        await Scan(true, [Vulnerability(aliases: [Ghsa])]);

        await ScanOtherFolder("web");
        Assert.Equal((FindingStatus.Suppressed, false), await StatusAndUnconfirmed());

        await Expire();
        await ScanOtherFolder("web");
        Assert.Equal((FindingStatus.Open, false), await StatusAndUnconfirmed());
    }

    [Fact]
    public async Task AFindingStaysHidden_WhileAnotherApprovalCoversIt()
    {
        await Approve(SuppressionTargetType.Cve, Cve);
        await Approve(SuppressionTargetType.Package, "npm:lib", await ProjectId("shop"));
        await Scan(true, [Vulnerability()]);

        foreach (var expected in new[] { FindingStatus.Suppressed, FindingStatus.Open })
        {
            var id = await DbAsync(db => db.Suppressions.OrderBy(s => s.ProjectId != null).Select(s => s.Id).FirstAsync());
            await Call(HttpMethod.Delete, $"suppressions/{id}");
            Assert.Equal(expected, await Status());
        }
    }

    [Fact]
    public async Task AResolvedFinding_StaysResolved_WhenItsApprovalEnds()
    {
        await Approve(SuppressionTargetType.Cve, Cve);
        await Scan(true, [Vulnerability()]);
        await Scan(true, []);
        Assert.Equal(FindingStatus.Resolved, await Status());

        await Call(HttpMethod.Delete, $"suppressions/{await DbAsync(db => db.Suppressions.Select(s => s.Id).SingleAsync())}");
        await ReopenEnded();
        Assert.Equal(FindingStatus.Resolved, await Status());
    }

    [Fact]
    public async Task ADenialTheScanLeftOut_IsNotLiftedByApprovingOneOfTwoLicenses()
    {
        foreach (var id in new[] { "GPL-3.0-only", "AGPL-3.0-only" })
            await Call(HttpMethod.Post, "license-policies", new { spdxId = id, projectId = (Guid?)null, decision = "Denied", reason = "Copyleft denied for test" }, HttpStatusCode.Created);
        await Approve(SuppressionTargetType.License, "GPL-3.0-only");
        await Approve(SuppressionTargetType.License, "AGPL-3.0-only");
        await Scan(true, [new("npm", "lib", "1.0.0", FindingType.License, "GPL-3.0-only", FindingSeverity.High)], license: "GPL-3.0-only AND AGPL-3.0-only");
        Assert.Equal(FindingStatus.Suppressed, await Status());

        // The scan reads no license this time, so the portal decides from the one it knows.
        await DbAsync(db => db.Suppressions.Where(s => s.TargetValue == "AGPL-3.0-only").ExecuteDeleteAsync());
        await Scan(true, [], license: null);
        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Fact]
    public async Task AnApprovalForAnotherIdOfTheAdvisory_PausesTheClock_AndIsShownOnTheFindingAndInTheRegister()
    {
        await Scan(true, [Vulnerability(aliases: [Ghsa])]);
        Assert.Equal(("OnTrack", null), await ClockAndRule());
        Assert.Equal(1, (await Get($"suppressions/preview?targetType=Cve&targetValue={Ghsa}")).GetProperty("matchedFindings").GetInt32());

        await Approve(SuppressionTargetType.Cve, Ghsa);
        Assert.Equal(("Paused", Ghsa), await ClockAndRule());
        await Scan(true, [Vulnerability(aliases: [Ghsa])]);
        Assert.Equal(("Paused", Ghsa), await ClockAndRule());

        var rule = (await Get("suppressions")).GetProperty("items")[0];
        Assert.Equal("Matched", rule.GetProperty("evaluation").GetProperty("match").GetString());
        await Call(HttpMethod.Delete, $"suppressions/{rule.GetProperty("id").GetGuid()}");
        Assert.Equal(("OnTrack", null), await ClockAndRule());
    }

    [Fact]
    public async Task TheClock_PausesForALicenseOnlyWhileEveryLicenseItNeedsIsApproved()
    {
        await DenyBothLicenses();
        await Scan(true, [LicenseFinding("GPL-3.0-only")], license: "GPL-3.0-only AND AGPL-3.0-only");

        await Approve(SuppressionTargetType.License, "GPL-3.0-only");
        Assert.Equal("OnTrack", (await ClockAndRule()).Clock);

        var first = DateTimeOffset.UtcNow.AddDays(5);
        await Approve(SuppressionTargetType.License, "AGPL-3.0-only", expires: first);
        Assert.Equal("Paused", (await ClockAndRule()).Clock);
        var until = await DbAsync(db => db.Set<SlaCheckpoint>().OrderByDescending(c => c.Id).Select(c => c.PauseUntil).FirstAsync());
        Assert.InRange((until!.Value - first).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(1));

        var id = await DbAsync(db => db.Suppressions.Where(s => s.TargetValue == "GPL-3.0-only").Select(s => s.Id).SingleAsync());
        await Call(HttpMethod.Delete, $"suppressions/{id}");
        Assert.Equal("OnTrack", (await ClockAndRule()).Clock);
    }

    [Fact]
    public async Task TheClock_PausesForAnApprovedAlternativeLicense()
    {
        await DenyBothLicenses();
        await Scan(true, [LicenseFinding("AGPL-3.0-only")], license: "AGPL-3.0-only OR GPL-3.0-only");

        await Approve(SuppressionTargetType.License, "GPL-3.0-only");

        Assert.Equal("Paused", (await ClockAndRule()).Clock);
    }

    [Fact]
    public async Task AnApprovalForAnAliasOrThePackage_Applies_ButNotOneForAnotherVersionOrProject()
    {
        await Scan(true, [Vulnerability()]);
        async Task<FindingStatus> With(SuppressionTargetType type, string target, Guid? project = null)
        {
            await DbAsync(db => db.Suppressions.ExecuteDeleteAsync());
            await Approve(type, target, project);
            await Scan(true, [Vulnerability(aliases: [Ghsa])]);
            return await Status();
        }

        Assert.Equal(FindingStatus.Suppressed, await With(SuppressionTargetType.Cve, Ghsa.ToLowerInvariant()));
        Assert.Equal(FindingStatus.Open, await With(SuppressionTargetType.Cve, "GHSA-zzzz-zzzz-zzzz"));
        Assert.Equal(FindingStatus.Suppressed, await With(SuppressionTargetType.Package, "npm:lib"));
        Assert.Equal(FindingStatus.Open, await With(SuppressionTargetType.Package, "npm:lib@2.0.0"));

        var other = await DbAsync(async db =>
        {
            var project = new Project { Id = Guid.NewGuid(), Slug = "other", Name = "other", DefaultBranch = "main", CreatedAt = DateTimeOffset.UtcNow };
            db.Projects.Add(project);
            await db.SaveChangesAsync();
            return project.Id;
        });
        Assert.Equal(FindingStatus.Open, await With(SuppressionTargetType.Cve, Cve, other));
    }

    [Fact]
    public async Task TwoAdvisoriesWithOneId_ShareOnlyTheAliasesOfBoth()
    {
        await Approve(SuppressionTargetType.Cve, Ghsa);

        await Scan(true, [Vulnerability(aliases: [Ghsa]), Vulnerability(aliases: ["GHSA-dddd-eeee-ffff"])]);

        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Theory]
    [InlineData("GPL-3.0-only", "GPL-3.0-only", FindingStatus.Suppressed)]
    [InlineData("GPL-3.0-only AND AGPL-3.0-only", "GPL-3.0-only", FindingStatus.Open)]
    [InlineData("AGPL-3.0-only OR GPL-3.0-only", "AGPL-3.0-only", FindingStatus.Suppressed)]
    public async Task ALicenseApproval_LiftsOnlyADenialItFullyCovers(string license, string reported, FindingStatus expected)
    {
        foreach (var id in new[] { "GPL-3.0-only", "AGPL-3.0-only" })
            await Call(HttpMethod.Post, "license-policies", new { spdxId = id, projectId = (Guid?)null, decision = "Denied", reason = "Copyleft denied for test" }, HttpStatusCode.Created);
        await Approve(SuppressionTargetType.License, "GPL-3.0-only");

        await Scan(true, [new("npm", "lib", "1.0.0", FindingType.License, reported, FindingSeverity.High, IsSuppressed: true)], license: license);

        Assert.Equal(expected, await Status());
    }

    [Fact]
    public async Task ALicenseApproval_DoesNotLiftADeniedPackage()
    {
        await Approve(SuppressionTargetType.License, "MIT");
        await Scan(true, [new("npm", "lib", "1.0.0", FindingType.License, "package-denied", FindingSeverity.High, IsSuppressed: true)]);

        Assert.Equal(FindingStatus.Open, await Status());
    }

    [Fact]
    public async Task TooManyOrTooLongAliases_AreRefused()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await Post(true, [Vulnerability(aliases: Enumerable.Range(0, 51).Select(i => "A-" + i).ToArray())])).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Post(true, [Vulnerability(aliases: [new string('a', 201)])])).StatusCode);
    }

    private static ScanFindingInput Vulnerability(bool suppressed = false, string[]? aliases = null) =>
        new("npm", "lib", "1.0.0", FindingType.Vulnerability, Cve, FindingSeverity.High, IsSuppressed: suppressed, Aliases: aliases);

    [Fact]
    public async Task Sync_AnswersTheStateOfEachRule_AndRequestsNothing()
    {
        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])]);
        await Approve(SuppressionTargetType.Cve, "GHSA-aaaa-bbbb-cccc");
        await Approve(SuppressionTargetType.Package, "npm:old");
        await Expire();
        await Approve(SuppressionTargetType.Cve, "GHSA-aaaa-bbbb-cccc");
        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])], Rule() with { TargetValue = "CVE-2099-0002" }, branch: "feature/a");
        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])], Rule() with { TargetValue = "CVE-2099-0003" }, branch: "feature/a");
        var rejected = await DbAsync(db => db.Suppressions.Where(s => s.TargetValue == "CVE-2099-0003").Select(s => s.Id).SingleAsync());
        await Call(HttpMethod.Post, $"suppressions/{rejected}/review", new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, "no"), HttpStatusCode.OK);
        var before = await DbAsync(db => db.Suppressions.CountAsync());

        var answer = await Sync(false, SyncRule(Cve), SyncRule("cve-2099-0002"), SyncRule("CVE-2099-0003"),
            SyncRule("CVE-2099-0003", "Another reason"), SyncRule("npm:old", type: "Package"));

        Assert.Equal(["Approved", "Pending", "Rejected", "NotRequested", "NotRequested"], States(answer));
        Assert.Equal(0, answer.GetProperty("requested").GetInt32());
        Assert.Equal(before, await DbAsync(db => db.Suppressions.CountAsync()));
    }

    [Fact]
    public async Task Sync_RequestsARuleOnce_UnderTheIdOfItsFinding()
    {
        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])]);

        var first = await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"));
        var second = await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"), SyncRule(Cve));

        Assert.Equal((1, 0), (first.GetProperty("requested").GetInt32(), second.GetProperty("requested").GetInt32()));
        Assert.Equal(["Pending", "Pending"], States(second));
        var request = await Request();
        Assert.Equal((Cve, "feature/a", SuppressionStatus.Pending), (request.TargetValue, request.RequestedFromBranch, request.Status));
        Assert.Equal(FindingStatus.Open, await Status());
        Assert.Equal(1, await DbAsync(db => db.OutboxMessages.CountAsync(m => m.EventType == DomainEventTypes.SuppressionRequested)));

        await Call(HttpMethod.Post, $"suppressions/{request.Id}/review", new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, "no"), HttpStatusCode.OK);
        Assert.Equal(["Rejected"], States(await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"))));
        await Request();
    }

    [Fact]
    public async Task Sync_TwoIdsOfOneAdvisory_MakeOneRequest()
    {
        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])]);

        var answer = await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"), SyncRule(Cve));

        Assert.Equal(1, answer.GetProperty("requested").GetInt32());
        Assert.Equal(["Pending", "Pending"], States(answer));
        Assert.Equal(Cve, (await Request()).TargetValue);
    }

    [Fact]
    public async Task Sync_BeforeTheFindingIsKnown_IsNotRequestedAgainByTheScan()
    {
        await ProjectId("shop");
        await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"));

        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])], Rule(), branch: "feature/a");

        Assert.Equal("GHSA-aaaa-bbbb-cccc", (await Request()).TargetValue);
    }

    [Fact]
    public async Task Sync_RejectedBeforeTheFindingIsKnown_IsNotRequestedAgainByTheScan()
    {
        await ProjectId("shop");
        await Sync(true, SyncRule("GHSA-aaaa-bbbb-cccc"));
        await Call(HttpMethod.Post, $"suppressions/{(await Request()).Id}/review", new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, "no"), HttpStatusCode.OK);

        await Scan(false, [Vulnerability(aliases: ["GHSA-aaaa-bbbb-cccc"])], Rule(), branch: "feature/a");

        Assert.Equal(SuppressionStatus.Rejected, (await Request()).Status);
    }

    [Theory]
    [InlineData("lib", "npm:lib@1.0.0", "Approved")]
    [InlineData("npm:lib", "lib", "NotRequested")] // The rule is wider than the approval.
    [InlineData("npm:lib@1.0.0", "npm:lib@2.0.0", "NotRequested")]
    [InlineData("npm:lib", "npm:other", "NotRequested")]
    public async Task Sync_AWiderPackageApprovalCoversTheRule(string approved, string rule, string state)
    {
        await Scan(false, [Vulnerability()]);
        await Approve(SuppressionTargetType.Package, approved);

        Assert.Equal([state], States(await Sync(false, SyncRule(rule, type: "Package"))));
    }

    [Fact]
    public async Task Sync_FromAProtectedBranch_ReplacesNoRequest()
    {
        await Scan(false, [Vulnerability()], Rule(), branch: "feature/a");
        var before = await Request();

        var response = await PostSync("shop", new { branch = "main", submit = true, rules = new[] { SyncRule(Cve, "Another reason") } });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(before.Id, (await Request()).Id);
    }

    [Fact]
    public async Task Sync_NeedsAnApiKeyThatMayUseTheProject()
    {
        await Scan(false, [Vulnerability()]);
        var body = new { branch = "main", submit = true, rules = new[] { SyncRule(Cve) } };
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(HttpMethod.Post, "policy/sync?project=shop", body)).StatusCode);

        var other = await ProjectId("other");
        await DbAsync(db => db.ApiKeys.ExecuteUpdateAsync(k => k.SetProperty(x => x.ProjectId, other)));
        Assert.Equal(HttpStatusCode.Forbidden, (await PostSync("shop", body)).StatusCode);
        Assert.False(await DbAsync(db => db.Suppressions.AnyAsync()));
    }

    [Fact]
    public async Task Sync_ListsThePackageDecisionsAndIdentifiedLicensesInForce()
    {
        await Scan(false, [Vulnerability()]);
        var project = await DbAsync(db => db.Projects.Select(p => p.Id).SingleAsync());
        var other = await ProjectId("other");
        await DbAsync(async db =>
        {
            PackageDecision Decision(string name, Guid? projectId, bool revoked = false) => new()
            {
                Id = Guid.NewGuid(), ProjectId = projectId, Ecosystem = "npm", NamePattern = name, VersionPattern = "1.0.0", Decision = PackageDecisionKind.Denied,
                Notes = "internal note", ReviewedBy = "auditor@example.test", ReviewedAt = DateTimeOffset.UtcNow, RevokedAt = revoked ? DateTimeOffset.UtcNow : null
            };
            db.PackageDecisions.AddRange(Decision("global", null), Decision("mine", project), Decision("theirs", other), Decision("ended", null, revoked: true));
            db.LicenseIdentificationRules.Add(new LicenseIdentificationRule
            {
                Id = Guid.NewGuid(), Ecosystem = "nuget", NamePattern = "Acme.*", LicenseId = "LicenseRef-Acme", Reason = "internal reason",
                CreatedBy = "auditor@example.test", CreatedAt = DateTimeOffset.UtcNow
            });
            return await db.SaveChangesAsync();
        });

        var answer = await Sync(false);

        Assert.Equal(["global Denied Global", "mine Denied Project"], answer.GetProperty("packageDecisions").EnumerateArray()
            .Select(d => $"{d.GetProperty("namePattern")} {d.GetProperty("decision")} {d.GetProperty("scope")}"));
        Assert.Equal("LicenseRef-Acme", Assert.Single(answer.GetProperty("licenseIdentifications").EnumerateArray()).GetProperty("licenseId").GetString());
        Assert.DoesNotContain("auditor@example.test", answer.GetRawText());
        Assert.DoesNotContain("internal", answer.GetRawText());
    }

    [Theory]
    [InlineData("not-affected", null, SuppressionReasonType.NotExploitable)]
    [InlineData("mitigated", "Mitigated", SuppressionReasonType.Mitigated)]
    [InlineData(null, "FalsePositive", SuppressionReasonType.FalsePositive)]
    [InlineData(null, null, SuppressionReasonType.Temporary)]
    public async Task Sync_AcceptsEitherTaxonomyOrDefaultsToTemporary(string? kind, string? reasonType, SuppressionReasonType expected)
    {
        await Scan(false, [Vulnerability()]);
        var rule = new { targetType = "Cve", targetValue = Cve, justification = "Reviewed", expiresAt = expiry, kind, reasonType };
        var result = await Sync(true, rule);
        Assert.Equal(1, result.GetProperty("requested").GetInt32());
        Assert.Equal(expected, (await Request()).ReasonType);
    }

    [Theory]
    [InlineData("unknown", null, "kind")]
    [InlineData("not-affected", "Mitigated", "kind")]
    [InlineData("risk-accepted", "unknown", "reasonType")]
    public async Task Sync_InvalidTaxonomyNamesTheRuleAndRequestsNothing(string kind, string? reasonType, string field)
    {
        await Scan(false, [Vulnerability()]);
        var bad = new { targetType = "Package", targetValue = "npm:other", justification = "Reviewed", expiresAt = expiry, kind, reasonType };
        var response = await PostSync("shop", new { branch = "main", submit = true, rules = new[] { SyncRule(Cve), bad } });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(problem.GetProperty("errors").TryGetProperty($"rules[1].{field}", out _));
        Assert.False(await DbAsync(db => db.Suppressions.AnyAsync()));
    }

    [Fact]
    public async Task Sync_RefusesWhatItCannotRequest()
    {
        await Scan(false, [Vulnerability()]);
        object[] bad = [SyncRule(" "), SyncRule(Cve, " "), SyncRule(Cve, reason: "Whatever"), SyncRule(Cve, expires: DateTimeOffset.UtcNow.AddDays(-1)), SyncRule(Cve, type: "Nonsense"),
            SyncRule(new string('x', 301)), SyncRule(Cve, new string('x', 2001))];
        foreach (var rule in bad)
            Assert.Equal(HttpStatusCode.BadRequest, (await PostSync("shop", new { branch = "main", submit = true, rules = new[] { rule } })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostSync("shop", new { branch = " ", submit = true, rules = Array.Empty<object>() })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostSync("", new { branch = "main", submit = true, rules = Array.Empty<object>() })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await PostSync("nowhere", new { branch = "main", submit = true, rules = Array.Empty<object>() })).StatusCode);
        Assert.False(await DbAsync(db => db.Suppressions.AnyAsync()));
    }

    private object SyncRule(string target, string justification = "Accepted by the repository", string type = "Cve", string reason = "Temporary", DateTimeOffset? expires = null) =>
        new { targetType = type, targetValue = target, reasonType = reason, justification, expiresAt = expires ?? expiry, author = "dev@example.test" };

    private Task<HttpResponseMessage> PostSync(string project, object body) => Send(HttpMethod.Post, $"policy/sync?project={project}", body, apiKey);

    private async Task<JsonElement> Sync(bool submit, params object[] rules)
    {
        var response = await PostSync("shop", new { branch = "feature/a", submit, rules });
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {text}");
        return JsonDocument.Parse(text).RootElement;
    }

    private static IEnumerable<string?> States(JsonElement answer) =>
        answer.GetProperty("rules").EnumerateArray().Select(r => r.GetProperty("state").GetString());

    private Task<Suppression> Request() => DbAsync(db => db.Suppressions.AsNoTracking().SingleAsync());

    private ScanLocalSuppressionInput Rule() =>
        new(SuppressionTargetType.Cve, Cve, "Temporary", "Accepted by the repository", expiry);

    private static ScanFindingInput LicenseFinding(string id) => new("npm", "lib", "1.0.0", FindingType.License, id, FindingSeverity.High);

    private async Task DenyBothLicenses()
    {
        foreach (var id in new[] { "GPL-3.0-only", "AGPL-3.0-only" })
            await Call(HttpMethod.Post, "license-policies", new { spdxId = id, projectId = (Guid?)null, decision = "Denied", reason = "Copyleft denied for test" }, HttpStatusCode.Created);
    }

    private async Task<JsonElement> Get(string url)
    {
        var response = await Send(HttpMethod.Get, url);
        Assert.True(response.IsSuccessStatusCode, $"{url}: {(int)response.StatusCode}");
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private async Task<(string? Clock, string? Rule)> ClockAndRule()
    {
        var finding = (await Get("findings")).GetProperty("items")[0];
        var rule = finding.GetProperty("suppression");
        return (finding.GetProperty("sla").GetProperty("status").GetString(),
            rule.ValueKind == JsonValueKind.Null ? null : rule.GetProperty("targetValue").GetString());
    }

    private Task Approve(SuppressionTargetType type, string target, Guid? project = null, DateTimeOffset? expires = null) =>
        Call(HttpMethod.Post, "suppressions", new CreateSuppressionRequest(project, type, target, SuppressionReasonType.Temporary, "Accepted for now", expires ?? expiry), HttpStatusCode.Created);

    private Task<int> ReopenEnded() => DbAsync(db => ApprovedSuppressions.ReopenEndedAsync(db, null, DateTimeOffset.UtcNow, CancellationToken.None));

    private Task<int> Expire() => DbAsync(db => db.Suppressions.ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));

    private Task<Guid> ProjectId(string slug) => DbAsync(async db =>
    {
        var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, DefaultBranch = "main", CreatedAt = DateTimeOffset.UtcNow };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        return project.Id;
    });

    private Task<(FindingStatus, bool)> StatusAndUnconfirmed() => DbAsync(async db =>
    {
        var finding = await db.Findings.AsNoTracking().SingleAsync();
        return (finding.Status, finding.IsUnconfirmed);
    });

    private Task<FindingStatus> Status() => DbAsync(db => db.Findings.Select(f => f.Status).SingleAsync());

    private async Task Scan(bool components, ScanFindingInput[] findings, ScanLocalSuppressionInput? rule = null, string? license = "MIT", bool excluded = false,
        string branch = "main", DateTimeOffset? scannedAt = null)
    {
        var response = await Post(components, findings, rule, license, excluded, branch, scannedAt);
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
    }

    private Task<HttpResponseMessage> Post(bool components, ScanFindingInput[] findings, ScanLocalSuppressionInput? rule = null, string? license = "MIT", bool excluded = false,
        string branch = "main", DateTimeOffset? scannedAt = null) =>
        Send(HttpMethod.Post, "scans", new CreateScanRequest("shop", "shop", "main", null, branch, Guid.NewGuid().ToString("N").PadRight(40, '0'),
            ScanSource.CI, scannedAt ?? DateTimeOffset.UtcNow,
            [new ScanPackageInput("npm", "lib", "1.0.0", License: license, Excluded: excluded, Components: components ? [new ScanPackageComponentInput("package.json")] : null)],
            findings, LocalSuppressions: rule is null ? null : [rule], CreateProject: true, ScanRoot: components ? "" : null,
            Components: components ? [new ScanComponentInput("package.json", "npm-package", "npm", "shop")] : null), apiKey);

    private async Task ScanOtherFolder(string root, string[]? uncheckedComponents = null)
    {
        var response = await Send(HttpMethod.Post, "scans", new CreateScanRequest("shop", "shop", "main", null, "main", Guid.NewGuid().ToString("N").PadRight(40, '0'),
            ScanSource.CI, DateTimeOffset.UtcNow, [new ScanPackageInput("npm", "other", "1.0.0", Components: [new ScanPackageComponentInput("web/package.json")])],
            [], ScanRoot: root, Components: [new ScanComponentInput("web/package.json", "npm-package", "npm", "web")], UncheckedComponents: uncheckedComponents), apiKey);
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
    }

    private async Task Call(HttpMethod method, string url, object? body = null, HttpStatusCode? expected = null)
    {
        var response = await Send(method, url, body);
        Assert.True(expected is null ? response.IsSuccessStatusCode : response.StatusCode == expected, $"{url}: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
    }

    private Task<HttpResponseMessage> Send(HttpMethod method, string url, object? body = null, string? key = null)
    {
        var request = new HttpRequestMessage(method, "/api/v1/" + url);
        if (key is null)
        {
            request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
            request.Headers.Add(AuthHeaders.DevUser, "admin@approval.test");
        }
        else request.Headers.Add(AuthHeaders.ApiKey, key);
        if (body is not null) request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        return client.SendAsync(request);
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
}
