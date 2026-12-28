using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/cra.md</c>, section 3.2.</summary>
public sealed class CraCaseTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Products = "/api/v1/products";
    private const string Cases = "/api/v1/cra-cases";

    private readonly string _schema = "cra_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-cra-");
    private readonly MailServer _server = new();
    private readonly LogLines _log = new();
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private HttpClient _admin = null!, _auditor = null!, _dev = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ScalarAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "CraDeadlines" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.UseSetting("Email:Host", "127.0.0.1");
            builder.UseSetting("Email:Port", _server.Port.ToString());
            builder.UseSetting("Email:Security", "None");
            builder.UseSetting("Email:From", "portal@example.com");
            builder.UseSetting("Portal:PublicUrl", "https://portal.example.com");
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<ILoggerProvider>(_log);
                // As in production. The test host is a development one, which answers unreadable JSON with a 500.
                services.Configure<Microsoft.AspNetCore.Routing.RouteHandlerOptions>(o => o.ThrowOnBadRequest = false);
            });
        });
        (_admin, _auditor, _dev) = (Client(AuthRoles.Admin), Client(AuthRoles.Auditor), Client(AuthRoles.Dev));
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        await _server.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ScalarAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task AProduct_CanBeCreatedChangedAndDeleted_ByAnAdminOnly()
    {
        var project = await SeedProjectAsync();
        var body = new { name = " Product X ", manufacturer = "Example GmbH", scope = "InScope", scopeReason = "Sold as a download", memberStates = new[] { "PT", "DE" }, projectIds = new[] { project } };
        Assert.Equal(HttpStatusCode.Forbidden, (await _auditor.PostAsJsonAsync(Products, body)).StatusCode);
        var product = await ReadAsync(await _admin.PostAsJsonAsync(Products, body), HttpStatusCode.Created);
        Assert.Equal("Product X", product.GetProperty("name").GetString());
        Assert.Equal(["DE", "PT"], product.GetProperty("memberStates").EnumerateArray().Select(s => s.GetString()));

        await ProblemAsync(await _admin.PostAsJsonAsync(Products, body with { name = "PRODUCT x" }), HttpStatusCode.Conflict);
        await ProblemAsync(await _admin.PostAsJsonAsync(Products, body with { name = "Y", scopeReason = " " }), HttpStatusCode.BadRequest);
        await ProblemAsync(await _admin.PostAsJsonAsync(Products, body with { name = "Y", projectIds = [Guid.NewGuid()] }), HttpStatusCode.BadRequest);
        await ProblemAsync(await _admin.PostAsJsonAsync(Products, body with { name = "Y", memberStates = ["US"] }), HttpStatusCode.BadRequest);

        var path = $"{Products}/{product.GetProperty("id").GetGuid()}";
        var change = new { name = "Product Z", manufacturer = "Example GmbH", scope = "Undecided", version = product.GetProperty("version").GetInt32() };
        var changed = await ReadAsync(await _admin.PutAsJsonAsync(path, change));
        Assert.Empty(changed.GetProperty("projects").EnumerateArray());
        await ProblemAsync(await _admin.PutAsJsonAsync(path, change), HttpStatusCode.Conflict);
        Assert.Equal("Product Z", Assert.Single((await _auditor.GetFromJsonAsync<JsonElement[]>(Products))!).GetProperty("name").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await _admin.DeleteAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _auditor.GetAsync(path)).StatusCode);
    }

    [Fact]
    public async Task AProjectInAProduct_AndAProductWithACase_CannotBeDeleted()
    {
        var project = await SeedProjectAsync();
        await SeedFindingAsync(project, "CVE-2026-1");
        var product = await ProductAsync(project);
        var refused = await _admin.DeleteAsync($"/api/v1/projects/{project}");
        Assert.Contains("Product X", await ProblemAsync(refused, HttpStatusCode.Conflict));
        // The delete removes the inventory first, so a late refusal would leave the project without it.
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM project_dependencies"));

        var item = await OpenAsync(product);
        await CloseAsNotReportableAsync(item);
        await ProblemAsync(await _admin.DeleteAsync($"{Products}/{product}"), HttpStatusCode.Conflict);
        Assert.Equal(1L, await ScalarAsync("SELECT count(*) FROM products"));
    }

    [Fact]
    public async Task ACase_IsOpenOnceForEachProductAndAdvisory()
    {
        var product = await ProductAsync();
        var first = await OpenAsync(product, " cve-2026-1 ");
        Assert.Equal("CVE-2026-1", first.GetProperty("advisoryId").GetString());
        Assert.Equal("Assessing", first.GetProperty("status").GetString());
        await ProblemAsync(await _auditor.PostAsJsonAsync(Cases, OpenBody(product, "CVE-2026-1")), HttpStatusCode.Conflict);
        await OpenAsync(product, "CVE-2026-2");
        await OpenAsync(product, null);
        await OpenAsync(product, null);
        await OpenAsync(await ProductAsync(name: "Other"), "CVE-2026-1");

        var closed = await CloseAsNotReportableAsync(first);
        await OpenAsync(product, "CVE-2026-1");
        await ProblemAsync(await _auditor.PostAsJsonAsync(Path(first, "reopen"), new { version = Version(closed), reason = "again" }), HttpStatusCode.Conflict);
        await ProblemAsync(await _auditor.PostAsJsonAsync(Cases, OpenBody(Guid.NewGuid(), null)), HttpStatusCode.BadRequest);
        await ProblemAsync(await _auditor.PostAsJsonAsync(Cases, new { productId = product, kind = "SevereIncident", title = " " }), HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ADecision_NeedsItsReasonOrTime()
    {
        var item = await OpenAsync(await ProductAsync());
        async Task Refused(object body) => await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), body), HttpStatusCode.BadRequest);
        await Refused(new { version = 1, decision = "NotReportable", note = "text" });
        await Refused(new { version = 1, decision = "NotReportable", reason = "Other", note = " " });
        await Refused(new { version = 1, decision = "Reportable" });
        await Refused(new { version = 1, decision = "Reportable", awareAt = Time(5) });
        await Refused(new { version = 1, decision = "Reportable", awareAt = "2026-12-01T10:00:00" });
        await Refused(new { version = 1, decision = "Reportable", awareAt = "yesterday" });
        await ProblemAsync(await _auditor.PostAsJsonAsync(Path(item, "close"), new { version = 1 }), HttpStatusCode.Conflict);

        var decided = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = 1, decision = "Reportable", awareAt = "2026-12-01T11:00:00+01:00" }));
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 10, 0, 0, default), decided.GetProperty("awareAt").GetDateTimeOffset());
        Assert.Equal(new DateTimeOffset(2026, 12, 2, 10, 0, 0, default), decided.GetProperty("next").GetProperty("deadline").GetDateTimeOffset());
    }

    [Fact]
    public async Task CorrectingATime_NeedsAReason_AndKeepsTheOldValue()
    {
        var item = await ReportableAsync(awareHoursAgo: 5);
        var before = item.GetProperty("awareAt").GetDateTimeOffset();
        var body = new { version = Version(item), decision = "Reportable", awareAt = Time(-8), changeReason = (string?)null };
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), body), HttpStatusCode.BadRequest);
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), body with { changeReason = "The mail came earlier" }));

        var newest = item.GetProperty("history").EnumerateArray().First();
        Assert.Equal("The mail came earlier", newest.GetProperty("reason").GetString());
        var change = Assert.Single(newest.GetProperty("changes").EnumerateArray());
        Assert.Equal(before, DateTimeOffset.Parse(change.GetProperty("from").GetString()!));
        var audit = (string)(await ScalarAsync("""SELECT "DetailsJson"::text FROM audit_logs WHERE "Action" = 'CraCase.Decided' ORDER BY "Timestamp" DESC LIMIT 1"""))!;
        Assert.Equal(before, JsonSerializer.Deserialize<JsonElement>(audit).GetProperty("previousAwareAt").GetDateTimeOffset());

        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = Version(item), measureAvailableAt = Time(-2) }));
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = Version(item), measureAvailableAt = Time(-1) }), HttpStatusCode.BadRequest);
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = Version(item), measureAvailableAt = Time(1), changeReason = "x" }), HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task AReportableCase_ClosesWhenEveryStepIsDoneOrHasItsReason()
    {
        var item = await ReportableAsync(awareHoursAgo: 80);
        async Task Refused(string step, object body, HttpStatusCode status = HttpStatusCode.BadRequest) =>
            await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/" + step), body), status);

        await Refused("EarlyWarning", new { version = Version(item), doneAt = Time(-70) });
        await Refused("EarlyWarning", new { version = Version(item), notDoneReason = "no time" });
        await Refused("EarlyWarning", new { version = Version(item), doneAt = Time(-90), reference = "R1" });
        await Refused("EarlyWarning", new { version = Version(item), doneAt = Time(1), reference = "R1" });
        await Refused("UsersInformed", new { version = Version(item), doneAt = Time(-1), notDoneReason = "both" });
        await Refused("UsersInformed", new { version = Version(item) });
        await Refused("FinalReport", new { version = Version(item), doneAt = Time(-1), reference = "R3" }, HttpStatusCode.Conflict);

        item = await StepAsync(item, "EarlyWarning", new { version = Version(item), doneAt = Time(-70), reference = "R1", text = "as sent" });
        Assert.Equal("Done", Step(item, "EarlyWarning").GetProperty("state").GetString());
        item = await StepAsync(item, "Notification", new { version = Version(item), doneAt = Time(-1), reference = "R1" });
        Assert.Equal("DoneLate", Step(item, "Notification").GetProperty("state").GetString());
        Assert.Equal("WaitingForMeasure", Step(item, "FinalReport").GetProperty("state").GetString());
        var open = await ProblemAsync(await _auditor.PostAsJsonAsync(Path(item, "close"), new { version = Version(item) }), HttpStatusCode.Conflict);
        Assert.Contains("Final report, Users informed", open);
        Assert.DoesNotContain("Early warning", open);

        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = Version(item), measureAvailableAt = Time(-3) }));
        item = await StepAsync(item, "FinalReport", new { version = Version(item), doneAt = Time(-1), reference = "R1" });
        // The deadline of the final report counts from this time, so it cannot go away any more.
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = Version(item), measureAvailableAt = (string?)null, changeReason = "x" }), HttpStatusCode.Conflict);
        foreach (var step in new[] { "UsersInformed", "MaintainerInformed", "FixShared", "VulnerabilityPublished" })
            item = await StepAsync(item, step, new { version = Version(item), notDoneReason = "nobody affected" });

        await Refused("UsersInformed", new { version = Version(item), doneAt = Time(-1) });
        item = await StepAsync(item, "UsersInformed", new { version = Version(item), doneAt = Time(-1), changeReason = "They were told after all" });
        item = await ReadAsync(await _auditor.PostAsJsonAsync(Path(item, "close"), new { version = Version(item) }));
        Assert.Equal("Closed", item.GetProperty("status").GetString());

        await Refused("UsersInformed", new { version = Version(item), doneAt = Time(-1), changeReason = "x" }, HttpStatusCode.Conflict);
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "details"), new { version = Version(item), title = "x" }), HttpStatusCode.Conflict);
        await ProblemAsync(await _auditor.PostAsJsonAsync(Path(item, "reopen"), new { version = Version(item) }), HttpStatusCode.BadRequest);
        item = await ReadAsync(await _auditor.PostAsJsonAsync(Path(item, "reopen"), new { version = Version(item), reason = "New facts" }));
        Assert.Equal("Decided", item.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, item.GetProperty("closedAt").ValueKind);
        Assert.Equal("as sent", Step(item, "EarlyWarning").GetProperty("text").GetString());
    }

    [Fact]
    public async Task ASevereIncident_HasOtherSteps_AndNoFixDate()
    {
        var item = await OpenAsync(await ProductAsync(), null, "SevereIncident");
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/UsersInformed"), new { version = 1, notDoneReason = "x" }), HttpStatusCode.Conflict);
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = 1, decision = "Reportable", awareAt = Time(-5) }));
        Assert.Equal("WaitingForNotification", Step(item, "FinalReport").GetProperty("state").GetString());
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version = 2, measureAvailableAt = Time(-1) }), HttpStatusCode.BadRequest);
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/FixShared"), new { version = 2, notDoneReason = "x" }), HttpStatusCode.BadRequest);
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/FinalReport"), new { version = 2, doneAt = Time(-1), reference = "R" }), HttpStatusCode.Conflict);
        item = await StepAsync(item, "Notification", new { version = 2, doneAt = Time(-2), reference = "R" });
        item = await StepAsync(item, "FinalReport", new { version = 3, doneAt = Time(-1), reference = "R" });
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/Notification"), new { version = 4, changeReason = "wrong case" }), HttpStatusCode.Conflict);
    }

    [Theory]
    [InlineData("UsersInformed")]
    [InlineData("EarlyWarning")]
    public async Task ARecordedStep_CanBeTakenBack(string step)
    {
        var item = await StepAsync(await ReportableAsync(), step, new { version = 2, doneAt = Time(-1), reference = "R1" });
        item = await StepAsync(item, step, new { version = 3, changeReason = "Wrong case" });
        Assert.Equal("Open", Step(item, step).GetProperty("state").GetString());
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM cra_case_steps"));
        var newest = item.GetProperty("history").EnumerateArray().First();
        Assert.Contains(newest.GetProperty("changes").EnumerateArray(), c => c.GetProperty("from").GetString() == "R1" && c.GetProperty("to").ValueKind == JsonValueKind.Null);
        await StepAsync(item, step, new { version = 4, doneAt = Time(-1), reference = "R2" });
    }

    [Theory]
    [InlineData("ExploitedVulnerability")]
    [InlineData("SevereIncident")]
    public async Task TheFinalReport_CannotBeOlderThanWhatItsDeadlineCountsFrom(string kind)
    {
        var item = await OpenAsync(await ProductAsync(), null, kind);
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = 1, decision = "Reportable", awareAt = Time(-9) }));
        async Task<HttpResponseMessage> Basis(int version, int hours, string? changeReason = null) => kind == "SevereIncident"
            ? await _auditor.PutAsJsonAsync(Path(item, "steps/Notification"), new { version, doneAt = Time(hours), reference = "R", changeReason })
            : await _auditor.PutAsJsonAsync(Path(item, "measure"), new { version, measureAvailableAt = Time(hours), changeReason });
        await ReadAsync(await Basis(2, -4));
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/FinalReport"), new { version = 3, doneAt = Time(-5), reference = "R" }), HttpStatusCode.BadRequest);
        await StepAsync(item, "FinalReport", new { version = 3, doneAt = Time(-3), reference = "R" });
        await ProblemAsync(await Basis(4, -2, "typo"), HttpStatusCode.Conflict);
        await ReadAsync(await Basis(4, -5, "typo"));
    }

    [Fact]
    public async Task TwoPeopleWhoChangeOneCase_TheSecondIsRefused_AlsoForDifferentSteps()
    {
        var item = await ReportableAsync();
        await StepAsync(item, "UsersInformed", new { version = Version(item), notDoneReason = "nobody affected" });
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/FixShared"), new { version = Version(item), notDoneReason = "x" }), HttpStatusCode.Conflict);

        // At the same moment, both have read the current version.
        var version = Version(item) + 1;
        var answers = await Task.WhenAll(new[] { "FixShared", "MaintainerInformed", "VulnerabilityPublished" }
            .Select(step => _auditor.PutAsJsonAsync(Path(item, "steps/" + step), new { version, notDoneReason = "x" })));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict, HttpStatusCode.Conflict], answers.Select(a => a.StatusCode).Order());
        Assert.Equal(2L, await ScalarAsync("SELECT count(*) FROM cra_case_steps"));
    }

    [Fact]
    public async Task TheDraft_UsesWhatIsKnown_AndNamesWhatIsMissing()
    {
        var project = await SeedProjectAsync();
        await SeedFindingAsync(project, "GHSA-aaaa-bbbb-cccc", ["CVE-2026-1"]);
        var item = await ReportableAsync(await ProductAsync(project));
        Assert.Equal("demo", Assert.Single(item.GetProperty("findings").EnumerateArray()).GetProperty("projectName").GetString());

        async Task<JsonElement> Draft(string step) => await ReadAsync(await _auditor.GetAsync(Path(item, $"steps/{step}/draft")));
        static string[] Missing(JsonElement draft) => [.. draft.GetProperty("fields").EnumerateArray().Where(f => f.GetProperty("isMissing").GetBoolean()).Select(f => f.GetProperty("field").GetString()!)];
        var warning = await Draft("EarlyWarning");
        Assert.Equal(["Summary", "ProductVersion"], Missing(warning));
        Assert.Contains("CVE ID: CVE-2026-1", warning.GetProperty("text").GetString());
        Assert.Contains("Component: lib 1.0.0", warning.GetProperty("text").GetString());

        async Task Refused(Dictionary<string, string> fields) => await ProblemAsync(
            await _auditor.PutAsJsonAsync(Path(item, "details"), new { version = Version(item), fields }), HttpStatusCode.BadRequest);
        await Refused(new() { ["AwareAt"] = "2026-01-01" });
        await Refused(new() { ["RootCause"] = "for incidents only" });
        await Refused(new() { ["Nonsense"] = "x" });
        await Refused(new() { ["ProductVersion"] = new string('x', 256) });
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "details"), new
        {
            version = Version(item), title = "New title", fields = new Dictionary<string, string> { ["Summary"] = "What happened", ["ProductVersion"] = "1.0 to 1.4", ["UserMeasures"] = "Update" }
        }));
        warning = await Draft("EarlyWarning");
        Assert.Empty(Missing(warning));
        Assert.Contains("Title: New title", warning.GetProperty("text").GetString());
        Assert.DoesNotContain("UserMeasures", Missing(await Draft("FinalReport")));
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "details"), new { version = Version(item), fields = new Dictionary<string, string?> { ["Summary"] = " " } }));
        Assert.Equal(["Summary"], Missing(await Draft("EarlyWarning")));
        Assert.Equal(HttpStatusCode.NotFound, (await _auditor.GetAsync(Path(item, "steps/UsersInformed/draft"))).StatusCode);
    }

    [Fact]
    public async Task ADev_SeesNoCaseAndNoProduct()
    {
        var item = await ReportableAsync();
        var path = Path(item, "");
        foreach (var url in new[] { Cases, path, path + "/steps/EarlyWarning/draft", Products, $"{Products}/{item.GetProperty("productId").GetGuid()}" })
            Assert.Equal(HttpStatusCode.Forbidden, (await _dev.GetAsync(url)).StatusCode);
        foreach (var url in new[] { Cases, path + "/close", path + "/reopen", Products })
            Assert.Equal(HttpStatusCode.Forbidden, (await _dev.PostAsJsonAsync(url, new { version = 2 })).StatusCode);
        foreach (var url in new[] { "/decision", "/details", "/measure", "/steps/UsersInformed" })
            Assert.Equal(HttpStatusCode.Forbidden, (await _dev.PutAsJsonAsync(path + url, new { version = 2 })).StatusCode);
    }

    [Fact]
    public async Task TheListOfCases_ShowsTheNextDeadlineFirst()
    {
        var product = await ProductAsync();
        var waiting = await OpenAsync(product, "CVE-2026-1");
        var late = await ReportableAsync(product, 30, "CVE-2026-2");
        var soon = await ReportableAsync(product, 2, "CVE-2026-3");
        var closed = await CloseAsNotReportableAsync(await OpenAsync(product, "CVE-2026-4"));

        var page = await _auditor.GetFromJsonAsync<JsonElement>(Cases);
        Assert.Equal(new[] { late, soon, waiting }.Select(Id), page.GetProperty("items").EnumerateArray().Select(Id));
        Assert.Equal("Overdue", page.GetProperty("items")[0].GetProperty("next").GetProperty("state").GetString());
        page = await _auditor.GetFromJsonAsync<JsonElement>(Cases + "?closed=true");
        Assert.Equal(Id(closed), Id(Assert.Single(page.GetProperty("items").EnumerateArray())));
        page = await _auditor.GetFromJsonAsync<JsonElement>(Cases + "?page=2&pageSize=2");
        Assert.Equal((3, Id(waiting)), (page.GetProperty("totalCount").GetInt32(), Id(Assert.Single(page.GetProperty("items").EnumerateArray()))));
    }

    [Fact]
    public async Task ASignal_IsUnassessedUntilEachProductInScopeHasACaseForThatCve()
    {
        var (inProduct, alone, outside) = (await SeedProjectAsync(), await SeedProjectAsync(), await SeedProjectAsync());
        await SeedSignalAsync(inProduct, "CVE-2026-1", ["CVE-2026-1", "CVE-2026-2", "GHSA-aaaa-bbbb-cccc"]);
        await SeedSignalAsync(inProduct, "CVE-2026-2", ["CVE-2026-1", "CVE-2026-2", "GHSA-aaaa-bbbb-cccc"]);
        await SeedSignalAsync(alone, "CVE-2026-1");
        await SeedSignalAsync(outside, "CVE-2026-1");
        var product = await ProductAsync(inProduct);
        await ProductAsync(outside, "Out", "OutOfScope");
        Assert.Equal([(inProduct, "CVE-2026-1"), (inProduct, "CVE-2026-2"), (alone, "CVE-2026-1")], await UnassessedAsync());

        var item = await OpenAsync(product, "CVE-2026-1");
        Assert.Equal([(inProduct, "CVE-2026-2"), (alone, "CVE-2026-1")], await UnassessedAsync());
        var signals = (await _auditor.GetFromJsonAsync<JsonElement>("/api/v1/exploitation-signals?projectId=" + inProduct)).GetProperty("items").EnumerateArray()
            .ToDictionary(s => s.GetProperty("advisoryId").GetString()!, s => Assert.Single(s.GetProperty("products").EnumerateArray()));
        Assert.Equal(item.GetProperty("number").GetInt32(), signals["CVE-2026-1"].GetProperty("caseNumber").GetInt32());
        Assert.Equal(JsonValueKind.Null, signals["CVE-2026-2"].GetProperty("caseId").ValueKind);

        // A closed case was an assessment too.
        await CloseAsNotReportableAsync(item);
        Assert.Equal([(inProduct, "CVE-2026-2"), (alone, "CVE-2026-1")], await UnassessedAsync());

        // Every ID that belongs to one CVE only finds its case.
        await OpenAsync(product, "ghsa-AAAA-bbbb-cccc");
        Assert.Equal([(alone, "CVE-2026-1")], await UnassessedAsync());
    }

    [Fact]
    public async Task EachDeadlineEvent_IsRecordedOnce_InThePortalAndByMail()
    {
        await AddContactAsync();
        var item = await ReportableAsync(awareHoursAgo: 13);
        Assert.Equal(1, await RunJobAsync());
        Assert.Equal(0, await RunJobAsync());
        await DispatchAsync();
        Assert.Contains($"deadline for case {item.GetProperty("number").GetInt32()}", Assert.Single(_server.Mails).Text);
        Assert.Contains($"https://portal.example.com/compliance?tab=cases&case={Id(item)}", _server.Mails.Single().Text);
        Assert.Contains("Step: Early warning", _server.Mails.Single().Text);

        var notification = Assert.Single(await NotificationsAsync(_auditor));
        Assert.Equal("CraDeadlineNear", notification.GetProperty("kind").GetString());
        Assert.Equal(Id(item), notification.GetProperty("caseId").GetGuid());
        Assert.Empty(await NotificationsAsync(_dev));
        using (var license = Client(AuthRoles.LicenseAuditor)) Assert.Empty(await NotificationsAsync(license));
        using (var appSec = Client(AuthRoles.AppSecAuditor)) Assert.Single(await NotificationsAsync(appSec));

        // Four hours before, then after the deadline. Half of the 72 hours is over by then too.
        Assert.Equal(1, await RunJobAsync(8));
        Assert.Equal(2, await RunJobAsync(24));
        Assert.Equal(0, await RunJobAsync(24));
        await DispatchAsync();
        Assert.Equal(4, _server.Mails.Count);
        Assert.Equal(["CraDeadlineNear", "CraDeadlinePassed"], (await NotificationsAsync(_admin)).Select(n => n.GetProperty("kind").GetString()).Order());
        Assert.Equal(8L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" IN ('CraDeadline', 'EmailReminder') AND "Status" = 'Sent'"""));
    }

    [Fact]
    public async Task AfterACorrection_OldRemindersStop_AndNewOnesStart()
    {
        await AddContactAsync();
        var item = await ReportableAsync(awareHoursAgo: 13);
        Assert.Equal(1, await RunJobAsync());
        var first = item.GetProperty("awareAt").GetDateTimeOffset().ToString("O");
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "Reportable", awareAt = Time(-14), changeReason = "earlier" }));
        await DispatchAsync();
        Assert.Empty(_server.Mails);
        Assert.Empty(await NotificationsAsync(_auditor));

        // Back to the first time: its event was recorded already and counts again.
        Assert.Equal(1, await RunJobAsync());
        var corrected = item.GetProperty("awareAt").GetDateTimeOffset();
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "Reportable", awareAt = first, changeReason = "right after all" }));
        Assert.Equal(0, await RunJobAsync());
        Assert.Single(await NotificationsAsync(_auditor));
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "Reportable", awareAt = corrected.ToString("O"), changeReason = "no" }));

        await StepAsync(item, "EarlyWarning", new { version = Version(item), doneAt = Time(0), reference = "R1" });
        await DispatchAsync();
        Assert.Empty(_server.Mails);
        Assert.Empty(await NotificationsAsync(_auditor));
        Assert.Equal(0, await RunJobAsync());
    }

    [Fact]
    public async Task ACaseThatIsNotReported_HasNoReminders()
    {
        var item = await ReportableAsync(awareHoursAgo: 30);
        await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "Voluntary" }));
        Assert.Equal(0, await RunJobAsync());
    }

    [Fact]
    public async Task TheTextOfACase_StaysOnTheCompliancePage()
    {
        await AddContactAsync();
        var product = await ProductAsync(name: "MARKER-product");
        var item = await ReportableAsync(product, 13, "CVE-2026-99999", "MARKER-title");
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "Reportable", awareAt = Time(-14), note = "MARKER-note", changeReason = "MARKER-reason" }));
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "details"), new { version = Version(item), title = "MARKER-title2", fields = new Dictionary<string, string> { ["Summary"] = "MARKER-summary" } }));
        await ProblemAsync(await _auditor.PutAsJsonAsync(Path(item, "details"), new { version = Version(item), fields = new Dictionary<string, string> { ["ProductVersion"] = "MARKER-" + new string('x', 300) } }), HttpStatusCode.BadRequest);
        item = await StepAsync(item, "UsersInformed", new { version = Version(item), notDoneReason = "MARKER-reason" });
        item = await StepAsync(item, "FixShared", new { version = Version(item), doneAt = Time(-1), reference = "MARKER-ref", text = "MARKER-text" });
        await ReadAsync(await _auditor.GetAsync(Path(item, "steps/EarlyWarning/draft")));
        Assert.Equal(1, await RunJobAsync());
        await DispatchAsync();

        string[] secrets = ["MARKER", "CVE-2026-99999"];
        var places = new Dictionary<string, string>
        {
            ["outbox"] = (string)(await ScalarAsync("SELECT string_agg(o::text, ' ') FROM outbox_messages o"))!,
            // The product is no secret of its own: an Admin manages it, and the audit log says so.
            ["audit"] = (string)(await ScalarAsync("""SELECT string_agg(a::text, ' ') FROM audit_logs a WHERE "EntityType" <> 'Product'"""))!,
            ["notifications"] = JsonSerializer.Serialize(await NotificationsAsync(_admin)),
            ["mail"] = Assert.Single(_server.Mails).Text,
            ["log"] = string.Join('\n', _log.Lines)
        };
        foreach (var (place, text) in places)
        {
            Assert.NotEmpty(text);
            Assert.All(secrets, secret => Assert.False(text.Contains(secret, StringComparison.OrdinalIgnoreCase), $"{secret} is in the {place}"));
        }
        Assert.Contains("MARKER-summary", (await ReadAsync(await _auditor.GetAsync(Path(item, "")))).ToString());
    }

    [Fact]
    public async Task AnExistingDatabase_RoutesTheNewEventToThePortal()
    {
        await ScalarAsync("""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" = 'EmailReminder' THEN 'Email' ELSE 'Unsupported' END) STORED;
            """);
        using (var scope = _app.Services.CreateScope())
            await JobRunner.InitializeAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), CancellationToken.None);
        await ReportableAsync(awareHoursAgo: 13);
        Assert.Equal(1, await RunJobAsync());
        Assert.Equal("Portal", await ScalarAsync("""SELECT "Destination" FROM outbox_messages WHERE "EventType" = 'CraDeadline'"""));
    }

    [Fact]
    public async Task TheJob_CanBeRunByAnAdmin()
    {
        await ReportableAsync(awareHoursAgo: 13);
        Assert.Equal(HttpStatusCode.Accepted, (await _admin.PostAsync("/api/v1/admin/jobs/CraDeadlines/run", null)).StatusCode);
        for (var i = 0; i < 100 && (long)(await ScalarAsync("""SELECT count(*) FROM job_runs WHERE "JobName" = 'CraDeadlines' AND "Status" = 'Succeeded' AND "ItemsProcessed" = 1"""))! == 0; i++)
            await Task.Delay(100);
        Assert.Equal(1L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'CraDeadline'"""));
    }

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"cra-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private static Guid Id(JsonElement item) => item.GetProperty("id").GetGuid();
    private static int Version(JsonElement item) => item.GetProperty("version").GetInt32();
    private static string Path(JsonElement item, string action) => $"{Cases}/{Id(item)}/{action}".TrimEnd('/');
    private static JsonElement Step(JsonElement item, string step) => item.GetProperty("steps").EnumerateArray().Single(s => s.GetProperty("step").GetString() == step);
    private static string Time(int hours) => DateTimeOffset.UtcNow.AddHours(hours).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, HttpStatusCode status = HttpStatusCode.OK)
    {
        Assert.True(status == response.StatusCode, $"{(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<string> ProblemAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(status == response.StatusCode, $"{(int)response.StatusCode}: {text}");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        return text;
    }

    private async Task<Guid> ProductAsync(Guid? project = null, string name = "Product X", string scope = "InScope") => Id(await ReadAsync(
        await _admin.PostAsJsonAsync(Products, new
        {
            name, manufacturer = "Example GmbH", scope, scopeReason = "because", memberStates = new[] { "DE" }, projectIds = project is null ? [] : new[] { project.Value }
        }), HttpStatusCode.Created));

    private static object OpenBody(Guid product, string? advisory, string kind = "ExploitedVulnerability", string title = "A case") =>
        new { productId = product, kind, title, advisoryId = advisory };

    private async Task<JsonElement> OpenAsync(Guid product, string? advisory = "CVE-2026-1", string kind = "ExploitedVulnerability", string title = "A case") =>
        await ReadAsync(await _auditor.PostAsJsonAsync(Cases, OpenBody(product, advisory, kind, title)), HttpStatusCode.Created);

    private async Task<JsonElement> ReportableAsync(Guid? product = null, int awareHoursAgo = 5, string advisory = "CVE-2026-1", string title = "A case")
    {
        var item = await OpenAsync(product ?? await ProductAsync(), advisory, title: title);
        return await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = 1, decision = "Reportable", awareAt = Time(-awareHoursAgo) }));
    }

    private async Task<JsonElement> CloseAsNotReportableAsync(JsonElement item)
    {
        item = await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "decision"), new { version = Version(item), decision = "NotReportable", reason = "CodeNotReachable", note = "never called" }));
        return await ReadAsync(await _auditor.PostAsJsonAsync(Path(item, "close"), new { version = Version(item) }));
    }

    private async Task<JsonElement> StepAsync(JsonElement item, string step, object body) => await ReadAsync(await _auditor.PutAsJsonAsync(Path(item, "steps/" + step), body));

    private async Task<(Guid, string)[]> UnassessedAsync() =>
        [.. (await _auditor.GetFromJsonAsync<JsonElement>("/api/v1/exploitation-signals?unassessed=true")).GetProperty("items").EnumerateArray()
            .Select(s => (s.GetProperty("projectId").GetGuid(), s.GetProperty("advisoryId").GetString()!))];

    private static async Task<JsonElement[]> NotificationsAsync(HttpClient client) => (await client.GetFromJsonAsync<JsonElement[]>("/api/v1/notifications"))!;

    private Task AddContactAsync() => SeedAsync(new EmailContact { Id = Guid.NewGuid(), Name = "Team", Address = "a@example.com", CreatedAt = DateTimeOffset.UtcNow });

    private async Task<int> RunJobAsync(int hoursFromNow = 0)
    {
        using var scope = _app.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<CraDeadlineAlerts>().EnqueueAsync(DateTimeOffset.UtcNow.AddHours(hoursFromNow), default);
    }

    private async Task DispatchAsync()
    {
        using var scope = _app.Services.CreateScope();
        await ScalarAsync("""UPDATE outbox_messages SET "NextAttemptAt" = now() WHERE "Status" = 'Pending'""");
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(default);
    }

    private async Task<Guid> SeedProjectAsync()
    {
        var id = Guid.NewGuid();
        await SeedAsync(new Project { Id = id, Slug = id.ToString("N"), Name = "demo", CreatedAt = DateTimeOffset.UtcNow });
        return id;
    }

    private async Task SeedFindingAsync(Guid project, string externalId, string[]? aliases = null)
    {
        var (package, scan, now) = (Guid.NewGuid(), Guid.NewGuid(), DateTimeOffset.UtcNow);
        await SeedAsync(
            new Package { Id = package, Ecosystem = "npm", Name = "lib", Version = "1.0.0" },
            new Scan { Id = scan, ProjectId = project, Branch = "main", CommitSha = "1", Source = ScanSource.CI, ScannedAt = now, SummaryJson = "{}" },
            new Finding
            {
                Id = Guid.NewGuid(), ProjectId = project, PackageId = package, Type = FindingType.Vulnerability, ExternalId = externalId,
                Aliases = aliases ?? [], Severity = FindingSeverity.High, Status = FindingStatus.Open, FirstSeenAt = now, LastSeenAt = now
            });
        await SeedAsync(new ProjectDependency { ProjectId = project, PackageId = package, LastSeenScanId = scan });
    }

    private int _signals;

    /// <summary>Each signal is older than the one before, so the list has them in this order.</summary>
    private Task SeedSignalAsync(Guid project, string advisory, string[]? ids = null) => SeedAsync(new ExploitationSignal
    {
        Id = Guid.NewGuid(), ProjectId = project, AdvisoryId = advisory, Ids = ids ?? [advisory], Source = ExploitationSignal.CisaKev,
        RaisedAt = DateTimeOffset.UtcNow.AddMinutes(-_signals++)
    });

    private async Task SeedAsync(params object[] entities)
    {
        using var scope = _app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.AddRange(entities);
        await db.SaveChangesAsync();
    }

    private async Task<object?> ScalarAsync(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        return await new NpgsqlCommand(text, sql).ExecuteScalarAsync();
    }

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Enqueue(formatter(state, exception) + exception);
        public void Dispose() { }
    }
}
