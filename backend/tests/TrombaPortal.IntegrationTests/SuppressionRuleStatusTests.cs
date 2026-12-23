using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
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

/// <summary>
/// P4-06: one VEX taxonomy across the suppression APIs, policy sync, register export and CLI import, plus a portal-computed
/// status for every rule (expired, matched or unmatched, overrides the policy gate). Runs in its own schema.
/// </summary>
public sealed class SuppressionRuleStatusTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "supstat_" + Guid.NewGuid().ToString("N");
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
                Id = Guid.NewGuid(), Name = "supstat-test", KeyPrefix = apiKey.Prefix, KeyHash = apiKey.Hash,
                CreatedBy = "test@local", CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        return new Harness(app, app.CreateClient(), apiKey.RawKey);
    }

    private static HttpRequestMessage Req(HttpMethod method, string url, string role, object? body = null, string? apiKey = null)
    {
        var request = new HttpRequestMessage(method, url);
        if (apiKey is null)
        {
            request.Headers.Add(AuthHeaders.DevRole, role);
            request.Headers.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@supstat.test");
        }
        else
        {
            request.Headers.Add(AuthHeaders.ApiKey, apiKey);
        }

        if (body is not null)
        {
            request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        }

        return request;
    }

    private static async Task<T> Ok<T>(Harness h, HttpMethod method, string url, string role, object? body = null, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var response = await h.Client.SendAsync(Req(method, url, role, body));
        Assert.Equal(expected, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private static ScanFindingInput Vuln(string id, FindingSeverity severity, bool kev = false) =>
        new("npm", "lib-" + id.ToLowerInvariant(), "1.0.0", FindingType.Vulnerability, id, severity, IsKev: kev);

    private static ScanFindingInput LicenseFinding(string spdx, FindingSeverity severity) =>
        new("npm", "lib-" + spdx.ToLowerInvariant(), "1.0.0", FindingType.License, spdx, severity);

    private static async Task<HttpResponseMessage> TryUploadAsync(Harness h, string slug, DateTimeOffset at,
        IReadOnlyList<ScanFindingInput> findings, IReadOnlyList<ScanLocalSuppressionInput>? local = null)
    {
        var body = new CreateScanRequest(slug, slug, "main", "https://example.test/" + slug, "main",
            Guid.NewGuid().ToString("N").PadRight(40, '0'), ScanSource.CI, at,
            findings.Select(f => new ScanPackageInput(f.Ecosystem, f.PackageName, f.PackageVersion)).Distinct().ToList(), findings, local, CreateProject: true);
        return await h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/scans", AuthRoles.Pipeline, body, h.ApiKey));
    }

    private static async Task<Guid> UploadAsync(Harness h, string slug, DateTimeOffset at, params ScanFindingInput[] findings)
    {
        var response = await TryUploadAsync(h, slug, at, findings);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<CreateScanResponse>(Json))!.ProjectId;
    }

    private static CreateSuppressionRequest Rule(Guid? projectId, SuppressionTargetType type, string target, SuppressionReasonType reason = SuppressionReasonType.NotExploitable) =>
        new(projectId, type, target, reason, "because", DateTimeOffset.UtcNow.AddDays(30));

    private static async Task<SuppressionResponse> Create(Harness h, CreateSuppressionRequest request) =>
        await Ok<SuppressionResponse>(h, HttpMethod.Post, "/api/v1/suppressions", AuthRoles.Auditor, request, HttpStatusCode.Created);

    private static async Task<List<SuppressionResponse>> List(Harness h, string query = "") =>
        (await Ok<GovernancePagedResponse<SuppressionResponse>>(h, HttpMethod.Get, "/api/v1/suppressions?pageSize=200" + query, AuthRoles.Auditor)).Items.ToList();

    private static SuppressionEvaluation Eval(IEnumerable<SuppressionResponse> rules, Guid id) =>
        rules.Single(r => r.Id == id).Evaluation!;

    [Fact]
    public async Task ReasonsCarryTheirVexKind_OnTheApi_PolicySync_AndTheTaxonomyEndpoint()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var projectId = await UploadAsync(h, "kind-app", DateTimeOffset.UtcNow.AddMinutes(-5), Vuln("CVE-2099-1", FindingSeverity.Low));

        var created = new Dictionary<SuppressionReasonType, SuppressionResponse>();
        foreach (var (reason, _, _) in SuppressionTaxonomy.Mappings)
        {
            created[reason] = await Create(h, Rule(projectId, SuppressionTargetType.Cve, $"CVE-2099-{(int)reason + 10}", reason));
        }

        Assert.Equal("false-positive", created[SuppressionReasonType.FalsePositive].VexKind);
        Assert.Equal("not-affected", created[SuppressionReasonType.NotExploitable].VexKind);
        Assert.Equal("mitigated", created[SuppressionReasonType.Mitigated].VexKind);
        Assert.Equal("risk-accepted", created[SuppressionReasonType.Temporary].VexKind);

        var listed = await List(h);
        Assert.All(listed, s => Assert.Equal(SuppressionTaxonomy.ToVexKind(s.ReasonType), s.VexKind));

        // Policy sync is what the CLI reads: it must carry the kind next to the portal reason.
        using var policyRequest = Req(HttpMethod.Get, "/api/v1/policy?project=kind-app", AuthRoles.Pipeline, apiKey: h.ApiKey);
        var policy = await h.Client.SendAsync(policyRequest);
        Assert.Equal(HttpStatusCode.OK, policy.StatusCode);
        using var doc = JsonDocument.Parse(await policy.Content.ReadAsStringAsync());
        var synced = doc.RootElement.GetProperty("suppressions").EnumerateArray()
            .ToDictionary(s => s.GetProperty("reasonType").GetString()!, s => s.GetProperty("vexKind").GetString()!);
        Assert.Equal("false-positive", synced["FalsePositive"]);
        Assert.Equal("not-affected", synced["NotExploitable"]);
        Assert.Equal("mitigated", synced["Mitigated"]);
        Assert.Equal("risk-accepted", synced["Temporary"]);

        var taxonomy = await Ok<List<SuppressionTaxonomyEntry>>(h, HttpMethod.Get, "/api/v1/suppressions/taxonomy", AuthRoles.Dev);
        Assert.Equal(4, taxonomy.Count);
        Assert.Equal("not-affected", taxonomy.Single(t => t.ReasonType == SuppressionReasonType.NotExploitable).VexKind);
    }

    [Fact]
    public async Task Preview_CountsWhatARuleWouldCover_WithoutSavingIt()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var at = DateTimeOffset.UtcNow.AddMinutes(-10);
        ScanFindingInput Shared(string package) => new("npm", package, "1.0.0", FindingType.Vulnerability, "CVE-2099-1", FindingSeverity.High);
        var a = await UploadAsync(h, "prev-a", at, Shared("one"), Shared("two"), Vuln("CVE-2099-2", FindingSeverity.Low));
        await UploadAsync(h, "prev-b", at, Shared("one"));

        async Task<SuppressionEvaluation> Preview(string query) =>
            await Ok<SuppressionEvaluation>(h, HttpMethod.Get, "/api/v1/suppressions/preview?" + query, AuthRoles.Dev);

        var project = await Preview($"projectId={a}&targetType=Cve&targetValue=cve-2099-1");
        Assert.Equal(2, project.MatchedFindings);
        Assert.Equal(2, project.GateFindings);
        Assert.Equal(3, (await Preview("targetType=Cve&targetValue=CVE-2099-1")).MatchedFindings); // every project
        Assert.Equal(1, (await Preview($"projectId={a}&targetType=Package&targetValue=two@1.0.0")).MatchedFindings);
        Assert.Equal(0, (await Preview($"projectId={a}&targetType=Cve&targetValue=CVE-0")).MatchedFindings);
        Assert.Empty(await List(h));

        var missing = await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/suppressions/preview?targetType=Cve&targetValue=%20", AuthRoles.Dev));
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
    }

    [Fact]
    public async Task EveryRuleGetsAnExpiredMatchedAndGateStatus_ThatTheFiltersAgreeWith()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var at = DateTimeOffset.UtcNow.AddMinutes(-10);
        var a = await UploadAsync(h, "sup-a", at,
            Vuln("CVE-2099-1", FindingSeverity.Critical),
            Vuln("CVE-2099-2", FindingSeverity.Low),
            Vuln("CVE-2099-3", FindingSeverity.Medium, kev: true),
            Vuln("CVE-2099-4", FindingSeverity.Medium),
            LicenseFinding("GPL-3.0", FindingSeverity.High));
        var b = await UploadAsync(h, "sup-b", at, Vuln("CVE-2099-5", FindingSeverity.Low));

        var critical = await Create(h, Rule(a, SuppressionTargetType.Cve, "CVE-2099-1"));
        var low = await Create(h, Rule(a, SuppressionTargetType.Cve, "CVE-2099-2", SuppressionReasonType.Mitigated));
        var kev = await Create(h, Rule(a, SuppressionTargetType.Cve, "CVE-2099-3", SuppressionReasonType.FalsePositive));
        var willResolve = await Create(h, Rule(a, SuppressionTargetType.Cve, "CVE-2099-4"));
        var ghost = await Create(h, Rule(a, SuppressionTargetType.Cve, "CVE-2099-404", SuppressionReasonType.Temporary));
        var globalLower = await Create(h, Rule(null, SuppressionTargetType.Cve, "cve-2099-1"));
        var otherProject = await Create(h, Rule(b, SuppressionTargetType.Cve, "CVE-2099-1"));
        var package = await Create(h, Rule(null, SuppressionTargetType.Package, "lib-cve-2099-2@1.0.0"));
        var wrongVersion = await Create(h, Rule(null, SuppressionTargetType.Package, "npm:lib-cve-2099-2@9.9.9"));
        var license = await Create(h, Rule(null, SuppressionTargetType.License, "gpl-3.0"));
        var pending = await Ok<SuppressionResponse>(h, HttpMethod.Post, "/api/v1/suppressions/request", AuthRoles.Dev,
            new RequestSuppressionRequest(a, SuppressionTargetType.Cve, "CVE-2099-1", SuppressionReasonType.Temporary, "need time", DateTimeOffset.UtcNow.AddDays(7)),
            HttpStatusCode.Created);

        Guid expiredId, rejectedId;
        using (var scope = h.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var expired = new Suppression
            {
                Id = Guid.NewGuid(), ProjectId = a, TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-2099-1",
                ReasonType = SuppressionReasonType.Mitigated, Justification = "old", Status = SuppressionStatus.Approved,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(-2), RequestedBy = "seed", ReviewedBy = "seed", ReviewedAt = DateTimeOffset.UtcNow.AddDays(-30)
            };
            var rejected = new Suppression
            {
                Id = Guid.NewGuid(), ProjectId = a, TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-2099-1",
                ReasonType = SuppressionReasonType.FalsePositive, Justification = "no", Status = SuppressionStatus.Rejected,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(10), RequestedBy = "seed", ReviewedBy = "seed", ReviewedAt = DateTimeOffset.UtcNow
            };
            db.Suppressions.AddRange(expired, rejected);
            await db.SaveChangesAsync();
            (expiredId, rejectedId) = (expired.Id, rejected.Id);
        }

        var rules = await List(h);

        // Matched, with the gate count and the override flag.
        Assert.Equivalent(new SuppressionEvaluation(false, SuppressionMatchState.Matched, 1, 1, true), Eval(rules, critical.Id));
        Assert.Equivalent(new SuppressionEvaluation(false, SuppressionMatchState.Matched, 1, 0, false), Eval(rules, low.Id));
        Assert.True(Eval(rules, kev.Id).OverridesPolicyGate, "a Medium finding on the CISA KEV list still counts as a gate finding");
        Assert.Equal(1, Eval(rules, kev.Id).GateFindings);

        // Scope: a project rule only sees its own project, a global rule sees them all, ids compare ignoring case.
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(rules, otherProject.Id).Match);
        Assert.Equal(SuppressionMatchState.Matched, Eval(rules, globalLower.Id).Match);
        Assert.True(Eval(rules, globalLower.Id).OverridesPolicyGate);

        // Package and license targets, by version and ecosystem.
        Assert.Equal(SuppressionMatchState.Matched, Eval(rules, package.Id).Match);
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(rules, wrongVersion.Id).Match);
        Assert.Equal(SuppressionMatchState.Matched, Eval(rules, license.Id).Match);
        Assert.True(Eval(rules, license.Id).OverridesPolicyGate);
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(rules, ghost.Id).Match);
        Assert.False(Eval(rules, ghost.Id).OverridesPolicyGate);

        // A request awaiting review says what approving it would do, before the auditor decides.
        Assert.Equal(SuppressionStatus.Pending, pending.Status);
        Assert.True(Eval(rules, pending.Id).OverridesPolicyGate);

        // Expired rules still show what they used to cover, but no longer override anything. Rejected rules are not evaluated.
        var expiredEval = Eval(rules, expiredId);
        Assert.True(expiredEval.IsExpired);
        Assert.Equal(SuppressionMatchState.Matched, expiredEval.Match);
        Assert.False(expiredEval.OverridesPolicyGate);
        Assert.Equal(SuppressionMatchState.NotEvaluated, Eval(rules, rejectedId).Match);
        Assert.False(Eval(rules, rejectedId).OverridesPolicyGate);

        // The filters are the same facts, paged.
        var unmatched = (await List(h, "&unmatchedOnly=true")).Select(s => s.Id).Order().ToArray();
        Assert.Equal(new[] { ghost.Id, otherProject.Id, wrongVersion.Id }.Order().ToArray(), unmatched);

        var expiredOnly = await List(h, "&expiredOnly=true");
        Assert.Equal([expiredId], expiredOnly.Select(s => s.Id));

        var overrides = (await List(h, "&gateOverridesOnly=true")).Select(s => s.Id).Order().ToArray();
        Assert.Equal(new[] { critical.Id, kev.Id, globalLower.Id, license.Id, pending.Id }.Order().ToArray(), overrides);

        var scoped = await List(h, $"&unmatchedOnly=true&projectId={a}");
        Assert.Equal([ghost.Id], scoped.Select(s => s.Id));

        var paged = await Ok<GovernancePagedResponse<SuppressionResponse>>(h, HttpMethod.Get,
            "/api/v1/suppressions?gateOverridesOnly=true&pageSize=2&page=2", AuthRoles.Auditor);
        Assert.Equal(5, paged.TotalCount);
        Assert.Equal(2, paged.Items.Count);

        // One rule by id carries the same status.
        var single = await Ok<SuppressionResponse>(h, HttpMethod.Get, $"/api/v1/suppressions/{critical.Id}", AuthRoles.Dev);
        Assert.Equivalent(Eval(rules, critical.Id), single.Evaluation);

        // Once a rescan resolves the findings, the rules that covered them stop matching.
        await UploadAsync(h, "sup-a", DateTimeOffset.UtcNow.AddMinutes(-1),
            Vuln("CVE-2099-1", FindingSeverity.Critical),
            Vuln("CVE-2099-3", FindingSeverity.Medium, kev: true),
            LicenseFinding("GPL-3.0", FindingSeverity.High));
        var afterRescan = await List(h);
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(afterRescan, willResolve.Id).Match);
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(afterRescan, low.Id).Match);
        Assert.Equal(SuppressionMatchState.Unmatched, Eval(afterRescan, package.Id).Match);
        Assert.Equal(SuppressionMatchState.Matched, Eval(afterRescan, critical.Id).Match);
    }

    /// <summary>GOV-03: silence is not an approval, and an unknown number is not a rejection.</summary>
    [Theory]
    [InlineData("""{"comment":"Looks fine"}""")]
    [InlineData("""{"decision":null,"comment":"Looks fine"}""")]
    [InlineData("""{"decision":5,"comment":"Looks fine"}""")]
    public async Task AReviewWithoutAValidDecision_IsRefused_AndDecidesNothing(string body)
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var asked = await Ok<SuppressionResponse>(h, HttpMethod.Post, "/api/v1/suppressions/request", AuthRoles.Dev,
            new RequestSuppressionRequest(null, SuppressionTargetType.Cve, "CVE-2099-1", SuppressionReasonType.Temporary, "need time",
                DateTimeOffset.UtcNow.AddDays(7)), HttpStatusCode.Created);

        var response = await h.Client.SendAsync(Req(HttpMethod.Post, $"/api/v1/suppressions/{asked.Id}/review", AuthRoles.Auditor,
            JsonDocument.Parse(body).RootElement));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Decision must be Approve or Reject.", await response.Content.ReadAsStringAsync());
        var after = await Ok<SuppressionResponse>(h, HttpMethod.Get, $"/api/v1/suppressions/{asked.Id}", AuthRoles.Auditor);
        Assert.Equal((SuppressionStatus.Pending, null), (after.Status, after.ReviewedBy));
    }

    /// <summary>The suppression each finding shows, by finding id. The inbox and the project's own list must agree.</summary>
    private static async Task<Dictionary<string, JsonElement>> Shown(Harness h, Guid projectId)
    {
        async Task<Dictionary<string, JsonElement>> Read(string url) =>
            (await Ok<JsonElement>(h, HttpMethod.Get, url, AuthRoles.Dev)).GetProperty("items").EnumerateArray()
                .ToDictionary(f => f.GetProperty("externalId").GetString()!, f => f.GetProperty("suppression"));

        var inbox = await Read($"/api/v1/findings?projectId={projectId}&pageSize=100");
        var project = await Read($"/api/v1/projects/{projectId}/findings?pageSize=100");
        Assert.Equal(inbox.ToDictionary(f => f.Key, f => f.Value.GetRawText()), project.ToDictionary(f => f.Key, f => f.Value.GetRawText()));
        return inbox;
    }

    private static string? Text(JsonElement suppression, string property) => suppression.GetProperty(property).GetString();

    [Fact]
    public async Task AFindingShowsItsRequest_FromPendingToTheDecision()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var at = DateTimeOffset.UtcNow.AddMinutes(-10);
        var a = await UploadAsync(h, "show-a", at, Vuln("CVE-2099-1", FindingSeverity.High), Vuln("CVE-2099-2", FindingSeverity.High));
        var b = await UploadAsync(h, "show-b", at, Vuln("CVE-2099-1", FindingSeverity.High));
        var expiry = DateTimeOffset.UtcNow.AddDays(7);

        Task<HttpResponseMessage> Ask(Guid? project, string target) => h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/suppressions/request",
            AuthRoles.Dev, new RequestSuppressionRequest(project, SuppressionTargetType.Cve, target, SuppressionReasonType.Temporary, "need time", expiry)));
        Task<SuppressionResponse> Review(string id, SuppressionReviewDecision decision, string comment) => Ok<SuppressionResponse>(h, HttpMethod.Post,
            $"/api/v1/suppressions/{id}/review", AuthRoles.Auditor, new ReviewSuppressionRequest(decision, comment));

        Assert.Equal(JsonValueKind.Null, (await Shown(h, a))["CVE-2099-1"].ValueKind);

        Assert.Equal(HttpStatusCode.Created, (await Ask(a, "CVE-2099-1")).StatusCode);
        var pending = (await Shown(h, a))["CVE-2099-1"];
        Assert.Equal(("Pending", "dev@supstat.test"), (Text(pending, "status"), Text(pending, "requestedBy")));
        Assert.Equal(JsonValueKind.Null, (await Shown(h, a))["CVE-2099-2"].ValueKind);
        Assert.Equal(JsonValueKind.Null, (await Shown(h, b))["CVE-2099-1"].ValueKind);

        // The same request again is refused while the first one waits. Another scope is a different request.
        var duplicate = await Ask(a, " cve-2099-1 ");
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        Assert.Contains("dev@supstat.test", await duplicate.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Created, (await Ask(b, "CVE-2099-1")).StatusCode);

        await Review(Text(pending, "id")!, SuppressionReviewDecision.Reject, "Show the call path first");
        var rejected = (await Shown(h, a))["CVE-2099-1"];
        Assert.Equal(("Rejected", "Show the call path first", "auditor@supstat.test"),
            (Text(rejected, "status"), Text(rejected, "reviewComment"), Text(rejected, "reviewedBy")));

        // A rejected request can be raised again, and the new one takes over.
        Assert.Equal(HttpStatusCode.Created, (await Ask(a, "CVE-2099-1")).StatusCode);
        var second = (await Shown(h, a))["CVE-2099-1"];
        Assert.Equal("Pending", Text(second, "status"));
        await Review(Text(second, "id")!, SuppressionReviewDecision.Approve, "Evidence is fine");
        var approved = (await Shown(h, a))["CVE-2099-1"];
        Assert.Equal(("Approved", "Evidence is fine", false),
            (Text(approved, "status"), Text(approved, "reviewComment"), approved.GetProperty("isExpired").GetBoolean()));
        Assert.Equal(expiry, approved.GetProperty("expiresAt").GetDateTimeOffset(), TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task AFindingShowsTheRuleThatDecidesIt_MatchedLikeTheRegister()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var project = await UploadAsync(h, "pick", DateTimeOffset.UtcNow.AddMinutes(-10),
            Vuln("CVE-2099-1", FindingSeverity.High), Vuln("CVE-2099-2", FindingSeverity.High), Vuln("CVE-2099-3", FindingSeverity.High),
            Vuln("CVE-2099-4", FindingSeverity.High), Vuln("CVE-2099-5", FindingSeverity.High), LicenseFinding("GPL-3.0", FindingSeverity.High));

        Suppression Seed(string note, SuppressionTargetType type, string target, SuppressionStatus status, int expiresInDays, int? reviewedDaysAgo, Guid? scope) => new()
        {
            Id = Guid.NewGuid(), ProjectId = scope, TargetType = type, TargetValue = target, Justification = note, Status = status,
            ReasonType = SuppressionReasonType.Temporary, RequestedBy = "seed", ReviewComment = note,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(expiresInDays),
            ReviewedAt = reviewedDaysAgo is { } days ? DateTimeOffset.UtcNow.AddDays(-days) : null
        };
        using (var scope = h.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Suppressions.AddRange(
                // An approval in force wins over a request and over a later rejection, and the longest one is shown.
                Seed("short approval", SuppressionTargetType.Cve, "CVE-2099-1", SuppressionStatus.Approved, 5, 3, project),
                Seed("long approval", SuppressionTargetType.Cve, "cve-2099-1", SuppressionStatus.Approved, 50, 9, null),
                Seed("extension", SuppressionTargetType.Cve, "CVE-2099-1", SuppressionStatus.Pending, 90, null, project),
                Seed("later no", SuppressionTargetType.Cve, "CVE-2099-1", SuppressionStatus.Rejected, 90, 1, project),
                // With nothing in force or waiting, the latest decision is shown.
                Seed("old no", SuppressionTargetType.Cve, "CVE-2099-2", SuppressionStatus.Rejected, 90, 60, project),
                Seed("lapsed approval", SuppressionTargetType.Cve, "CVE-2099-2", SuppressionStatus.Approved, -1, 30, project),
                // Package and license targets.
                Seed("package version", SuppressionTargetType.Package, "npm:lib-cve-2099-3@1.0.0", SuppressionStatus.Approved, 5, 1, project),
                Seed("other version", SuppressionTargetType.Package, "lib-cve-2099-4@2.0.0", SuppressionStatus.Approved, 5, 1, project),
                Seed("license", SuppressionTargetType.License, "gpl-3.0", SuppressionStatus.Pending, 5, null, null),
                // A request nobody answered in time.
                Seed("unanswered", SuppressionTargetType.Cve, "CVE-2099-5", SuppressionStatus.Pending, -1, null, project));
            await db.SaveChangesAsync();
        }

        var shown = await Shown(h, project);
        (string?, bool) State(string id) => (Text(shown[id], "reviewComment"), shown[id].GetProperty("isExpired").GetBoolean());
        Assert.Equal(("long approval", false), State("CVE-2099-1"));
        Assert.Equal(("lapsed approval", true), State("CVE-2099-2"));
        Assert.Equal(("package version", false), State("CVE-2099-3"));
        Assert.Equal(JsonValueKind.Null, shown["CVE-2099-4"].ValueKind);
        Assert.Equal(("unanswered", true), State("CVE-2099-5"));
        Assert.Equal(("license", false), State("GPL-3.0"));

        // Nobody can wait on a request that ran out, so it does not block a new one.
        await Ok<SuppressionResponse>(h, HttpMethod.Post, "/api/v1/suppressions/request", AuthRoles.Dev,
            new RequestSuppressionRequest(project, SuppressionTargetType.Cve, "CVE-2099-5", SuppressionReasonType.Temporary, "again", DateTimeOffset.UtcNow.AddDays(7)),
            HttpStatusCode.Created);
    }

    private static Task<SuppressionResponse> Request(Harness h, Guid? projectId, string target, int days = 30) =>
        Ok<SuppressionResponse>(h, HttpMethod.Post, "/api/v1/suppressions/request", AuthRoles.Dev,
            Rule(projectId, SuppressionTargetType.Cve, target) with { ExpiresAt = DateTimeOffset.UtcNow.AddDays(days) }, HttpStatusCode.Created);

    private static Task<HttpResponseMessage> ReviewMany(Harness h, object body, string role = AuthRoles.Auditor) =>
        h.Client.SendAsync(Req(HttpMethod.Post, "/api/v1/suppressions/review", role, body));

    [Fact]
    public async Task SeveralRequests_GetOneDecision_AndKeepTheirOwnExpiry()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var project = await UploadAsync(h, "bulk", DateTimeOffset.UtcNow.AddMinutes(-5), Vuln("CVE-1", FindingSeverity.High));
        await UploadAsync(h, "bulk-other", DateTimeOffset.UtcNow.AddMinutes(-5), Vuln("CVE-2", FindingSeverity.High));
        var requests = new[] { await Request(h, project, "CVE-1", 10), await Request(h, null, "CVE-2", 20) };
        var untouched = await Request(h, project, "CVE-3");

        var response = await ReviewMany(h, new { ids = requests.Select(r => r.Id), decision = "Approve", comment = " Reviewed together " });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var rules = (await List(h)).ToDictionary(r => r.Id);
        foreach (var request in requests)
        {
            var rule = rules[request.Id];
            Assert.Equal((SuppressionStatus.Approved, "Reviewed together", "auditor@supstat.test"), (rule.Status, rule.ReviewComment, rule.ReviewedBy));
            Assert.Equal(request.ExpiresAt, rule.ExpiresAt, TimeSpan.FromMilliseconds(1));
        }
        Assert.Equal(SuppressionStatus.Pending, rules[untouched.Id].Status);

        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(requests.Select(r => r.Id.ToString()).Order(),
            (await db.AuditLogs.Where(a => a.Action == "Suppression.Approved").Select(a => a.EntityId).ToListAsync()).Order());
        // One decision covers a project rule and a global one, so findings in both projects are paused.
        var latest = (await db.Set<SlaCheckpoint>().AsNoTracking().ToListAsync()).GroupBy(c => c.FindingId).Select(g => g.MaxBy(c => c.Id)!).ToList();
        Assert.Equal(2, latest.Count);
        Assert.All(latest, c => Assert.NotNull(c.Clock.PausedAt));
    }

    [Fact]
    public async Task SeveralRequests_AreReviewedTogetherOrNotAtAll()
    {
        var h = await StartAsync();
        await using var app = h.App;
        var (open, reviewed, lapsed) = (await Request(h, null, "CVE-1"), await Request(h, null, "CVE-2"), await Request(h, null, "CVE-3"));
        await Ok<SuppressionResponse>(h, HttpMethod.Post, $"/api/v1/suppressions/{reviewed.Id}/review", AuthRoles.Auditor, new { decision = "Approve" });
        using (var scope = app.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Suppressions.Where(s => s.Id == lapsed.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-1)));

        async Task Refused(HttpStatusCode status, string message, object body, string role = AuthRoles.Auditor)
        {
            var response = await ReviewMany(h, body, role);
            Assert.Equal(status, response.StatusCode);
            Assert.Contains(message, await response.Content.ReadAsStringAsync());
        }

        await Refused(HttpStatusCode.Conflict, "CVE-2", new { ids = new[] { open.Id, reviewed.Id }, decision = "Approve" });
        await Refused(HttpStatusCode.BadRequest, "CVE-3", new { ids = new[] { open.Id, lapsed.Id }, decision = "Approve" });
        await Refused(HttpStatusCode.BadRequest, "comment is required", new { ids = new[] { open.Id }, decision = "Reject" });
        await Refused(HttpStatusCode.NotFound, "not found", new { ids = new[] { open.Id, Guid.NewGuid() }, decision = "Approve" });
        await Refused(HttpStatusCode.BadRequest, "between 1 and 100", new { ids = Array.Empty<Guid>(), decision = "Approve" });
        await Refused(HttpStatusCode.BadRequest, "between 1 and 100", new { decision = "Approve" });
        await Refused(HttpStatusCode.BadRequest, "must be Approve or Reject", new { ids = new[] { open.Id } });
        await Refused(HttpStatusCode.BadRequest, "between 1 and 100", new { ids = Enumerable.Range(0, 101).Select(_ => Guid.NewGuid()), decision = "Approve" });
        await Refused(HttpStatusCode.Forbidden, "", new { ids = new[] { open.Id }, decision = "Approve" }, AuthRoles.Dev);
        Assert.Equal(SuppressionStatus.Pending, (await List(h)).Single(r => r.Id == open.Id).Status);

        // A lapsed request can still be rejected, which is how it leaves the queue.
        Assert.Equal(HttpStatusCode.OK, (await ReviewMany(h, new { ids = new[] { open.Id, lapsed.Id }, decision = "Reject", comment = "No" })).StatusCode);
        Assert.Empty(await List(h, "&status=Pending"));
    }

    [Fact]
    public async Task RequestsWithTheSameExpiry_AppearOnExactlyOnePage()
    {
        var h = await StartAsync();
        await using var app = h.App;
        for (var i = 0; i < 12; i++) await Request(h, null, $"CVE-{i}");
        using (var scope = app.Services.CreateScope())
        {
            var expiry = DateTimeOffset.UtcNow.AddDays(30);
            await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Suppressions
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, expiry));
        }

        var seen = new List<Guid>();
        for (var page = 1; page <= 4; page++)
        {
            var result = await Ok<GovernancePagedResponse<SuppressionResponse>>(h, HttpMethod.Get,
                $"/api/v1/suppressions?status=Pending&pageSize=3&page={page}", AuthRoles.Auditor);
            Assert.Equal(12, result.TotalCount);
            seen.AddRange(result.Items.Select(r => r.Id));
        }
        Assert.Equal(seen.Order(), seen);
        Assert.Equal(12, seen.Distinct().Count());
    }

    [Fact]
    public async Task TwoReviewersAtOnce_OnlyOneDecides()
    {
        var h = await StartAsync();
        await using var app = h.App;
        for (var i = 0; i < 5; i++)
        {
            var request = await Request(h, null, $"CVE-{i}");
            var codes = await Task.WhenAll(
                Task.Run(async () => (await ReviewMany(h, new { ids = new[] { request.Id }, decision = "Approve" })).StatusCode),
                Task.Run(async () => (await h.Client.SendAsync(Req(HttpMethod.Post, $"/api/v1/suppressions/{request.Id}/review", AuthRoles.Auditor,
                    new { decision = "Reject", comment = "No" }))).StatusCode));
            Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], codes.Order());
        }
    }

    [Fact]
    public async Task TooManyRulesForAnEvaluatedViewIsAClearError_NotATruncatedList()
    {
        var h = await StartAsync();
        await using var _ = h.App;

        var response = await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/suppressions?unmatchedOnly=true", AuthRoles.Auditor));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode); // far below the cap: no error

        using var scope = h.App.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.Suppressions.AddRange(Enumerable.Range(0, 2001).Select(i => new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Cve, TargetValue = $"CVE-2099-{i}", ReasonType = SuppressionReasonType.Temporary,
            Justification = "bulk", Status = SuppressionStatus.Approved, ExpiresAt = DateTimeOffset.UtcNow.AddDays(1), RequestedBy = "seed"
        }));
        await db.SaveChangesAsync();

        var tooMany = await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/suppressions?unmatchedOnly=true", AuthRoles.Auditor));
        Assert.Equal(HttpStatusCode.BadRequest, tooMany.StatusCode);
        Assert.Contains("narrow", await tooMany.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        // The plain list still pages normally.
        var plain = await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/suppressions?pageSize=5", AuthRoles.Auditor));
        Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
    }

    [Fact]
    public async Task CliImport_TakesAKindOrAReason_RejectsUnknownOrConflictingOnes_AndNeverImportsAStrongerClaimThanItWasGiven()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var future = DateTimeOffset.UtcNow.AddDays(30);
        var findings = new[] { Vuln("CVE-2099-1", FindingSeverity.High) };

        var response = await TryUploadAsync(h, "import-app", DateTimeOffset.UtcNow.AddMinutes(-5), findings,
        [
            new(SuppressionTargetType.Cve, "CVE-L-1", null, "kind only", future, Kind: "not-affected"),
            new(SuppressionTargetType.Cve, "CVE-L-2", "mitigated", "reason only", future),
            new(SuppressionTargetType.Cve, "CVE-L-3", "FalsePositive", "both agree", future, Kind: "FALSE_POSITIVE"),
            new(SuppressionTargetType.Cve, "CVE-L-4", null, "neither", future),
            new(SuppressionTargetType.Cve, "CVE-L-5", null, "risk accepted", future, Kind: "risk-accepted"),
        ]);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var imported = (await List(h, "&search=CVE-L-")).ToDictionary(s => s.TargetValue);
        Assert.All(imported.Values, s => Assert.Equal(SuppressionStatus.Pending, s.Status));
        Assert.Equal(SuppressionReasonType.NotExploitable, imported["CVE-L-1"].ReasonType);
        Assert.Equal("not-affected", imported["CVE-L-1"].VexKind);
        Assert.Equal(SuppressionReasonType.Mitigated, imported["CVE-L-2"].ReasonType);
        Assert.Equal(SuppressionReasonType.FalsePositive, imported["CVE-L-3"].ReasonType);
        Assert.Equal(SuppressionReasonType.Temporary, imported["CVE-L-4"].ReasonType);
        Assert.Equal("risk-accepted", imported["CVE-L-4"].VexKind);
        Assert.Equal(SuppressionReasonType.Temporary, imported["CVE-L-5"].ReasonType);

        var unknown = await TryUploadAsync(h, "import-app", DateTimeOffset.UtcNow, findings,
            [new(SuppressionTargetType.Cve, "CVE-L-9", null, "x", future, Kind: "wontfix")]);
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        Assert.Contains("LocalSuppressions[0].Kind", await unknown.Content.ReadAsStringAsync());

        var conflict = await TryUploadAsync(h, "import-app", DateTimeOffset.UtcNow, findings,
        [
            new(SuppressionTargetType.Cve, "CVE-L-8", "Mitigated", "fine", future),
            new(SuppressionTargetType.Cve, "CVE-L-9", "FalsePositive", "x", future, Kind: "mitigated"),
        ]);
        Assert.Equal(HttpStatusCode.BadRequest, conflict.StatusCode);
        var problem = await conflict.Content.ReadAsStringAsync();
        Assert.Contains("LocalSuppressions[1].Kind", problem);
        Assert.DoesNotContain("LocalSuppressions[0]", problem);

        // The reason text is as strict as the kind: unknown names and numbers (a smuggled enum value) are rejected.
        foreach (var bad in new[] { "Bogus", "99", "0", "Mitigated,FalsePositive" })
        {
            var rejected = await TryUploadAsync(h, "import-app", DateTimeOffset.UtcNow, findings,
                [new(SuppressionTargetType.Cve, "CVE-L-7", bad, "x", future)]);
            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
            Assert.Contains("LocalSuppressions[0].ReasonType", await rejected.Content.ReadAsStringAsync());
        }

        // A rejected upload imports nothing.
        Assert.Empty(await List(h, "&search=CVE-L-9"));
        Assert.Empty(await List(h, "&search=CVE-L-7"));
        Assert.Empty(await List(h, "&search=CVE-L-8"));
    }

    [Fact]
    public async Task TheRegisterExportShowsTheKindAndTheRuleStatus()
    {
        var h = await StartAsync();
        await using var _ = h.App;
        var projectId = await UploadAsync(h, "register-app", DateTimeOffset.UtcNow.AddMinutes(-5), Vuln("CVE-2099-1", FindingSeverity.Critical));
        await Create(h, Rule(projectId, SuppressionTargetType.Cve, "CVE-2099-1", SuppressionReasonType.NotExploitable));
        await Create(h, Rule(projectId, SuppressionTargetType.Cve, "CVE-2099-404", SuppressionReasonType.Temporary));

        var csv = await (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/reports/suppressions/register?format=csv", AuthRoles.Auditor)))
            .Content.ReadAsStringAsync();
        var lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.StartsWith("Id,Scope,TargetType,TargetValue,ReasonType,Status,Justification,RequestedBy,ReviewedBy,ReviewedAt,ReviewComment,ExpiresAt,VexKind,Expired,Match,MatchedFindings,OverridesPolicyGate", lines[0]);
        var matched = lines.Single(l => l.Contains("\"CVE-2099-1\"") || l.Contains(",CVE-2099-1,"));
        Assert.EndsWith("not-affected,false,Matched,1,true", matched.Replace("\"", ""));
        var unmatched = lines.Single(l => l.Contains("CVE-2099-404"));
        Assert.EndsWith("risk-accepted,false,Unmatched,0,false", unmatched.Replace("\"", ""));

        var html = await (await h.Client.SendAsync(Req(HttpMethod.Get, "/api/v1/reports/suppressions/register?format=html", AuthRoles.Auditor)))
            .Content.ReadAsStringAsync();
        Assert.Contains("VEX: not-affected", html);
        Assert.Contains("VEX: risk-accepted", html);
        Assert.Contains("Overrides policy gate", html);
        Assert.Contains("Unmatched", html);
        Assert.Contains("does not prove the rule is safe to remove", html);
    }
}
