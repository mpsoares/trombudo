using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>
/// GOV-10: Register of License and Package Decisions (plan/specs/decision-register.md, acceptance criteria 1-12).
/// </summary>
public sealed class DecisionRegisterTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "decreg_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-decreg-test-");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private HttpClient _client = null!;
    private string _apiKey = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            _connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            {
                SearchPath = _schema,
                Pooling = false
            }.ConnectionString;
        }

        await SqlAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("Auth:EnableDevAuth", "true");
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
            foreach (var job in new[]
                     {
                         "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts",
                         "ReportGenerator", "ReportCleanup", "PackageHealthSync",
                         "LicenseEvaluation", "WatchlistSync"
                     })
            {
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            }
        });

        _client = _app.CreateClient();
        var key = ApiKeyHasher.Generate();
        _apiKey = key.RawKey;
        await DbAsync(async db =>
        {
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(),
                Name = "k-" + key.Prefix,
                KeyPrefix = key.Prefix,
                KeyHash = key.Hash,
                CreatedBy = "test@local",
                CreatedAt = DateTimeOffset.UtcNow
            });
            return await db.SaveChangesAsync();
        });
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        _app.Dispose();
        if (_keys.Exists) _keys.Delete(true);
        await SqlAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    private async Task SqlAsync(string sql)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        await new NpgsqlCommand(sql, conn).ExecuteNonQueryAsync();
    }

    private async Task<T> DbAsync<T>(Func<TrombaDbContext, Task<T>> work)
    {
        using var scope = _app.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        object? body = null,
        string role = AuthRoles.Auditor,
        string? user = null,
        string? apiKey = null)
    {
        var req = new HttpRequestMessage(method, path);
        if (apiKey is not null)
        {
            req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        }
        else
        {
            req.Headers.Add(AuthHeaders.DevRole, role);
            req.Headers.Add(AuthHeaders.DevUser, user ?? $"{role.ToLowerInvariant()}@register.test");
        }

        if (body is string rawJson)
        {
            req.Content = new StringContent(rawJson, Encoding.UTF8, "application/json");
        }
        else if (body is not null)
        {
            req.Content = JsonContent.Create(body, body.GetType(), options: Json);
        }

        return await _client.SendAsync(req);
    }

    private async Task<T> CallAsync<T>(
        HttpMethod method,
        string path,
        object? body = null,
        HttpStatusCode expected = HttpStatusCode.OK,
        string role = AuthRoles.Auditor,
        string? user = null,
        string? apiKey = null)
    {
        var resp = await SendAsync(method, path, body, role, user, apiKey);
        var text = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.StatusCode == expected, $"{method} {path}: expected {(int)expected}, got {(int)resp.StatusCode}: {text}");
        return JsonSerializer.Deserialize<T>(text, Json)!;
    }

    private async Task<Guid> CreateProjectWithScanAsync(
        string slug,
        params (string Eco, string Name, string Version, string? License)[] packages)
    {
        var created = await CallAsync<CreatedProject>(
            HttpMethod.Post,
            "/api/v1/projects",
            new { slug, name = slug, defaultBranch = "main", repoUrl = "https://example.test/" + slug },
            HttpStatusCode.Created,
            role: AuthRoles.Admin,
            user: "admin@register.test");

        if (packages.Length > 0)
        {
            var scan = new CreateScanRequest(
                slug, slug, "main", "https://example.test/" + slug, "main",
                Guid.NewGuid().ToString("N").PadRight(40, '0'),
                ScanSource.CI,
                DateTimeOffset.UtcNow,
                packages.Select(p => new ScanPackageInput(p.Eco, p.Name, p.Version, License: p.License)).ToList(),
                [],
                CreateProject: false);
            await CallAsync<CreateScanResponse>(HttpMethod.Post, "/api/v1/scans", scan, HttpStatusCode.Created, apiKey: _apiKey);
        }

        return created.Id;
    }

    private async Task<PackageDecisionResponse> CreatePackageDecisionAsync(
        string eco,
        string namePattern,
        PackageDecisionKind decision,
        string? versionPattern = null,
        Guid? projectId = null,
        string? notes = null,
        string? evidenceRef = null,
        string user = "auditor@register.test")
    {
        var req = new PackageDecisionRequest(eco, namePattern, decision, versionPattern, projectId, notes, evidenceRef);
        var preview = await CallAsync<PackageDecisionPreview>(HttpMethod.Post, "/api/v1/package-decisions/preview", req, user: user);
        return await CallAsync<PackageDecisionResponse>(
            HttpMethod.Post,
            "/api/v1/package-decisions",
            req with { ReviewToken = preview.ReviewToken },
            HttpStatusCode.Created,
            user: user);
    }

    private async Task<RegisterPayload> GetRegisterJsonAsync(string query = "", string role = AuthRoles.Auditor, string? user = null)
    {
        var sep = string.IsNullOrEmpty(query) ? "" : "&" + query.TrimStart('?', '&');
        return await CallAsync<RegisterPayload>(HttpMethod.Get, $"/api/v1/reports/decisions/register?format=json{sep}", role: role, user: user);
    }

    /// <summary>AC 1: Creating, changing or deleting a license policy without a reason is 400 and changes nothing.</summary>
    [Fact]
    public async Task Ac01_LicensePolicyMutationsWithoutValidReason_Return400_AndChangeNothing()
    {
        var tooLong = new string('x', 1001);
        foreach (var badReason in new string?[] { null, "", "   ", "ab", " a ", tooLong })
        {
            var resp = await SendAsync(
                HttpMethod.Post,
                "/api/v1/license-policies",
                new CreateLicensePolicyRequest("GPL-3.0-only", null, LicenseDecision.Denied, badReason));
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }

        Assert.Equal(0, await DbAsync(db => db.LicensePolicies.CountAsync()));

        var created = await CallAsync<LicensePolicyResponse>(
            HttpMethod.Post,
            "/api/v1/license-policies",
            new CreateLicensePolicyRequest("GPL-3.0-only", null, LicenseDecision.Denied, "  Copyleft prohibited  "),
            HttpStatusCode.Created);
        Assert.Equal("Copyleft prohibited", created.Reason);

        foreach (var badReason in new string?[] { null, "", "  ", "ok", tooLong })
        {
            var putResp = await SendAsync(
                HttpMethod.Put,
                $"/api/v1/license-policies/{created.Id}",
                new UpdateLicensePolicyRequest(LicenseDecision.Approved, badReason));
            Assert.Equal(HttpStatusCode.BadRequest, putResp.StatusCode);
        }

        var afterBadPut = await DbAsync(db => db.LicensePolicies.AsNoTracking().SingleAsync(p => p.Id == created.Id));
        Assert.Equal(LicenseDecision.Denied, afterBadPut.Decision);
        Assert.Equal("Copyleft prohibited", afterBadPut.Reason);

        // DELETE without body or Content-Type, or with invalid reason -> 400 and policy remains.
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Delete, $"/api/v1/license-policies/{created.Id}")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Delete, $"/api/v1/license-policies/{created.Id}", "{}")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Delete, $"/api/v1/license-policies/{created.Id}", new DeleteLicensePolicyRequest("no"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Delete, $"/api/v1/license-policies/{created.Id}", new DeleteLicensePolicyRequest(tooLong))).StatusCode);
        Assert.True(await DbAsync(db => db.LicensePolicies.AnyAsync(p => p.Id == created.Id)));
    }

    /// <summary>AC 2: Policy created ReviewRequired, changed to Denied, and deleted gives 2 rows with actors, times, reasons, and deletion reason.</summary>
    [Fact]
    public async Task Ac02_LicensePolicyLifecycle_ProducesTwoEndedRowsWithExactHistoryAndDeletionReason()
    {
        var created = await CallAsync<LicensePolicyResponse>(
            HttpMethod.Post,
            "/api/v1/license-policies",
            new CreateLicensePolicyRequest("AGPL-3.0-only", null, LicenseDecision.ReviewRequired, "Needs legal sign-off"),
            HttpStatusCode.Created,
            user: "alice@audit.test");

        await Task.Delay(25);
        await CallAsync<LicensePolicyResponse>(
            HttpMethod.Put,
            $"/api/v1/license-policies/{created.Id}",
            new UpdateLicensePolicyRequest(LicenseDecision.Denied, "Legal rejected AGPL"),
            HttpStatusCode.OK,
            user: "bob@audit.test");

        await Task.Delay(25);
        var delResp = await SendAsync(
            HttpMethod.Delete,
            $"/api/v1/license-policies/{created.Id}",
            new DeleteLicensePolicyRequest("Superseded by policy v2"),
            user: "carol@audit.test");
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);

        var reg = await GetRegisterJsonAsync("type=LicensePolicy");
        Assert.Equal(2, reg.RowCount);
        Assert.Equal(2, reg.Rows.Count);

        var first = reg.Rows[0];
        var second = reg.Rows[1];

        Assert.Equal(created.Id.ToString(), first.Id);
        Assert.Equal("AGPL-3.0-only", first.Subject);
        Assert.Equal("Global", first.Scope);
        Assert.Equal("ReviewRequired", first.Decision);
        Assert.Equal("alice@audit.test", first.DecidedBy);
        Assert.NotNull(first.DecidedAt);
        Assert.Equal("Needs legal sign-off", first.Reason);
        Assert.Equal("Ended", first.State);
        Assert.Equal("bob@audit.test", first.EndedBy);
        Assert.Equal("Changed", first.EndedHow);
        Assert.Equal("Legal rejected AGPL", first.EndReason);
        Assert.NotNull(first.EndedAt);

        Assert.Equal(created.Id.ToString(), second.Id);
        Assert.Equal("Denied", second.Decision);
        Assert.Equal("bob@audit.test", second.DecidedBy);
        Assert.Equal(first.EndedAt, second.DecidedAt);
        Assert.Equal("Legal rejected AGPL", second.Reason);
        Assert.Equal("Ended", second.State);
        Assert.Equal("carol@audit.test", second.EndedBy);
        Assert.Equal("Deleted", second.EndedHow);
        Assert.Equal("Superseded by policy v2", second.EndReason);
        Assert.NotNull(second.EndedAt);
        Assert.True(second.EndedAt >= second.DecidedAt);
    }

    /// <summary>AC 3: A package decision that was replaced and one that was revoked are both listed, with how they ended.</summary>
    [Fact]
    public async Task Ac03_PackageDecisions_ReplacedAndRevoked_AreBothListedWithEndedHow()
    {
        await CreateProjectWithScanAsync(
            "pkg-hist",
            ("nuget", "Acme.Grid", "1.0.0", "MIT"),
            ("nuget", "Acme.Chart", "1.0.0", "MIT"));

        var gridFirst = await CreatePackageDecisionAsync("nuget", "Acme.Grid", PackageDecisionKind.Approved, notes: "Initial review", evidenceRef: "SEC-10", user: "alice@audit.test");
        var gridSecond = await CreatePackageDecisionAsync("nuget", "Acme.Grid", PackageDecisionKind.Denied, notes: "Replaced by denial", evidenceRef: "SEC-11", user: "bob@audit.test");

        var chartFirst = await CreatePackageDecisionAsync("nuget", "Acme.Chart", PackageDecisionKind.Approved, notes: null, evidenceRef: null, user: "alice@audit.test");
        var revokeResp = await SendAsync(HttpMethod.Delete, $"/api/v1/package-decisions/{chartFirst.Id}", user: "carol@audit.test");
        Assert.Equal(HttpStatusCode.NoContent, revokeResp.StatusCode);

        var reg = await GetRegisterJsonAsync("type=PackageDecision");
        Assert.Equal(3, reg.RowCount);

        var replacedRow = reg.Rows.Single(r => r.Id == gridFirst.Id.ToString());
        Assert.Equal("Ended", replacedRow.State);
        Assert.Equal("Replaced", replacedRow.EndedHow);
        Assert.Equal("bob@audit.test", replacedRow.EndedBy);
        Assert.Equal("Not recorded", replacedRow.EndReason);
        Assert.Equal("Initial review", replacedRow.Reason);
        Assert.Equal("SEC-10", replacedRow.Evidence);
        Assert.Equal("MIT", replacedRow.LicensesAtReview);

        var activeRow = reg.Rows.Single(r => r.Id == gridSecond.Id.ToString());
        Assert.Equal("InForce", activeRow.State);
        Assert.Null(activeRow.EndedHow);

        var revokedRow = reg.Rows.Single(r => r.Id == chartFirst.Id.ToString());
        Assert.Equal("Ended", revokedRow.State);
        Assert.Equal("Revoked", revokedRow.EndedHow);
        Assert.Equal("carol@audit.test", revokedRow.EndedBy);
        Assert.Equal("Not recorded", revokedRow.Reason);
        Assert.Equal("Not recorded", revokedRow.Evidence);
        Assert.Equal("Not recorded", revokedRow.EndReason);
    }

    /// <summary>AC 4: A deleted identification rule is listed with its original reason.</summary>
    [Fact]
    public async Task Ac04_DeletedIdentificationRule_IsListedWithOriginalReason()
    {
        var rule = await CallAsync<LicenseIdentificationRuleResponse>(
            HttpMethod.Post,
            "/api/v1/license-identification-rules",
            new LicenseIdentificationRuleRequest("nuget", "DevExpress.*", "LicenseRef-DevExpress", LicenseCategory.Proprietary, "Commercial enterprise contract", Reference: "PO-2026-88"),
            HttpStatusCode.Created,
            user: "alice@audit.test");

        var delResp = await SendAsync(HttpMethod.Delete, $"/api/v1/license-identification-rules/{rule.Id}", user: "bob@audit.test");
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);

        var reg = await GetRegisterJsonAsync("type=IdentificationRule");
        var row = Assert.Single(reg.Rows);
        Assert.Equal("IdentificationRule", row.Type);
        Assert.Equal(rule.Id.ToString(), row.Id);
        Assert.Equal("Global", row.Scope);
        Assert.Equal("nuget:DevExpress.*@*", row.Subject);
        Assert.Equal("Identified as LicenseRef-DevExpress", row.Decision);
        Assert.Equal("alice@audit.test", row.DecidedBy);
        Assert.Equal("Commercial enterprise contract", row.Reason);
        Assert.Equal("PO-2026-88", row.Evidence);
        Assert.Equal("Ended", row.State);
        Assert.Equal("bob@audit.test", row.EndedBy);
        Assert.Equal("Deleted", row.EndedHow);
        Assert.Equal("Not recorded", row.EndReason);
    }

    /// <summary>AC 5: After a project is deleted, its decisions are listed with its slug, ended by ProjectDeleted.</summary>
    [Fact]
    public async Task Ac05_DeletedProject_DecisionsKeepSlug_AndEndWithProjectDeleted()
    {
        var projId = await CreateProjectWithScanAsync("legacy-billing", ("nuget", "Legacy.Pay", "1.0.0", "MIT"));

        var policy = await CallAsync<LicensePolicyResponse>(
            HttpMethod.Post,
            "/api/v1/license-policies",
            new CreateLicensePolicyRequest("MPL-2.0", projId, LicenseDecision.ReviewRequired, "Billing legal check"),
            HttpStatusCode.Created,
            user: "alice@audit.test");

        var pkgDecision = await CreatePackageDecisionAsync("nuget", "Legacy.Pay", PackageDecisionKind.Approved, projectId: projId, notes: "Approved for billing", user: "alice@audit.test");

        var delProj = await SendAsync(HttpMethod.Delete, $"/api/v1/projects/{projId}", role: AuthRoles.Admin, user: "admin@register.test");
        Assert.Equal(HttpStatusCode.NoContent, delProj.StatusCode);

        var reg = await GetRegisterJsonAsync();
        var polRow = reg.Rows.Single(r => r.Id == policy.Id.ToString());
        Assert.Equal("legacy-billing", polRow.Scope);
        Assert.Equal("Ended", polRow.State);
        Assert.Equal("ProjectDeleted", polRow.EndedHow);
        Assert.Equal("admin@register.test", polRow.EndedBy);
        Assert.NotNull(polRow.EndedAt);
        Assert.Equal("Billing legal check", polRow.Reason);

        var pkgRow = reg.Rows.Single(r => r.Id == pkgDecision.Id.ToString());
        Assert.Equal("legacy-billing", pkgRow.Scope);
        Assert.Equal("Ended", pkgRow.State);
        Assert.Equal("ProjectDeleted", pkgRow.EndedHow);
        Assert.Equal("admin@register.test", pkgRow.EndedBy);
        Assert.NotNull(pkgRow.EndedAt);
        Assert.Equal("Approved for billing", pkgRow.Reason);
    }

    /// <summary>AC 6 + §3.2.6: Pre-migration policy reads "Not recorded" in every format; unreadable audit entry appears as a row.</summary>
    [Fact]
    public async Task Ac06_PreMigrationPolicyReadsNotRecordedInAllFormats_AndUnreadableAuditEntryIsNotSkipped()
    {
        var legacyPolicyId = Guid.NewGuid();
        var corruptEntityId = Guid.NewGuid().ToString();
        await DbAsync(async db =>
        {
            db.LicensePolicies.Add(new LicensePolicy
            {
                Id = legacyPolicyId,
                SpdxId = "MIT",
                ProjectId = null,
                Decision = LicenseDecision.Approved,
                Reason = null,
                UpdatedBy = "legacy-auditor@company.test",
                UpdatedAt = new DateTimeOffset(2025, 6, 1, 10, 0, 0, TimeSpan.Zero)
            });
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "LicensePolicy.Created",
                EntityType = "LicensePolicy",
                EntityId = corruptEntityId,
                Actor = "corrupt-actor@company.test",
                Timestamp = new DateTimeOffset(2025, 7, 1, 12, 0, 0, TimeSpan.Zero),
                DetailsJson = "{}"
            });
            return await db.SaveChangesAsync();
        });

        var json = await GetRegisterJsonAsync();
        var legacyRow = json.Rows.Single(r => r.Id == legacyPolicyId.ToString());
        Assert.Equal("Not recorded", legacyRow.Reason);

        var corruptRow = json.Rows.Single(r => r.Id == corruptEntityId);
        Assert.Equal("corrupt-actor@company.test", corruptRow.DecidedBy);
        Assert.Equal("Details could not be read", corruptRow.Decision);
        Assert.Equal("Details could not be read", corruptRow.Reason);

        var csv = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=csv")).Content.ReadAsStringAsync();
        var csvRows = ParseCsv(csv);
        var csvLegacy = csvRows.Skip(1).Single(r => r[1] == legacyPolicyId.ToString());
        Assert.Equal("Not recorded", csvLegacy[7]);
        var csvCorrupt = csvRows.Skip(1).Single(r => r[1] == corruptEntityId);
        Assert.Equal("Details could not be read", csvCorrupt[4]);

        var html = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=html")).Content.ReadAsStringAsync();
        Assert.Contains(legacyPolicyId.ToString(), html);
        Assert.Contains("Not recorded", html);
        Assert.Contains(corruptEntityId, html);
        Assert.Contains("Details could not be read", html);
    }

    /// <summary>AC 7: 1,200 decisions give 1,200 rows in CSV, HTML and JSON, with the same values and no truncation.</summary>
    [Fact]
    public async Task Ac07_TwelveHundredDecisions_ReturnAll1200RowsIdenticallyAcrossCsvHtmlAndJson()
    {
        var longReason = "Long audit justification: " + new string('R', 850);
        await DbAsync(async db =>
        {
            var baseTime = new DateTimeOffset(2026, 4, 1, 0, 0, 0, TimeSpan.Zero);
            for (var i = 0; i < 400; i++)
            {
                db.LicensePolicies.Add(new LicensePolicy
                {
                    Id = Guid.NewGuid(),
                    SpdxId = $"LicenseRef-Bulk-{i:D4}",
                    Decision = LicenseDecision.Approved,
                    Reason = i == 0 ? longReason : $"Policy reason {i}",
                    UpdatedBy = "bulk@audit.test",
                    UpdatedAt = baseTime.AddMinutes(i)
                });
                db.PackageDecisions.Add(new PackageDecision
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = "npm",
                    NamePattern = $"pkg-{i:D4}",
                    VersionPattern = "1.0.0",
                    Decision = PackageDecisionKind.Approved,
                    LicensesAtReview = ["MIT"],
                    Notes = $"Package note {i}",
                    EvidenceRef = $"EV-{i}",
                    ReviewedBy = "bulk@audit.test",
                    ReviewedAt = baseTime.AddMinutes(400 + i)
                });
                db.LicenseIdentificationRules.Add(new LicenseIdentificationRule
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = "nuget",
                    NamePattern = $"Vendor.Lib{i:D4}.*",
                    LicenseId = $"LicenseRef-Vendor-{i:D4}",
                    Category = LicenseCategory.Proprietary,
                    Reason = $"Rule reason {i}",
                    Reference = $"REF-{i}",
                    CreatedBy = "bulk@audit.test",
                    CreatedAt = baseTime.AddMinutes(800 + i)
                });
            }
            return await db.SaveChangesAsync();
        });

        var json = await GetRegisterJsonAsync();
        Assert.Equal(1200, json.RowCount);
        Assert.Equal(1200, json.Rows.Count);
        Assert.Contains(json.Rows, r => r.Reason == longReason);

        var csvResp = await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=csv");
        Assert.Equal(HttpStatusCode.OK, csvResp.StatusCode);
        var csv = await csvResp.Content.ReadAsStringAsync();
        var csvRows = ParseCsv(csv);
        Assert.Equal(1201, csvRows.Count); // header + 1200 rows
        Assert.Equal(
            ["Type", "Id", "Scope", "Subject", "Decision", "DecidedBy", "DecidedAt", "Reason", "Evidence", "LicensesAtReview", "State", "EndedAt", "EndedBy", "EndedHow", "EndReason"],
            csvRows[0]);

        for (var i = 0; i < 1200; i++)
        {
            var jr = json.Rows[i];
            var cr = csvRows[i + 1];
            Assert.Equal(jr.Type, cr[0]);
            Assert.Equal(jr.Id, cr[1]);
            Assert.Equal(jr.Scope, cr[2]);
            Assert.Equal(jr.Subject, cr[3]);
            Assert.Equal(jr.Decision, cr[4]);
            Assert.Equal(jr.DecidedBy, cr[5]);
            Assert.Equal(jr.Reason, cr[7]);
            Assert.Equal(jr.Evidence ?? "", cr[8]);
            Assert.Equal(jr.LicensesAtReview ?? "", cr[9]);
            Assert.Equal(jr.State, cr[10]);
        }

        var html = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=html")).Content.ReadAsStringAsync();
        var tbodyMatch = Regex.Match(html, "<tbody>(.*?)</tbody>", RegexOptions.Singleline);
        Assert.True(tbodyMatch.Success);
        var trCount = Regex.Matches(tbodyMatch.Groups[1].Value, "<tr>").Count;
        Assert.Equal(1200, trCount);
        Assert.Contains(longReason, html);
    }

    /// <summary>AC 8: state, type, projectId (keeps Global), from, and to each narrow rows; invalid inputs -> 400; unknown project -> 404.</summary>
    [Fact]
    public async Task Ac08_FiltersNarrowRows_ProjectFilterKeepsGlobal_AndInvalidParamsReturn400Or404()
    {
        var projA = await CreateProjectWithScanAsync("proj-a");
        var projB = await CreateProjectWithScanAsync("proj-b");

        await DbAsync(async db =>
        {
            db.LicensePolicies.AddRange(
                new LicensePolicy { Id = Guid.NewGuid(), SpdxId = "MIT", ProjectId = null, Decision = LicenseDecision.Approved, Reason = "Global MIT", UpdatedBy = "a", UpdatedAt = new DateTimeOffset(2026, 1, 10, 0, 0, 0, TimeSpan.Zero) },
                new LicensePolicy { Id = Guid.NewGuid(), SpdxId = "Apache-2.0", ProjectId = projA, Decision = LicenseDecision.Approved, Reason = "Proj A Apache", UpdatedBy = "a", UpdatedAt = new DateTimeOffset(2026, 2, 10, 0, 0, 0, TimeSpan.Zero) },
                new LicensePolicy { Id = Guid.NewGuid(), SpdxId = "ISC", ProjectId = projB, Decision = LicenseDecision.Denied, Reason = "Proj B ISC", UpdatedBy = "a", UpdatedAt = new DateTimeOffset(2026, 3, 10, 0, 0, 0, TimeSpan.Zero) });

            db.PackageDecisions.Add(new PackageDecision
            {
                Id = Guid.NewGuid(),
                ProjectId = projA,
                Ecosystem = "npm",
                NamePattern = "ended-pkg",
                Decision = PackageDecisionKind.Approved,
                LicensesAtReview = ["MIT"],
                Notes = "Old decision",
                ReviewedBy = "a",
                ReviewedAt = new DateTimeOffset(2026, 1, 5, 0, 0, 0, TimeSpan.Zero),
                RevokedBy = "b",
                RevokedAt = new DateTimeOffset(2026, 1, 20, 0, 0, 0, TimeSpan.Zero)
            });

            db.LicenseIdentificationRules.Add(new LicenseIdentificationRule
            {
                Id = Guid.NewGuid(),
                Ecosystem = "nuget",
                NamePattern = "Vendor.*",
                LicenseId = "LicenseRef-Vendor",
                Category = LicenseCategory.Proprietary,
                Reason = "Vendor rule",
                CreatedBy = "a",
                CreatedAt = new DateTimeOffset(2026, 2, 15, 0, 0, 0, TimeSpan.Zero)
            });
            return await db.SaveChangesAsync();
        });

        Assert.Equal(5, (await GetRegisterJsonAsync()).RowCount);
        Assert.Equal(4, (await GetRegisterJsonAsync("state=InForce")).RowCount);
        Assert.Equal(1, (await GetRegisterJsonAsync("state=Ended")).RowCount);

        var lpOnly = await GetRegisterJsonAsync("type=LicensePolicy");
        Assert.Equal(3, lpOnly.RowCount);
        Assert.All(lpOnly.Rows, r => Assert.Equal("LicensePolicy", r.Type));

        var repeatedTypes = await GetRegisterJsonAsync("type=LicensePolicy&type=IdentificationRule");
        Assert.Equal(4, repeatedTypes.RowCount);
        Assert.DoesNotContain(repeatedTypes.Rows, r => r.Type == "PackageDecision");

        // projectId=projA keeps proj-a AND Global rows, excludes proj-b.
        var forProjA = await GetRegisterJsonAsync($"projectId={projA}");
        Assert.Equal(4, forProjA.RowCount);
        Assert.DoesNotContain(forProjA.Rows, r => r.Scope == "proj-b");
        Assert.Contains(forProjA.Rows, r => r.Scope == "Global");
        Assert.Contains(forProjA.Rows, r => r.Scope == "proj-a");

        // Date window [2026-01-12, 2026-01-15]: MIT (global from Jan 10, still in force) + ended-pkg (Jan 5..Jan 20) apply.
        var janWindow = await GetRegisterJsonAsync("from=2026-01-12&to=2026-01-15");
        Assert.Equal(2, janWindow.RowCount);
        Assert.Contains(janWindow.Rows, r => r.Subject == "MIT");
        Assert.Contains(janWindow.Rows, r => r.Subject == "npm:ended-pkg@*");

        // Date window from=2026-02-01 excludes ended-pkg (ended Jan 20).
        var fromFeb = await GetRegisterJsonAsync("from=2026-02-01");
        Assert.Equal(4, fromFeb.RowCount);
        Assert.DoesNotContain(fromFeb.Rows, r => r.Subject == "npm:ended-pkg@*");

        // Validation errors -> 400; unknown project -> 404.
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=pdf")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?type=Suppression")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?state=Pending")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?from=not-a-date")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?from=2026-03-01&to=2026-02-01")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Get, $"/api/v1/reports/decisions/register?projectId={Guid.NewGuid()}")).StatusCode);
    }

    /// <summary>AC 9: A Dev gets 403. The export is in the audit log (with reportType decision-register) and CSV includes metadata headers.</summary>
    [Fact]
    public async Task Ac09_DevGets403_AndExportWritesAuditLogAndCsvHeaders()
    {
        var devResp = await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=json", role: AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.Forbidden, devResp.StatusCode);

        var resp = await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=csv&state=InForce", role: AuthRoles.Auditor, user: "export-auditor@register.test");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.TryGetValues("X-Report-Generated-At", out _));
        Assert.Equal("export-auditor@register.test", resp.Headers.GetValues("X-Report-Generated-By").Single());
        Assert.Equal("0", resp.Headers.GetValues("X-Report-Row-Count").Single());
        Assert.Contains("state=InForce", resp.Headers.GetValues("X-Report-Filters").Single());
        Assert.Contains("inforce", resp.Content.Headers.ContentDisposition?.FileNameStar ?? resp.Content.Headers.ContentDisposition?.FileName ?? "");

        var audit = await DbAsync(db => db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == "Report.Exported" && a.Actor == "export-auditor@register.test"));
        using var auditDoc = JsonDocument.Parse(audit.DetailsJson!);
        var details = auditDoc.RootElement;
        Assert.Equal("decision-register", details.GetProperty("ReportType").GetString());
        Assert.Equal("csv", details.GetProperty("Format").GetString());
        Assert.Equal(0, details.GetProperty("RowCount").GetInt32());
        Assert.Equal("InForce", details.GetProperty("Filters").GetProperty("State").GetString());
    }

    /// <summary>AC 10: A reason starting with = cannot run as a formula in CSV, and &lt;script&gt; is shown as text in HTML.</summary>
    [Fact]
    public async Task Ac10_FormulaAndHtmlInjection_AreNeutralizedInCsvAndHtml()
    {
        const string payload = "=CMD|' /C calc'!A0 <script>alert(1)</script>";
        await CallAsync<LicensePolicyResponse>(
            HttpMethod.Post,
            "/api/v1/license-policies",
            new CreateLicensePolicyRequest("GPL-2.0-only", null, LicenseDecision.Denied, payload),
            HttpStatusCode.Created);

        var csv = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=csv")).Content.ReadAsStringAsync();
        var csvRow = ParseCsv(csv)[1];
        Assert.StartsWith("'=", csvRow[7], StringComparison.Ordinal);

        var html = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=html")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("<script>alert(1)</script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
    }

    /// <summary>AC 11: Every row in force matches a row in the tables, and the other way around, after a random series of decisions.</summary>
    [Fact]
    public async Task Ac11_RandomSeriesOfDecisions_InForceRegisterMatchesLiveTablesExactly()
    {
        var proj1 = await CreateProjectWithScanAsync(
            "rand-one",
            ("npm", "pkg-a", "1.0.0", "MIT"),
            ("npm", "pkg-b", "1.0.0", "MIT"),
            ("npm", "pkg-c", "1.0.0", "MIT"));
        var proj2 = await CreateProjectWithScanAsync(
            "rand-two",
            ("npm", "pkg-a", "1.0.0", "MIT"),
            ("npm", "pkg-b", "1.0.0", "MIT"));

        var rng = new Random(20261227);
        var activePolicies = new List<(Guid Id, Guid? ProjectId, string Spdx)>();
        var activePkgDecisions = new List<(Guid Id, string Name, Guid? ProjectId)>();
        var activeRules = new List<Guid>();
        var spdxSeq = 0;
        var ruleSeq = 0;
        var decisions = new[] { LicenseDecision.Approved, LicenseDecision.ReviewRequired, LicenseDecision.Denied };
        var pkgNames = new[] { "pkg-a", "pkg-b", "pkg-c" };

        for (var step = 0; step < 40; step++)
        {
            var action = rng.Next(7);
            if (action == 0) // Create policy
            {
                var scope = rng.Next(3) switch { 0 => (Guid?)null, 1 => proj1, _ => proj2 };
                var spdx = $"LicenseRef-R{++spdxSeq}";
                var created = await CallAsync<LicensePolicyResponse>(
                    HttpMethod.Post,
                    "/api/v1/license-policies",
                    new CreateLicensePolicyRequest(spdx, scope, decisions[rng.Next(decisions.Length)], $"Random create {step}"),
                    HttpStatusCode.Created);
                activePolicies.Add((created.Id, scope, spdx));
            }
            else if (action == 1 && activePolicies.Count > 0) // Update policy
            {
                var pick = activePolicies[rng.Next(activePolicies.Count)];
                await CallAsync<LicensePolicyResponse>(
                    HttpMethod.Put,
                    $"/api/v1/license-policies/{pick.Id}",
                    new UpdateLicensePolicyRequest(decisions[rng.Next(decisions.Length)], $"Random update {step}"));
            }
            else if (action == 2 && activePolicies.Count > 0) // Delete policy
            {
                var idx = rng.Next(activePolicies.Count);
                var pick = activePolicies[idx];
                var del = await SendAsync(HttpMethod.Delete, $"/api/v1/license-policies/{pick.Id}", new DeleteLicensePolicyRequest($"Random delete {step}"));
                Assert.Equal(HttpStatusCode.NoContent, del.StatusCode);
                activePolicies.RemoveAt(idx);
            }
            else if (action == 3) // Create or replace package decision
            {
                var scope = rng.Next(3) switch { 0 => (Guid?)null, 1 => proj1, _ => proj2 };
                var name = scope == proj2 ? pkgNames[rng.Next(2)] : pkgNames[rng.Next(pkgNames.Length)];
                var kind = rng.Next(2) == 0 ? PackageDecisionKind.Approved : PackageDecisionKind.Denied;
                var created = await CreatePackageDecisionAsync("npm", name, kind, projectId: scope, notes: $"Rand pkg {step}");
                activePkgDecisions.RemoveAll(d => d.Name == name && d.ProjectId == scope);
                activePkgDecisions.Add((created.Id, name, scope));
            }
            else if (action == 4 && activePkgDecisions.Count > 0) // Revoke package decision
            {
                var idx = rng.Next(activePkgDecisions.Count);
                var pick = activePkgDecisions[idx];
                var del = await SendAsync(HttpMethod.Delete, $"/api/v1/package-decisions/{pick.Id}");
                Assert.Equal(HttpStatusCode.NoContent, del.StatusCode);
                activePkgDecisions.RemoveAt(idx);
            }
            else if (action == 5) // Create identification rule
            {
                var seq = ++ruleSeq;
                var rule = await CallAsync<LicenseIdentificationRuleResponse>(
                    HttpMethod.Post,
                    "/api/v1/license-identification-rules",
                    new LicenseIdentificationRuleRequest("nuget", $"Rand{seq}.*", $"LicenseRef-Id{seq}", LicenseCategory.Proprietary, $"Rand rule {step}"),
                    HttpStatusCode.Created);
                activeRules.Add(rule.Id);
            }
            else if (action == 6 && activeRules.Count > 0) // Delete identification rule
            {
                var idx = rng.Next(activeRules.Count);
                var id = activeRules[idx];
                var del = await SendAsync(HttpMethod.Delete, $"/api/v1/license-identification-rules/{id}");
                Assert.Equal(HttpStatusCode.NoContent, del.StatusCode);
                activeRules.RemoveAt(idx);
            }
        }

        // Also delete proj2 to verify cascade-deleted project rows disappear from InForce and move to Ended.
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, $"/api/v1/projects/{proj2}", role: AuthRoles.Admin)).StatusCode);

        var inForceReg = await GetRegisterJsonAsync("state=InForce");
        var expected = await DbAsync(async db =>
        {
            var list = new List<(string Type, string Id, string Decision)>();
            foreach (var p in await db.LicensePolicies.AsNoTracking().ToListAsync())
                list.Add(("LicensePolicy", p.Id.ToString(), p.Decision.ToString()));
            foreach (var d in await db.PackageDecisions.AsNoTracking().Where(d => d.RevokedAt == null).ToListAsync())
                list.Add(("PackageDecision", d.Id.ToString(), d.Decision.ToString()));
            foreach (var r in await db.LicenseIdentificationRules.AsNoTracking().ToListAsync())
                list.Add(("IdentificationRule", r.Id.ToString(), $"Identified as {r.LicenseId}"));
            return list.OrderBy(x => x.Type).ThenBy(x => x.Id).ToList();
        });

        var actual = inForceReg.Rows
            .Select(r => (r.Type, r.Id, r.Decision))
            .OrderBy(x => x.Type)
            .ThenBy(x => x.Id)
            .ToList();

        Assert.Equal(expected, actual);
    }

    /// <summary>AC 12: The answer of GET /api/v1/policy does not contain the reason.</summary>
    [Fact]
    public async Task Ac12_PolicySyncEndpoint_DoesNotContainLicensePolicyReason()
    {
        const string sentinelReason = "INTERNAL-LEGAL-REASON-NEVER-IN-SYNC-84729";
        await CreateProjectWithScanAsync("sync-check");
        await CallAsync<LicensePolicyResponse>(
            HttpMethod.Post,
            "/api/v1/license-policies",
            new CreateLicensePolicyRequest("GPL-3.0-only", null, LicenseDecision.Denied, sentinelReason),
            HttpStatusCode.Created);

        var resp = await SendAsync(HttpMethod.Get, "/api/v1/policy?project=sync-check", apiKey: _apiKey);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var raw = await resp.Content.ReadAsStringAsync();

        Assert.Contains("GPL-3.0-only", raw, StringComparison.Ordinal);
        Assert.DoesNotContain(sentinelReason, raw, StringComparison.Ordinal);
        Assert.DoesNotContain("\"reason\"", raw, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Review fix 1: Accented user name (joão@x.test) exports CSV with 200 OK on real Kestrel.</summary>
    [Fact]
    public async Task Review01_AccentedUserName_CsvExportReturns200OnKestrel_WithAsciiHeader()
    {
        const string accentedEmail = "joão@x.test";
        const string password = "correct-horse-battery-1";
        var now = DateTimeOffset.UtcNow;

        await DbAsync(async db =>
        {
            var user = new User
            {
                Id = Guid.NewGuid(),
                Email = User.NormalizeEmail(accentedEmail),
                DisplayName = "João Auditor",
                AuthProvider = UserAuthProvider.Local,
                Role = UserRole.Auditor,
                IsActive = true,
                MustChangePassword = false,
                SecurityStamp = User.NewSecurityStamp(),
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            };
            user.PasswordHash = new PasswordHasher<User>().HashPassword(user, password);
            db.Users.Add(user);
            return await db.SaveChangesAsync();
        });

        await using var kestrelApp = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "false");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("AUTH_MODE", "Local");
            builder.UseSetting("AUTH_COOKIE_SECURE", "false");
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
            foreach (var job in new[]
                     {
                         "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts",
                         "ReportGenerator", "ReportCleanup", "PackageHealthSync",
                         "LicenseEvaluation", "WatchlistSync"
                     })
            {
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            }
        });
        kestrelApp.UseKestrel(0);
        kestrelApp.StartServer();

        var baseAddress = kestrelApp.ClientOptions.BaseAddress;
        var cookies = new CookieContainer();
        using var handler = new HttpClientHandler { CookieContainer = cookies, UseCookies = true };
        using var http = new HttpClient(handler) { BaseAddress = baseAddress };

        var loginReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new { email = accentedEmail, password })
        };
        loginReq.Headers.Add("Origin", baseAddress.GetLeftPart(UriPartial.Authority));
        var loginResp = await http.SendAsync(loginReq);
        Assert.True(loginResp.StatusCode == HttpStatusCode.OK, $"Login failed: {(int)loginResp.StatusCode} {await loginResp.Content.ReadAsStringAsync()}");

        var csvResp = await http.GetAsync("/api/v1/reports/decisions/register?format=csv");
        Assert.Equal(HttpStatusCode.OK, csvResp.StatusCode);

        var generatedByHeader = csvResp.Headers.GetValues("X-Report-Generated-By").Single();
        Assert.All(generatedByHeader, c => Assert.InRange((int)c, 0x20, 0x7E));
        Assert.Equal(accentedEmail, Uri.UnescapeDataString(generatedByHeader));

        var audit = await DbAsync(db => db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == "Report.Exported" && a.Actor == accentedEmail));
        Assert.Contains("decision-register", audit.DetailsJson);
    }

    /// <summary>Review fix 2: Policy still in force with readable Created then unreadable Updated keeps the first decision ended at the unreadable entry.</summary>
    [Fact]
    public async Task Review02_UnreadablePolicyUpdate_PolicyStillInForce_KeepsFirstDecisionEndedAtUpdateTime()
    {
        var policyId = Guid.NewGuid();
        var t1 = new DateTimeOffset(2026, 5, 1, 10, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 5, 1, 10, 2, 0, TimeSpan.Zero);

        await DbAsync(async db =>
        {
            db.LicensePolicies.Add(new LicensePolicy
            {
                Id = policyId,
                SpdxId = "MIT",
                Decision = LicenseDecision.Denied,
                Reason = "Changed by Bob",
                UpdatedBy = "bob@audit.test",
                UpdatedAt = t2
            });
            db.AuditLogs.AddRange(
                new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Action = "LicensePolicy.Created",
                    EntityType = "LicensePolicy",
                    EntityId = policyId.ToString(),
                    Actor = "alice@audit.test",
                    Timestamp = t1,
                    DetailsJson = JsonSerializer.Serialize(new { spdxId = "MIT", projectId = (Guid?)null, decision = "Approved", reason = "Alice approved" })
                },
                new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Action = "LicensePolicy.Updated",
                    EntityType = "LicensePolicy",
                    EntityId = policyId.ToString(),
                    Actor = "bob@audit.test",
                    Timestamp = t2,
                    DetailsJson = "{}"
                });
            return await db.SaveChangesAsync();
        });

        var reg = await GetRegisterJsonAsync("type=LicensePolicy");

        var aliceRow = reg.Rows.Single(r => r.DecidedBy == "alice@audit.test" && r.Decision == "Approved");
        Assert.Equal("Ended", aliceRow.State);
        Assert.Equal(t1, aliceRow.DecidedAt);
        Assert.Equal(t2, aliceRow.EndedAt);
        Assert.Equal("bob@audit.test", aliceRow.EndedBy);
        Assert.Equal("Changed", aliceRow.EndedHow);
        Assert.Equal("Not recorded", aliceRow.EndReason);

        var unreadableRow = reg.Rows.Single(r => r.Decision == "Details could not be read");
        Assert.Equal(policyId.ToString(), unreadableRow.Id);
        Assert.Equal(t2, unreadableRow.DecidedAt);
        Assert.Equal("bob@audit.test", unreadableRow.DecidedBy);

        var liveRow = reg.Rows.Single(r => r.State == "InForce");
        Assert.Equal("Denied", liveRow.Decision);
        Assert.Equal("bob@audit.test", liveRow.DecidedBy);
    }

    /// <summary>Review fix 3: Policy deleted later with readable Created, unreadable Updated, readable Deleted ends the first decision at the update, not the deletion.</summary>
    [Fact]
    public async Task Review03_UnreadablePolicyUpdate_PolicyDeletedLater_EndsFirstDecisionAtUpdateNotDeletion()
    {
        var policyId = Guid.NewGuid();
        var t1 = new DateTimeOffset(2026, 5, 1, 10, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 5, 1, 10, 2, 0, TimeSpan.Zero);
        var t3 = new DateTimeOffset(2026, 5, 1, 10, 9, 0, TimeSpan.Zero);

        await DbAsync(async db =>
        {
            db.AuditLogs.AddRange(
                new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Action = "LicensePolicy.Created",
                    EntityType = "LicensePolicy",
                    EntityId = policyId.ToString(),
                    Actor = "alice@audit.test",
                    Timestamp = t1,
                    DetailsJson = JsonSerializer.Serialize(new { spdxId = "MIT", projectId = (Guid?)null, decision = "Approved", reason = "Alice approved" })
                },
                new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Action = "LicensePolicy.Updated",
                    EntityType = "LicensePolicy",
                    EntityId = policyId.ToString(),
                    Actor = "bob@audit.test",
                    Timestamp = t2,
                    DetailsJson = "{}"
                },
                new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Action = "LicensePolicy.Deleted",
                    EntityType = "LicensePolicy",
                    EntityId = policyId.ToString(),
                    Actor = "carol@audit.test",
                    Timestamp = t3,
                    DetailsJson = JsonSerializer.Serialize(new { spdxId = "MIT", projectId = (Guid?)null, decision = "Denied", reason = "Cleanup" })
                });
            return await db.SaveChangesAsync();
        });

        var reg = await GetRegisterJsonAsync("type=LicensePolicy");

        var aliceRow = reg.Rows.Single(r => r.DecidedBy == "alice@audit.test" && r.Decision == "Approved");
        Assert.Equal("Ended", aliceRow.State);
        Assert.Equal(t2, aliceRow.EndedAt);
        Assert.Equal("bob@audit.test", aliceRow.EndedBy);
        Assert.Equal("Changed", aliceRow.EndedHow);

        var deletedRow = reg.Rows.Single(r => r.EndedHow == "Deleted");
        Assert.Equal("Denied", deletedRow.Decision);
        Assert.Null(deletedRow.DecidedAt);
        Assert.Equal("Not recorded", deletedRow.DecidedBy);
        Assert.Equal(t3, deletedRow.EndedAt);
        Assert.Equal("carol@audit.test", deletedRow.EndedBy);
        Assert.Equal("Cleanup", deletedRow.EndReason);
    }

    /// <summary>Review fix 4: With no audit entry for the ending, ended decisions read "Not recorded" for EndedHow rather than guessing Revoked or Deleted.</summary>
    [Fact]
    public async Task Review04_NoAuditEntryForEnding_ReadsNotRecorded_NeverGuessesRevokedOrDeleted()
    {
        var endedPkgId = Guid.NewGuid();
        var missingPolicyId = Guid.NewGuid();
        var missingPkgAuditId = Guid.NewGuid();
        var missingRuleId = Guid.NewGuid();
        var t1 = new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 5, 2, 9, 0, 0, TimeSpan.Zero);

        await DbAsync(async db =>
        {
            // 1. Ended package decision in package_decisions with no audit entry.
            db.PackageDecisions.Add(new PackageDecision
            {
                Id = endedPkgId,
                Ecosystem = "npm",
                NamePattern = "mystery-pkg",
                VersionPattern = "1.0.0",
                Decision = PackageDecisionKind.Approved,
                LicensesAtReview = ["MIT"],
                Notes = "Approved directly",
                ReviewedBy = "alice@audit.test",
                ReviewedAt = t1,
                RevokedBy = "bob@audit.test",
                RevokedAt = t2
            });

            // 2. LicensePolicy.Created audit with no live row and no Deleted/Project.Deleted audit.
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "LicensePolicy.Created",
                EntityType = "LicensePolicy",
                EntityId = missingPolicyId.ToString(),
                Actor = "alice@audit.test",
                Timestamp = t1,
                DetailsJson = JsonSerializer.Serialize(new { spdxId = "ISC", projectId = (Guid?)null, decision = "Approved", reason = "Initial" })
            });

            // 3. PackageDecision.Approved audit with no table row and no Revoked/replaces/Project.Deleted audit.
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "PackageDecision.Approved",
                EntityType = "PackageDecision",
                EntityId = missingPkgAuditId.ToString(),
                Actor = "alice@audit.test",
                Timestamp = t1,
                DetailsJson = JsonSerializer.Serialize(new { ecosystem = "npm", namePattern = "gone-pkg", versionPattern = "2.0.0", decision = "Approved", notes = "Gone" })
            });

            // 4. LicenseIdentificationRule.Created audit with no live row and no Deleted audit.
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "LicenseIdentificationRule.Created",
                EntityType = "LicenseIdentificationRule",
                EntityId = missingRuleId.ToString(),
                Actor = "alice@audit.test",
                Timestamp = t1,
                DetailsJson = JsonSerializer.Serialize(new { ecosystem = "nuget", namePattern = "Gone.*", licenseId = "LicenseRef-Gone", reason = "Gone rule" })
            });

            return await db.SaveChangesAsync();
        });

        var reg = await GetRegisterJsonAsync();

        var endedPkg = reg.Rows.Single(r => r.Id == endedPkgId.ToString());
        Assert.Equal("Ended", endedPkg.State);
        Assert.Equal("Not recorded", endedPkg.EndedHow);

        var missingPol = reg.Rows.Single(r => r.Id == missingPolicyId.ToString());
        Assert.Equal("Ended", missingPol.State);
        Assert.Equal("Not recorded", missingPol.EndedHow);
        Assert.Null(missingPol.EndedAt);

        var missingPkg = reg.Rows.Single(r => r.Id == missingPkgAuditId.ToString());
        Assert.Equal("Ended", missingPkg.State);
        Assert.Equal("Not recorded", missingPkg.EndedHow);
        Assert.Null(missingPkg.EndedAt);

        var missingRule = reg.Rows.Single(r => r.Id == missingRuleId.ToString());
        Assert.Equal("Ended", missingRule.State);
        Assert.Equal("Not recorded", missingRule.EndedHow);
        Assert.Null(missingRule.EndedAt);
    }

    /// <summary>Review fix 5: Unknown timestamps show "Not recorded" in CSV and HTML, while decisions in force keep an empty end time.</summary>
    [Fact]
    public async Task Review05_UnknownTimes_ShowNotRecordedInCsvAndHtml_WhileInForceKeepsEmptyEndTime()
    {
        var inForceId = Guid.NewGuid();
        var unknownDecidedAtId = Guid.NewGuid();
        var unknownEndedAtId = Guid.NewGuid();
        var t1 = new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero);

        await DbAsync(async db =>
        {
            // 1. Live InForce policy -> EndedAt must be blank.
            db.LicensePolicies.Add(new LicensePolicy
            {
                Id = inForceId,
                SpdxId = "MIT",
                Decision = LicenseDecision.Approved,
                Reason = "Standard",
                UpdatedBy = "alice@audit.test",
                UpdatedAt = t1
            });

            // 2. Deleted-only audit -> DecidedAt is unknown -> "Not recorded".
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "LicensePolicy.Deleted",
                EntityType = "LicensePolicy",
                EntityId = unknownDecidedAtId.ToString(),
                Actor = "bob@audit.test",
                Timestamp = t1,
                DetailsJson = JsonSerializer.Serialize(new { spdxId = "BSL-1.0", projectId = (Guid?)null, decision = "Denied", reason = "Removed legacy" })
            });

            // 3. Created-only audit missing from live table -> EndedAt is unknown -> "Not recorded".
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = "LicensePolicy.Created",
                EntityType = "LicensePolicy",
                EntityId = unknownEndedAtId.ToString(),
                Actor = "carol@audit.test",
                Timestamp = t1,
                DetailsJson = JsonSerializer.Serialize(new { spdxId = "Zlib", projectId = (Guid?)null, decision = "Approved", reason = "Created legacy" })
            });

            return await db.SaveChangesAsync();
        });

        var csv = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=csv")).Content.ReadAsStringAsync();
        var rows = ParseCsv(csv).Skip(1).ToList();

        var inForceCsv = rows.Single(r => r[1] == inForceId.ToString());
        Assert.Equal("InForce", inForceCsv[10]);
        Assert.Equal("", inForceCsv[11]); // EndedAt stays blank for InForce

        var unknownDecidedCsv = rows.Single(r => r[1] == unknownDecidedAtId.ToString());
        Assert.Equal("Not recorded", unknownDecidedCsv[6]); // DecidedAt
        Assert.Equal("Ended", unknownDecidedCsv[10]);

        var unknownEndedCsv = rows.Single(r => r[1] == unknownEndedAtId.ToString());
        Assert.Equal("Ended", unknownEndedCsv[10]);
        Assert.Equal("Not recorded", unknownEndedCsv[11]); // EndedAt

        var html = await (await SendAsync(HttpMethod.Get, "/api/v1/reports/decisions/register?format=html")).Content.ReadAsStringAsync();
        var trMatches = Regex.Matches(html, "<tr>(.*?)</tr>", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToList();

        var inForceHtmlCells = Regex.Matches(trMatches.Single(tr => tr.Contains(inForceId.ToString())), "<td>(.*?)</td>", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToList();
        Assert.Equal("InForce", inForceHtmlCells[10]);
        Assert.Equal("", inForceHtmlCells[11]);

        var unknownDecidedHtmlCells = Regex.Matches(trMatches.Single(tr => tr.Contains(unknownDecidedAtId.ToString())), "<td>(.*?)</td>", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToList();
        Assert.Equal("Not recorded", unknownDecidedHtmlCells[6]);

        var unknownEndedHtmlCells = Regex.Matches(trMatches.Single(tr => tr.Contains(unknownEndedAtId.ToString())), "<td>(.*?)</td>", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToList();
        Assert.Equal("Ended", unknownEndedHtmlCells[10]);
        Assert.Equal("Not recorded", unknownEndedHtmlCells[11]);
    }

    private static List<string[]> ParseCsv(string csv)
    {
        var rows = new List<string[]>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < csv.Length; i++)
        {
            var c = csv[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < csv.Length && csv[i + 1] == '"')
                    {
                        cell.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    cell.Append(c);
                }
            }
            else if (c == '"')
            {
                inQuotes = true;
            }
            else if (c == ',')
            {
                row.Add(cell.ToString());
                cell.Clear();
            }
            else if (c == '\r')
            {
                // skip CR; LF finishes the line
            }
            else if (c == '\n')
            {
                row.Add(cell.ToString());
                cell.Clear();
                rows.Add([.. row]);
                row.Clear();
            }
            else
            {
                cell.Append(c);
            }
        }

        if (cell.Length > 0 || row.Count > 0)
        {
            row.Add(cell.ToString());
            rows.Add([.. row]);
        }

        return rows;
    }

    private sealed record CreatedProject(Guid Id);

    private sealed record RegisterPayload(
        DateTimeOffset GeneratedAt,
        string GeneratedBy,
        int RowCount,
        JsonElement Filters,
        List<RegisterRow> Rows);

    private sealed record RegisterRow(
        string Type,
        string Id,
        string Scope,
        string Subject,
        string Decision,
        string DecidedBy,
        DateTimeOffset? DecidedAt,
        string Reason,
        string? Evidence,
        string? LicensesAtReview,
        string State,
        DateTimeOffset? EndedAt,
        string? EndedBy,
        string? EndedHow,
        string? EndReason);
}
