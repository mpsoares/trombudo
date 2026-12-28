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
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>
/// AUTH-03: license and security decisions belong to separate roles, and nobody but an Admin approves their own suppression
/// (<c>plan/specs/auditor-roles.md</c>). Runs in its own schema.
/// </summary>
public sealed class AuditorRoleTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
        { Converters = { new JsonStringEnumConverter() } };

    private readonly string schema = "roles_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;
    private WebApplicationFactory<Program> app = null!;
    private HttpClient client = null!;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
                { SearchPath = schema, Pooling = false }.ConnectionString;
        }
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
        app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("Integrations:EnableOutboxWorker", "false");
        });
        client = app.CreateClient();
    }

    public async Task DisposeAsync()
    {
        client.Dispose();
        await app.DisposeAsync();
        keys.Delete(true);
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private Task<HttpResponseMessage> Send(string method, string url, string role, object? body = null, string? user = null)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), url);
        request.Headers.Add(AuthHeaders.DevRole, role);
        request.Headers.Add(AuthHeaders.DevUser, user ?? $"{role.ToLowerInvariant()}@roles.test");
        if (body is not null) request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        return client.SendAsync(request);
    }

    private static readonly Dictionary<string, string[]> Areas = new()
    {
        ["license"] = [AuthRoles.LicenseAuditor, AuthRoles.Auditor, AuthRoles.Admin],
        ["appsec"] = [AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin],
        ["any"] = [AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin],
        ["admin"] = [AuthRoles.Admin]
    };

    [Theory]
    [InlineData("license", "POST /license-policies/simulate", "POST /license-policies", "PUT /license-policies/{id}", "DELETE /license-policies/{id}")]
    [InlineData("license", "POST /license-identification-rules/preview", "POST /license-identification-rules", "DELETE /license-identification-rules/{id}")]
    [InlineData("license", "POST /package-approvals/review", "POST /package-decisions/preview", "POST /package-decisions", "DELETE /package-decisions/{id}")]
    [InlineData("license", "GET /reports/decisions/register")]
    [InlineData("appsec", "GET /cra-cases", "GET /cra-cases/{id}", "POST /cra-cases", "PUT /cra-cases/{id}/decision", "PUT /cra-cases/{id}/details",
        "PUT /cra-cases/{id}/measure", "PUT /cra-cases/{id}/steps/EarlyWarning", "POST /cra-cases/{id}/close", "POST /cra-cases/{id}/reopen", "GET /cra-cases/{id}/steps/EarlyWarning/draft")]
    [InlineData("appsec", "GET /products", "GET /products/{id}", "GET /products/{id}/evidence", "GET /products/{id}/releases",
        "GET /releases/{id}/findings", "GET /releases/{id}/sbom/{id}")]
    [InlineData("appsec", "GET /exploitation-signals", "GET /email/status", "PATCH /system-advisories/{id}", "PUT /sla-policies")]
    [InlineData("appsec", "PUT /projects/{id}/components/classification", "POST /upgrade-campaigns", "PUT /upgrade-campaigns/{id}",
        "POST /upgrade-campaigns/{id}/close", "POST /upgrade-campaigns/{id}/reopen")]
    [InlineData("any", "GET /audit-logs", "POST /suppressions/{id}/review", "POST /suppressions/review", "PUT /suppressions/{id}", "DELETE /suppressions/{id}")]
    [InlineData("admin", "POST /suppressions", "POST /products", "PUT /products/{id}", "DELETE /products/{id}")]
    public async Task EachEndpoint_AcceptsOnlyItsRoles(string area, params string[] endpoints)
    {
        foreach (var endpoint in endpoints)
        {
            var (method, path) = (endpoint.Split(' ')[0], endpoint.Split(' ')[1]);
            foreach (var role in Enum.GetNames<UserRole>())
            {
                var url = "/api/v1" + path.Replace("{id}", Guid.NewGuid().ToString());
                var response = await Send(method, url, role, method is "GET" or "DELETE" ? null : new { });
                Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
                Assert.Equal((endpoint, role, Areas[area].Contains(role)), (endpoint, role, response.StatusCode != HttpStatusCode.Forbidden));
            }
        }
    }

    // ---- suppressions ----------------------------------------------------------------------------------------

    private async Task<Guid> Seed(SuppressionTargetType type, string requestedBy = "dev@roles.test",
        SuppressionStatus status = SuppressionStatus.Pending, string? branch = null)
    {
        var rule = new Suppression
        {
            Id = Guid.NewGuid(), TargetType = type, TargetValue = $"{type}-{Guid.NewGuid():N}", ReasonType = SuppressionReasonType.Mitigated,
            Justification = "because", Status = status, ExpiresAt = DateTimeOffset.UtcNow.AddDays(10), RequestedBy = requestedBy, RequestedFromBranch = branch
        };
        await InDb(async db => { db.Suppressions.Add(rule); await db.SaveChangesAsync(); return 0; });
        return rule.Id;
    }

    private async Task<T> InDb<T>(Func<TrombaDbContext, Task<T>> action)
    {
        using var scope = app.Services.CreateScope();
        return await action(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
    }

    private Task<Suppression?> Read(Guid id) => InDb(db => db.Suppressions.AsNoTracking().FirstOrDefaultAsync(s => s.Id == id));

    private Task<List<string>> AuditOf(params Guid[] ids)
    {
        var keys = ids.Select(i => i.ToString()).ToArray();
        return InDb(db => db.AuditLogs.Where(a => keys.Contains(a.EntityId)).OrderBy(a => a.Timestamp).Select(a => a.DetailsJson!).ToListAsync());
    }

    private static object Put(string status, int days = 20) =>
        new { reasonType = "Mitigated", justification = "changed", expiresAt = DateTimeOffset.UtcNow.AddDays(days), status };

    private static async Task<string> Refused(HttpResponseMessage response, string title)
    {
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(title, problem.GetProperty("title").GetString());
        return problem.GetProperty("detail").GetString()!;
    }

    [Theory]
    [InlineData(AuthRoles.LicenseAuditor, SuppressionTargetType.License)]
    [InlineData(AuthRoles.AppSecAuditor, SuppressionTargetType.Cve)]
    [InlineData(AuthRoles.Auditor, SuppressionTargetType.Cve, SuppressionTargetType.License, SuppressionTargetType.Package)]
    public async Task ASuppression_IsDecidedOnlyInItsArea(string role, params SuppressionTargetType[] own)
    {
        foreach (var type in Enum.GetValues<SuppressionTargetType>())
        {
            var (review, put, delete) = (await Seed(type), await Seed(type), await Seed(type));
            var responses = new[]
            {
                await Send("POST", $"/api/v1/suppressions/{review}/review", role, new { decision = "Approve" }),
                await Send("PUT", $"/api/v1/suppressions/{put}", role, Put("Approved")),
                await Send("DELETE", $"/api/v1/suppressions/{delete}", role)
            };
            if (own.Contains(type))
            {
                Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.NoContent], responses.Select(r => r.StatusCode));
                continue;
            }

            foreach (var response in responses) await Refused(response, "Not your area");
            Assert.Equal(SuppressionStatus.Pending, (await Read(review))!.Status);
            Assert.Equal("because", (await Read(put))!.Justification);
            Assert.NotNull(await Read(delete));
            Assert.Empty(await AuditOf(review, put, delete));
        }
    }

    [Fact]
    public async Task ABulkReviewAcrossAreas_ChangesNothing()
    {
        var (cve, license) = (await Seed(SuppressionTargetType.Cve), await Seed(SuppressionTargetType.License));

        var detail = await Refused(await Send("POST", "/api/v1/suppressions/review", AuthRoles.AppSecAuditor,
            new { ids = new[] { cve, license }, decision = "Approve" }), "Not your area");

        Assert.Contains((await Read(license))!.TargetValue, detail);
        Assert.Contains("a License Auditor, Auditor or Admin", detail);
        Assert.DoesNotContain((await Read(cve))!.TargetValue, detail);
        Assert.Equal(SuppressionStatus.Pending, (await Read(cve))!.Status);
        Assert.Equal(SuppressionStatus.Pending, (await Read(license))!.Status);
        Assert.Empty(await AuditOf(cve, license));
    }

    [Theory]
    [InlineData(AuthRoles.Auditor)]
    [InlineData(AuthRoles.AppSecAuditor)]
    public async Task NobodyApprovesTheirOwnRequest(string role)
    {
        // The name differs only in case.
        const string me = "ann@roles.test";
        var pending = await Seed(SuppressionTargetType.Cve, "Ann@Roles.test");
        var approved = await Seed(SuppressionTargetType.Cve, "Ann@Roles.test", SuppressionStatus.Approved);

        await Refused(await Send("POST", $"/api/v1/suppressions/{pending}/review", role, new { decision = "Approve" }, me), "Own request");
        await Refused(await Send("POST", "/api/v1/suppressions/review", role, new { ids = new[] { pending }, decision = "Approve" }, me), "Own request");
        await Refused(await Send("PUT", $"/api/v1/suppressions/{pending}", role, Put("Approved"), me), "Own request");
        await Refused(await Send("PUT", $"/api/v1/suppressions/{approved}", role, Put("Approved", 300), me), "Own request");
        Assert.Equal(SuppressionStatus.Pending, (await Read(pending))!.Status);
        Assert.Equal("because", (await Read(approved))!.Justification);
        Assert.Empty(await AuditOf(pending, approved));

        Assert.Equal(HttpStatusCode.OK, (await Send("POST", $"/api/v1/suppressions/{pending}/review", role, new { decision = "Reject", comment = "not needed" }, me)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await Send("DELETE", $"/api/v1/suppressions/{approved}", role, user: me)).StatusCode);
    }

    [Fact]
    public async Task ABulkReviewWithAnOwnRequest_ChangesNothing()
    {
        const string me = "ann@roles.test";
        var (mine, other) = (await Seed(SuppressionTargetType.Cve, me), await Seed(SuppressionTargetType.Cve));

        var detail = await Refused(await Send("POST", "/api/v1/suppressions/review", AuthRoles.Auditor,
            new { ids = new[] { mine, other }, decision = "Approve" }, me), "Own request");

        Assert.Contains((await Read(mine))!.TargetValue, detail);
        Assert.DoesNotContain((await Read(other))!.TargetValue, detail);
        Assert.Equal(SuppressionStatus.Pending, (await Read(mine))!.Status);
        Assert.Equal(SuppressionStatus.Pending, (await Read(other))!.Status);
    }

    [Fact]
    public async Task AnAdminMayApproveTheirOwn_AndItIsMarked()
    {
        const string me = "root@roles.test";
        var (review, put, other) = (await Seed(SuppressionTargetType.Package, me), await Seed(SuppressionTargetType.Cve, me), await Seed(SuppressionTargetType.Cve));
        var created = await Send("POST", "/api/v1/suppressions", AuthRoles.Admin, new
        {
            targetType = "Cve", targetValue = "CVE-2099-77", reasonType = "Mitigated", justification = "because", expiresAt = DateTimeOffset.UtcNow.AddDays(5)
        }, me);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send("POST", $"/api/v1/suppressions/{review}/review", AuthRoles.Admin, new { decision = "Approve" }, me)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send("PUT", $"/api/v1/suppressions/{put}", AuthRoles.Admin, Put("Approved"), me)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send("POST", $"/api/v1/suppressions/{other}/review", AuthRoles.Admin, new { decision = "Approve" }, me)).StatusCode);

        foreach (var id in new[] { (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid(), review, put })
            Assert.True(JsonDocument.Parse(Assert.Single(await AuditOf(id))).RootElement.GetProperty("selfApproved").GetBoolean());
        Assert.DoesNotContain("selfApproved", Assert.Single(await AuditOf(other)));
    }

    [Fact]
    public async Task ARequestFromARuleFile_IsNotAnOwnRequest()
    {
        var id = await Seed(SuppressionTargetType.Cve, "ann@roles.test", branch: "main");
        Assert.Equal(HttpStatusCode.OK, (await Send("POST", $"/api/v1/suppressions/{id}/review", AuthRoles.Auditor, new { decision = "Approve" }, "ann@roles.test")).StatusCode);
    }

    [Fact]
    public async Task AMissingSuppression_IsNotFound_BeforeAnyRefusal()
    {
        var license = await Seed(SuppressionTargetType.License);
        Assert.Equal(HttpStatusCode.NotFound, (await Send("POST", "/api/v1/suppressions/review", AuthRoles.AppSecAuditor,
            new { ids = new[] { license, Guid.NewGuid() }, decision = "Approve" })).StatusCode);
    }

    [Fact]
    public async Task ARequestApprovedDuringTheOwnersChange_IsNotChanged()
    {
        const string me = "ann@roles.test";
        var id = await Seed(SuppressionTargetType.Cve, me);
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await using var approval = await db.Database.BeginTransactionAsync();
        await db.Suppressions.Where(s => s.Id == id).ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, SuppressionStatus.Approved));

        // Without a status, so that it is no approval while the request is still pending.
        var change = Send("PUT", $"/api/v1/suppressions/{id}", AuthRoles.Auditor,
            new { reasonType = "Mitigated", justification = "changed", expiresAt = DateTimeOffset.UtcNow.AddDays(300) }, me);
        for (var i = 0; ; i++)
        {
            Assert.True(i < 200, "The change did not wait for the approval.");
            if (await InDb(d => d.Database.SqlQuery<int>($"""
                    SELECT count(*)::int AS "Value" FROM pg_stat_activity
                    WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%suppressions%'
                    """).SingleAsync()) > 0) break;
            await Task.Delay(50);
        }
        await approval.CommitAsync();

        await Refused(await change, "Own request");
        Assert.Equal("because", (await Read(id))!.Justification);
    }

    // ---- audit log -------------------------------------------------------------------------------------------

    [Fact]
    public async Task CasesStayOutOfTheAuditLog_ForALicenseAuditor()
    {
        const string actor = "audit-areas@roles.test";
        var caseId = Guid.NewGuid().ToString();
        AuditLog Entry(string type, string action, string id) => new()
        {
            Id = Guid.NewGuid(), Actor = actor, Action = action, EntityType = type, EntityId = id, DetailsJson = "{}", Timestamp = DateTimeOffset.UtcNow
        };
        await InDb(async db =>
        {
            db.AuditLogs.AddRange(Entry(nameof(CraCase), "CraCase.Opened", caseId), Entry(nameof(ExploitationSignal), "ExploitationSignal.Raised", "2"),
                Entry("LicensePolicy", "LicensePolicy.Created", "3"));
            return await db.SaveChangesAsync();
        });
        async Task<(int Rows, int Total)> Count(string role, string filter)
        {
            var response = await Send("GET", $"/api/v1/audit-logs?actor={actor}{filter}", role);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var page = await response.Content.ReadFromJsonAsync<JsonElement>();
            return (page.GetProperty("items").GetArrayLength(), page.GetProperty("totalCount").GetInt32());
        }

        Assert.Equal((1, 1), await Count(AuthRoles.LicenseAuditor, ""));
        foreach (var filter in new[] { "&entityType=CraCase", "&action=CraCase", $"&entityId={caseId}", "&entityType=ExploitationSignal" })
        {
            Assert.Equal((0, 0), await Count(AuthRoles.LicenseAuditor, filter));
            Assert.Equal((1, 1), await Count(AuthRoles.AppSecAuditor, filter));
        }
        foreach (var role in new[] { AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin })
            Assert.Equal((3, 3), await Count(role, ""));
    }
}
