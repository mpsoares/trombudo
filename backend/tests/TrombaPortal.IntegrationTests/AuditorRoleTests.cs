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
}
