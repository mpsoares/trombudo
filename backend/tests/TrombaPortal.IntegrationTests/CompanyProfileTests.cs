using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/company-profile.md</c>. Runs in a schema of its own, because there is only one profile per database.</summary>
public sealed class CompanyProfileTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Route = "/api/v1/company-profile";

    private readonly string _schema = "company_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private HttpClient _admin = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "CraDeadlines" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
        });
        _admin = Client(AuthRoles.Admin);
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        await ExecuteAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task AnAdmin_SavesTheDetails_AndEveryRoleReadsThem()
    {
        Assert.Equal(JsonValueKind.Null, (await ReadAsync(_admin)).GetProperty("name").ValueKind);

        (await _admin.PutAsJsonAsync(Route, new { name = " Example GmbH ", website = "https://example.com" })).EnsureSuccessStatusCode();
        (await _admin.PutAsJsonAsync(Route, new { name = "Example AG", website = " ", contactEmail = "Security@example.com" })).EnsureSuccessStatusCode();

        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.Auditor, AuthRoles.Admin })
        {
            var profile = await ReadAsync(Client(role));
            Assert.Equal("Example AG", profile.GetProperty("name").GetString());
            Assert.Equal(JsonValueKind.Null, profile.GetProperty("website").ValueKind);
            Assert.Equal("Security@example.com", profile.GetProperty("contactEmail").GetString());
            Assert.Equal("company-admin@test.example", profile.GetProperty("updatedBy").GetString());
        }

        using var scope = _app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(1, await db.CompanyProfiles.CountAsync());
        var entries = await db.AuditLogs.Where(a => a.Action == "CompanyProfile.Updated").OrderBy(a => a.Timestamp).Select(a => a.DetailsJson).ToListAsync();
        Assert.Equal(2, entries.Count);
        using var change = JsonDocument.Parse(entries[1]);
        Assert.Equal("Example GmbH", change.RootElement.GetProperty("before").GetProperty("name").GetString());
        Assert.Equal("Example AG", change.RootElement.GetProperty("after").GetProperty("name").GetString());
    }

    [Theory]
    [InlineData(AuthRoles.Dev)]
    [InlineData(AuthRoles.Auditor)]
    public async Task OtherRoles_CannotChangeTheDetails(string role) =>
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(role).PutAsJsonAsync(Route, new { name = "X", website = "https://example.com" })).StatusCode);

    [Theory]
    [InlineData(" ", "https://example.com", null, "name")]
    [InlineData("X", null, " ", "contactEmail")]
    [InlineData("X", "https://example.com", "no address", "contactEmail")]
    [InlineData("X", null, "Team <a@example.com>", "contactEmail")]
    [InlineData("X", null, "a@example.com,b@example.com", "contactEmail")]
    [InlineData("X", "example.com", null, "website")]
    [InlineData("X", "ftp://example.com", null, "website")]
    [InlineData("X", "javascript:alert(1)", "a@example.com", "website")]
    [InlineData("X", "https://user:secret@example.com", null, "website")]
    public async Task InvalidDetails_AreRefusedOnTheRightField(string name, string? website, string? contactEmail, string field)
    {
        var response = await _admin.PutAsJsonAsync(Route, new { name, website, contactEmail });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var errors = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("errors");
        Assert.Equal([field], errors.EnumerateObject().Select(e => e.Name));
        Assert.Equal(JsonValueKind.Null, (await ReadAsync(_admin)).GetProperty("name").ValueKind);
    }

    private static Task<JsonElement> ReadAsync(HttpClient client) => client.GetFromJsonAsync<JsonElement>(Route);

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"company-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private async Task ExecuteAsync(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(text, sql).ExecuteNonQueryAsync();
    }
}
