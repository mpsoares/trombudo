using System.Text.Json;
using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Hosting;
using TrombaPortal.Modules.Scanning.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed partial class AdvisoryFeedsTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Settings = "/api/v1/integrations/advisory-feeds";
    private const string Details = "/api/v1/advisories/CVE-2025-1234";
    private const string Saved = "synthetic-saved-token";
    private const string Fallback = "synthetic-environment-token";
    private readonly string schema = "advisory_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo keys = Directory.CreateTempSubdirectory("trombudo-test-");
    private string connection = null!;

    // Do not touch the portal's singleton credential, even on a shared test database.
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

    private WebApplicationFactory<Program> Start(Func<HttpRequestMessage, HttpResponseMessage> respond, string env = Fallback,
        Action<IWebHostBuilder>? configure = null)
    {
        var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", keys.FullName);
            builder.UseSetting("GITHUB_TOKEN", env);
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            configure?.Invoke(builder);
            builder.ConfigureServices(services =>
            {
                foreach (var name in new[] { AdvisoryService.ClientName, TeamsWebhookConnector.HttpClientName, AzureDevOpsConnector.HttpClientName, HttpVulnerabilityFeedClient.HttpClientName })
                    services.AddHttpClient(name).ConfigurePrimaryHttpMessageHandler(() => new Stub(respond));
            });
        });
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(schema, new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()).SearchPath);
        return app;
    }

    private static HttpClient Client(WebApplicationFactory<Program> app, string role)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "advisory@test.example");
        return client;
    }

    [Fact]
    public async Task AdminOnly_WriteOnly_ProtectedAcrossRestart_ThenFallsBack()
    {
        var auth = new List<string?>();
        HttpResponseMessage Probe(HttpRequestMessage req)
        {
            Assert.Equal("https://api.github.com/advisories?per_page=1", req.RequestUri!.AbsoluteUri);
            auth.Add(req.Headers.Authorization?.ToString());
            return Json(Array.Empty<object>());
        }

        await using (var app = Start(Probe))
        {
            using var dev = Client(app, AuthRoles.Dev);
            Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync(Settings)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await dev.PutAsJsonAsync(Settings, new { gitHubToken = Saved })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsync(Settings + "/test", null)).StatusCode);
            using var admin = Client(app, AuthRoles.Admin);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync(Settings, new { })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync(Settings,
                new { gitHubToken = Saved, clearSavedToken = true })).StatusCode);
            var result = await admin.PutAsJsonAsync(Settings, new { gitHubToken = Saved });
            result.EnsureSuccessStatusCode();
            var status = await admin.GetStringAsync(Settings);
            Assert.Equal(status, await result.Content.ReadAsStringAsync());
            Assert.DoesNotContain(Saved, status);
            Assert.DoesNotContain(Fallback, status);
            Assert.Equal(new AdvisoryFeedStatus(true, true, false, false), await admin.GetFromJsonAsync<AdvisoryFeedStatus>(Settings));

            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var encrypted = (await db.AdvisoryFeedSettings.SingleAsync()).ProtectedGitHubToken;
            Assert.False(string.IsNullOrEmpty(encrypted));
            Assert.DoesNotContain(Saved, encrypted);
            Assert.DoesNotContain(Saved, (await db.AuditLogs.SingleAsync(a => a.Action == "Integration.AdvisoryFeeds.Updated")).DetailsJson);
            Assert.NotEmpty(keys.GetFiles("*.xml"));
        }
        await using var restarted = Start(Probe);
        using var client = Client(restarted, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync(Settings + "/test", null)).StatusCode);
        (await client.PutAsJsonAsync(Settings, new { clearSavedToken = true })).EnsureSuccessStatusCode();
        Assert.Equal(new AdvisoryFeedStatus(false, true, false, false), await client.GetFromJsonAsync<AdvisoryFeedStatus>(Settings));
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync(Settings + "/test", null)).StatusCode);
        Assert.Equal(new[] { "Bearer " + Saved, "Bearer " + Fallback }, auth);
    }

    [Fact]
    public async Task MergesAliases_RestrictsOutboundAuth_FiltersReferences_AndCaches()
    {
        var calls = 0;
        await using var app = Start(req =>
        {
            calls++;
            if (req.RequestUri!.Host == "api.osv.dev")
            {
                Assert.Null(req.Headers.Authorization);
                Assert.Equal("/v1/vulns/CVE-2025-1234", req.RequestUri.AbsolutePath);
                return Json(new { id = "CVE-2025-1234", aliases = new[] { "GHSA-abcd-1234-5678" },
                    details = "OSV description", published = "2025-02-01T10:00:00Z",
                    references = new[] { new { url = "https://example.test/a" } } });
            }
            Assert.Equal("https://api.github.com/advisories/GHSA-abcd-1234-5678", req.RequestUri.AbsoluteUri);
            Assert.Equal("Bearer " + Fallback, req.Headers.Authorization?.ToString());
            return Json(new { ghsa_id = "GHSA-abcd-1234-5678", cve_id = "CVE-2025-1234",
                summary = "GitHub title", cvss = new { score = 8.3, vector_string = "CVSS:3.1/AV:N" },
                cwes = new[] { new { cwe_id = "CWE-79" } }, updated_at = "2025-02-02T00:00:00Z",
                references = new[] { "javascript:alert(1)", "https://user@example.test/b", "https://example.test/a" } });
        });
        using var dev = Client(app, AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync("/api/v1/advisories/internal-pkg")).StatusCode);
        Assert.Equal(0, calls);
        var details = await dev.GetFromJsonAsync<AdvisoryDetails>(Details);
        Assert.NotNull(details);
        Assert.Equal("GitHub title", details.Summary);
        Assert.Equal("OSV description", details.Description);
        Assert.Equal("GHSA-abcd-1234-5678", Assert.Single(details.Aliases));
        Assert.Equal("CWE-79", Assert.Single(details.Cwes));
        Assert.Equal(8.3m, details.CvssScore);
        Assert.Equal("CVSS:3.1/AV:N", details.CvssVector);
        Assert.NotNull(details.PublishedAt);
        Assert.NotNull(details.ModifiedAt);
        Assert.Equal("https://example.test/a", Assert.Single(details.References));
        Assert.Equal(2, details.Sources.Length);
        Assert.Empty(details.UnavailableSources);
        (await dev.GetAsync(Details.Replace("CVE", "cve"))).EnsureSuccessStatusCode();
        Assert.Equal(2, calls);
    }

    [Theory]
    // GitHub leaves "cvss" empty when an advisory only has a v4 score.
    [InlineData("""{"vector_string":null,"score":null}""", """{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":{"vector_string":"CVSS:4.0/GH","score":8.7}}""", "8.7", "CVSS:4.0/GH")]
    [InlineData("""{"vector_string":"CVSS:3.1/GH","score":7.5}""", """{"cvss_v3":{"vector_string":"CVSS:3.1/GH","score":7.5},"cvss_v4":{"vector_string":"CVSS:4.0/GH","score":8.7}}""", "7.5", "CVSS:3.1/GH")]
    // A score without a vector is GitHub's placeholder. It must not be paired with OSV's vector.
    [InlineData("""{"vector_string":null,"score":0.0}""", """{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":{"vector_string":null,"score":0.0}}""", null, "CVSS:4.0/OSV")]
    public async Task CvssScoreAndVector_ComeFromTheSameRating(string cvss, string severities, string? score, string vector)
    {
        await using var app = Start(req => Json(req.RequestUri!.Host == "api.osv.dev"
            ? new { id = "CVE-2025-1234", aliases = new[] { "GHSA-abcd-1234-5678" }, severity = new[] { new { type = "CVSS_V4", score = "CVSS:4.0/OSV" } } }
            : new { ghsa_id = "GHSA-abcd-1234-5678", cve_id = "CVE-2025-1234",
                cvss = JsonSerializer.Deserialize<JsonElement>(cvss), cvss_severities = JsonSerializer.Deserialize<JsonElement>(severities) }));
        using var dev = Client(app, AuthRoles.Dev);
        var details = await dev.GetFromJsonAsync<AdvisoryDetails>(Details);
        Assert.Equal(score is null ? null : decimal.Parse(score, System.Globalization.CultureInfo.InvariantCulture), details!.CvssScore);
        Assert.Equal(vector, details.CvssVector);
    }

    [Fact]
    public async Task Anonymous_PartialResultsAreRetried_ProviderErrorsAreSanitized()
    {
        var failure = HttpStatusCode.TooManyRequests;
        var partial = true;
        await using var app = Start(req =>
        {
            Assert.Null(req.Headers.Authorization);
            if (partial && req.RequestUri!.Host == "api.osv.dev") return Json(new { id = "CVE-2025-1234" });
            return new HttpResponseMessage(failure) { Content = new StringContent("private upstream error") };
        }, "");
        using var dev = Client(app, AuthRoles.Dev);
        var result = await dev.GetFromJsonAsync<AdvisoryDetails>(Details);
        Assert.Equal("GitHub", Assert.Single(result!.UnavailableSources));
        partial = false;
        var failed = await dev.GetAsync(Details);
        Assert.Equal(HttpStatusCode.BadGateway, failed.StatusCode);
        Assert.DoesNotContain("private upstream error", await failed.Content.ReadAsStringAsync());
        failure = HttpStatusCode.NotFound;
        Assert.Equal(HttpStatusCode.NotFound, (await dev.GetAsync(Details)).StatusCode);
    }

    [Fact]
    public async Task BrokenKeyRing_DoesNotSilentlyUseEnvironmentCredential()
    {
        await using var app = Start(_ => throw new InvalidOperationException("No GitHub request expected"));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.AdvisoryFeedSettings.Add(new() { Id = 1, ProtectedGitHubToken = "unreadable" });
        await db.SaveChangesAsync();
        using var client = Client(app, AuthRoles.Admin);
        var response = await client.PostAsync(Settings + "/test", null);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.DoesNotContain("unreadable", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task MissingOsvRecord_UsesOnlyMatchingGitHubAdvisory()
    {
        await using var app = Start(req =>
        {
            if (req.RequestUri!.Host == "api.osv.dev") return new HttpResponseMessage(HttpStatusCode.NotFound);
            Assert.Equal("?cve_id=CVE-2025-1234", req.RequestUri.Query);
            return Json(new[]
            {
                new { ghsa_id = "GHSA-1111-2222-3333", cve_id = "CVE-2025-9999" },
                new { ghsa_id = "GHSA-abcd-1234-5678", cve_id = "CVE-2025-1234" }
            });
        });
        using var client = Client(app, AuthRoles.Dev);
        var result = await client.GetFromJsonAsync<AdvisoryDetails>(Details);
        Assert.Equal("GitHub", Assert.Single(result!.Sources));
        Assert.Equal("GHSA-abcd-1234-5678", Assert.Single(result.Aliases));
    }

    private static HttpResponseMessage Json(object value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(respond(request));
    }
}
