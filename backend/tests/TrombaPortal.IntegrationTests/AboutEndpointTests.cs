using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Api;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>UX-02: GET /api/v1/about auth boundaries, live module reflection, notices, and zero secret leakage.</summary>
public sealed class AboutEndpointTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SameOrigin = "http://localhost";
    private const string Password = "correct-horse-battery-1";
    private const string SecretApiKey = "sk-live-super-secret-provider-key-999999";
    private const string SecretProviderUrl = "https://secret-ai-gateway.internal.example/v1";
    private const string SecretMailHost = "smtp-internal-secret.corp.local";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task About_AllowsSignedInRoles_AndRejectsAnonymousPatAndPipelineKey()
    {
        await ResetUsersAsync();
        await using var host = Host(
            ("AUTH_MODE", "Local"),
            ("Auth:BootstrapApiKey", "trmb_test_pipeline_key_about_0001"),
            ("Email:Host", SecretMailHost),
            ("Email:Port", "587"),
            ("Email:Security", "StartTls"),
            ("Email:From", "noreply@internal.corp"));

        await SeedUserAsync(host, "dev-about@tromba.test", UserRole.Dev);
        await SeedUserAsync(host, "lic-about@tromba.test", UserRole.LicenseAuditor);
        await SeedUserAsync(host, "admin-about@tromba.test", UserRole.Admin);

        const string pipelineRawKey = "trmb_test_pipeline_key_about_0001";
        Guid? seededKeyId = null;
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var key = new ApiKey
            {
                Id = Guid.NewGuid(),
                Name = "AboutTestPipelineKey",
                KeyPrefix = pipelineRawKey[..12],
                KeyHash = ApiKeyHasher.Hash(pipelineRawKey),
                ProjectId = null,
                CreatedBy = "test",
                CreatedAt = DateTimeOffset.UtcNow,
            };
            db.ApiKeys.Add(key);
            await db.SaveChangesAsync();
            seededKeyId = key.Id;
        }

        try
        {
            // 1. Anonymous -> 401
            using (var anon = host.CreateClient())
            {
                var resp = await anon.GetAsync("/api/v1/about");
                Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
            }

            // 2. Pipeline X-Api-Key -> 403
            using (var pipeline = host.CreateClient())
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/about");
                req.Headers.Add("X-Api-Key", pipelineRawKey);
                var resp = await pipeline.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }

            // 3. Signed-in Dev, LicenseAuditor, and Admin -> 200
            foreach (var email in new[] { "dev-about@tromba.test", "lic-about@tromba.test", "admin-about@tromba.test" })
            {
                using var client = host.CreateClient();
                await LoginOkAsync(client, email);
                var resp = await client.GetAsync("/api/v1/about");
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }

            // 4. Personal Access Token -> 403 (PATs are strictly limited to /auth/me and /ai-fix)
            using (var devClient = host.CreateClient())
            {
                await LoginOkAsync(devClient, "dev-about@tromba.test");
                using var createReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/tokens")
                {
                    Content = JsonContent.Create(new { name = "AboutTestPat", expiresInDays = 30 })
                };
                createReq.Headers.Add("Origin", SameOrigin);
                var createResp = await devClient.SendAsync(createReq);
                Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
                var created = await createResp.Content.ReadFromJsonAsync<CreateUserPersonalTokenResponse>(Json);
                Assert.NotNull(created);

                using var patClient = host.CreateClient();
                using var aboutReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/about");
                aboutReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", created.Token);
                var patResp = await patClient.SendAsync(aboutReq);
                Assert.Equal(HttpStatusCode.Forbidden, patResp.StatusCode);
            }
        }
        finally
        {
            if (seededKeyId is { } keyId)
            {
                using var scope = host.Services.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var row = await db.ApiKeys.FindAsync(keyId);
                if (row is not null)
                {
                    db.ApiKeys.Remove(row);
                    await db.SaveChangesAsync();
                }
            }

            await ResetUsersAsync();
        }
    }

    [Fact]
    public async Task About_ReturnsMetadataLiveModulesLicenseAndNotices_WithoutLeakingSecrets()
    {
        await ResetUsersAsync();
        await using var host = Host(
            ("AUTH_MODE", "Local"),
            ("Email:Host", SecretMailHost),
            ("Email:Port", "587"),
            ("Email:Security", "StartTls"),
            ("Email:From", "noreply@internal.corp"));

        await SeedUserAsync(host, "dev-meta@tromba.test", UserRole.Dev);

        // Snapshot and restore ai_review_settings so shared UAT databases are never disturbed.
        AiReviewSettings? priorAiSettings = null;
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            priorAiSettings = await db.Set<AiReviewSettings>().AsNoTracking().FirstOrDefaultAsync();
            var existing = await db.Set<AiReviewSettings>().FirstOrDefaultAsync();
            if (existing is null)
            {
                db.Set<AiReviewSettings>().Add(new AiReviewSettings
                {
                    Id = 1,
                    Enabled = true,
                    BaseUrl = SecretProviderUrl,
                    ApiKeyProtected = SecretApiKey,
                    Model = "gpt-4.1-mini",
                    AiFixMonthlyTokenLimit = 100_000,
                    UpdatedBy = "test",
                    UpdatedAt = DateTimeOffset.UtcNow,
                });
            }
            else
            {
                existing.Enabled = true;
                existing.BaseUrl = SecretProviderUrl;
                existing.ApiKeyProtected = SecretApiKey;
                existing.Model = "gpt-4.1-mini";
                existing.AiFixMonthlyTokenLimit = 100_000;
            }

            await db.SaveChangesAsync();
        }

        try
        {
            using var client = host.CreateClient();
            await LoginOkAsync(client, "dev-meta@tromba.test");

            var resp = await client.GetAsync("/api/v1/about");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var rawJson = await resp.Content.ReadAsStringAsync();

            // Zero secret / internal URL / mail host / DB password leakage
            Assert.DoesNotContain(SecretApiKey, rawJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(SecretProviderUrl, rawJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(SecretMailHost, rawJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("noreply@internal.corp", rawJson, StringComparison.OrdinalIgnoreCase);

            var body = JsonSerializer.Deserialize<AboutResponse>(rawJson, Json);
            Assert.NotNull(body);
            Assert.Equal("Tromba Portal", body.Product.Name);
            Assert.False(string.IsNullOrWhiteSpace(body.Versions.PortalApi));
            Assert.False(string.IsNullOrWhiteSpace(body.Versions.DotnetRuntime));
            Assert.False(string.IsNullOrWhiteSpace(body.Versions.PostgresVersion));

            Assert.Equal("MIT", body.License.SpdxId);
            Assert.Contains("MIT License", body.License.Text, StringComparison.Ordinal);
            Assert.Equal("Tromba", body.ThirdPartyNotices.GeneratedBy);
            Assert.Contains("THIRD-PARTY SOFTWARE NOTICES", body.ThirdPartyNotices.Text, StringComparison.Ordinal);

            var authMod = Assert.Single(body.Modules, m => m.Key == "authMode");
            Assert.Equal("Local", authMod.Detail);

            var aiFixMod = Assert.Single(body.Modules, m => m.Key == "aiAssistedFix");
            Assert.True(aiFixMod.Enabled);

            // Pausing the global AI Fix pool flips aiAssistedFix to disabled live
            using (var scope = host.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var row = await db.Set<AiReviewSettings>().SingleAsync();
                row.AiFixMonthlyTokenLimit = 0;
                await db.SaveChangesAsync();
            }

            var paused = await client.GetFromJsonAsync<AboutResponse>("/api/v1/about", Json);
            Assert.NotNull(paused);
            var aiFixPaused = Assert.Single(paused.Modules, m => m.Key == "aiAssistedFix");
            Assert.False(aiFixPaused.Enabled);
        }
        finally
        {
            using var scope = host.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var row = await db.Set<AiReviewSettings>().FirstOrDefaultAsync();
            if (priorAiSettings is null && row is not null)
            {
                db.Set<AiReviewSettings>().Remove(row);
            }
            else if (priorAiSettings is not null && row is not null)
            {
                row.Enabled = priorAiSettings.Enabled;
                row.BaseUrl = priorAiSettings.BaseUrl;
                row.ApiKeyProtected = priorAiSettings.ApiKeyProtected;
                row.Model = priorAiSettings.Model;
                row.AiFixMonthlyTokenLimit = priorAiSettings.AiFixMonthlyTokenLimit;
            }

            await db.SaveChangesAsync();
            await ResetUsersAsync();
        }
    }

    private WebApplicationFactory<Program> Host(params (string Key, string? Value)[] overrides) =>
        factory.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, c) =>
        {
            var dict = new Dictionary<string, string?>
            {
                ["Auth:CookieSecure"] = "false",
                ["Auth:EnableDevAuth"] = "false",
            };
            foreach (var (k, v) in overrides) dict[k] = v;
            c.AddInMemoryCollection(dict);
        }));

    private async Task ResetUsersAsync()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var emails = new[] { "dev-about@tromba.test", "lic-about@tromba.test", "admin-about@tromba.test", "dev-meta@tromba.test" };
        var users = await db.Users.Where(u => emails.Contains(u.Email)).ToListAsync();
        if (users.Count > 0)
        {
            var ids = users.Select(u => u.Id).ToList();
            var tokens = await db.UserPersonalTokens.Where(t => ids.Contains(t.UserId)).ToListAsync();
            db.UserPersonalTokens.RemoveRange(tokens);
            db.Users.RemoveRange(users);
            await db.SaveChangesAsync();
        }
    }

    private static async Task<Guid> SeedUserAsync(WebApplicationFactory<Program> host, string email, UserRole role)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var now = DateTimeOffset.UtcNow;
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = User.NormalizeEmail(email),
            DisplayName = email,
            AuthProvider = UserAuthProvider.Local,
            Role = role,
            IsActive = true,
            MustChangePassword = false,
            SecurityStamp = User.NewSecurityStamp(),
            CreatedAtUtc = now,
            UpdatedAtUtc = now,
        };
        user.PasswordHash = hasher.HashPassword(user, Password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user.Id;
    }

    private static async Task LoginOkAsync(HttpClient client, string email)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new { email, password = Password })
        };
        req.Headers.Add("Origin", SameOrigin);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
    }
}
