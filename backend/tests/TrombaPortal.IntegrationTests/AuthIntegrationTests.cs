using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AuthIntegrationTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task AuthMe_WithoutCredentials_Returns401()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/v1/auth/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("Dev")]
    [InlineData("Auditor")]
    [InlineData("Admin")]
    public async Task AuthMe_WithValidDevRoleHeader_Returns200AndRole(string role)
    {
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        request.Headers.Add(AuthHeaders.DevRole, role);
        request.Headers.Add(AuthHeaders.DevUser, "alice@company.test");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var payload = await response.Content.ReadFromJsonAsync<CurrentUserResponse>();
        Assert.NotNull(payload);
        Assert.Equal("alice@company.test", payload.User);
        Assert.Contains(role, payload.Roles);
        Assert.Equal(AuthSchemes.DevAuth, payload.AuthScheme);
        Assert.True(payload.DevAuthEnabled);
    }

    [Fact]
    public async Task AuthMe_WithInvalidDevRoleHeader_Returns401()
    {
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        request.Headers.Add(AuthHeaders.DevRole, "SuperRoot");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task DevAuth_IsDisabledOutsideDevelopmentEnvironment()
    {
        await using var prodFactory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Production);
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Auth:EnableDevAuth"] = "true"
                });
            });
        });

        using var client = prodFactory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("Production", HttpStatusCode.Unauthorized)]
    [InlineData("Development", HttpStatusCode.OK)]
    public async Task BootstrapApiKey_IsOnlyHonouredInDevelopment(string environment, HttpStatusCode expected)
    {
        var bootstrapKey = ApiKeyHasher.Generate().RawKey;
        await using var host = factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(environment);
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?> { ["Auth:BootstrapApiKey"] = bootstrapKey });
            });
        });

        using var client = host.CreateClient();
        try
        {
            var response = await SendWithApiKeyAsync(client, "/api/v1/policy", bootstrapKey);
            Assert.Equal(expected, response.StatusCode);
        }
        finally
        {
            using var scope = host.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var hash = ApiKeyHasher.Hash(bootstrapKey);
            db.ApiKeys.RemoveRange(db.ApiKeys.Where(k => k.KeyHash == hash));
            await db.SaveChangesAsync();
        }
    }

    [Fact]
    public async Task RolePolicies_EnforceDevAuditorAdminHierarchy()
    {
        await using var host = await CreatePolicyTestHostAsync();
        using var client = host.GetTestClient();

        // Dev can access /dev, forbidden on /auditor, /admin, /pipeline
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/dev", AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendWithDevRoleAsync(client, "/test/auditor", AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendWithDevRoleAsync(client, "/test/admin", AuthRoles.Dev)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithDevRoleAsync(client, "/test/pipeline", AuthRoles.Dev)).StatusCode);

        // Auditor can access /dev and /auditor, forbidden on /admin
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/dev", AuthRoles.Auditor)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/auditor", AuthRoles.Auditor)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendWithDevRoleAsync(client, "/test/admin", AuthRoles.Auditor)).StatusCode);

        // Admin can access /dev, /auditor, /admin
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/dev", AuthRoles.Admin)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/auditor", AuthRoles.Admin)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendWithDevRoleAsync(client, "/test/admin", AuthRoles.Admin)).StatusCode);
    }

    [Fact]
    public async Task ApiKeyAuth_ValidatesActiveRevokedExpiredAndScopedKeys()
    {
        await using var host = await CreatePolicyTestHostAsync();
        using var client = host.GetTestClient();

        var projectId = Guid.NewGuid();
        var activeGlobalKey = ApiKeyHasher.Generate();
        var activeScopedKey = ApiKeyHasher.Generate();
        var revokedKey = ApiKeyHasher.Generate();
        var expiredKey = ApiKeyHasher.Generate();

        var activeGlobalId = Guid.NewGuid();
        var activeScopedId = Guid.NewGuid();
        var revokedId = Guid.NewGuid();
        var expiredId = Guid.NewGuid();

        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var now = DateTimeOffset.UtcNow;

            db.Projects.Add(new Project
            {
                Id = projectId,
                Slug = $"auth-test-{projectId:N}",
                Name = "Auth Test Project",
                DefaultBranch = "main",
                CreatedAt = now
            });

            db.ApiKeys.AddRange(
                new ApiKey
                {
                    Id = activeGlobalId,
                    Name = "global-ci",
                    KeyPrefix = activeGlobalKey.Prefix,
                    KeyHash = activeGlobalKey.Hash,
                    CreatedBy = "admin@test",
                    CreatedAt = now
                },
                new ApiKey
                {
                    Id = activeScopedId,
                    Name = "scoped-ci",
                    KeyPrefix = activeScopedKey.Prefix,
                    KeyHash = activeScopedKey.Hash,
                    ProjectId = projectId,
                    CreatedBy = "admin@test",
                    CreatedAt = now
                },
                new ApiKey
                {
                    Id = revokedId,
                    Name = "revoked-ci",
                    KeyPrefix = revokedKey.Prefix,
                    KeyHash = revokedKey.Hash,
                    CreatedBy = "admin@test",
                    CreatedAt = now.AddDays(-2),
                    RevokedAt = now.AddDays(-1)
                },
                new ApiKey
                {
                    Id = expiredId,
                    Name = "expired-ci",
                    KeyPrefix = expiredKey.Prefix,
                    KeyHash = expiredKey.Hash,
                    CreatedBy = "admin@test",
                    CreatedAt = now.AddDays(-2),
                    ExpiresAt = now.AddMinutes(-5)
                });

            await db.SaveChangesAsync();
        }

        try
        {
            // Active global key succeeds on pipeline route, forbidden on user-only route
            var globalPipelineResp = await SendWithApiKeyAsync(client, "/test/pipeline", activeGlobalKey.RawKey);
            Assert.Equal(HttpStatusCode.OK, globalPipelineResp.StatusCode);
            var globalPayload = await globalPipelineResp.Content.ReadFromJsonAsync<PipelineProbeResponse>();
            Assert.NotNull(globalPayload);
            Assert.Null(globalPayload.ScopedProjectId);

            var globalUserResp = await SendWithApiKeyAsync(client, "/test/dev", activeGlobalKey.RawKey);
            Assert.Equal(HttpStatusCode.Forbidden, globalUserResp.StatusCode);

            // Active project-scoped key carries project scope claim
            var scopedResp = await SendWithApiKeyAsync(client, "/test/pipeline", activeScopedKey.RawKey);
            Assert.Equal(HttpStatusCode.OK, scopedResp.StatusCode);
            var scopedPayload = await scopedResp.Content.ReadFromJsonAsync<PipelineProbeResponse>();
            Assert.NotNull(scopedPayload);
            Assert.Equal(projectId.ToString(), scopedPayload.ScopedProjectId);

            // Unknown, revoked, and expired keys are rejected with 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithApiKeyAsync(client, "/test/pipeline", "trmb_unknown_key")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithApiKeyAsync(client, "/test/pipeline", revokedKey.RawKey)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithApiKeyAsync(client, "/test/pipeline", expiredKey.RawKey)).StatusCode);
        }
        finally
        {
            using var cleanupScope = host.Services.CreateScope();
            var db = cleanupScope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var keys = db.ApiKeys.Where(k =>
                k.Id == activeGlobalId || k.Id == activeScopedId || k.Id == revokedId || k.Id == expiredId);
            db.ApiKeys.RemoveRange(keys);
            var proj = await db.Projects.FindAsync(projectId);
            if (proj is not null)
            {
                db.Projects.Remove(proj);
            }
            await db.SaveChangesAsync();
        }
    }

    private static Task<HttpResponseMessage> SendWithDevRoleAsync(HttpClient client, string path, string role)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Add(AuthHeaders.DevRole, role);
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> SendWithApiKeyAsync(HttpClient client, string path, string apiKey)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        return client.SendAsync(req);
    }

    private async Task<WebApplication> CreatePolicyTestHostAsync()
    {
        var config = factory.Services.GetRequiredService<IConfiguration>();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Development
        });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:DefaultConnection"] = config.GetConnectionString("DefaultConnection"),
            ["Auth:EnableDevAuth"] = "true"
        });

        builder.Services.AddTrombaAuth(builder.Configuration, builder.Environment);
        builder.Services.AddInfrastructure(builder.Configuration);

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/test/dev", () => Results.Ok()).RequireAuthorization(AuthPolicies.RequireDev);
        app.MapGet("/test/auditor", () => Results.Ok()).RequireAuthorization(AuthPolicies.RequireAuditor);
        app.MapGet("/test/admin", () => Results.Ok()).RequireAuthorization(AuthPolicies.RequireAdmin);
        app.MapGet("/test/pipeline", (ClaimsPrincipal user) => Results.Ok(new PipelineProbeResponse(
            user.FindFirstValue(AuthClaimTypes.ApiKeyId),
            user.FindFirstValue(AuthClaimTypes.ScopedProjectId))))
            .RequireAuthorization(AuthPolicies.RequirePipeline);

        await app.StartAsync();
        return app;
    }

    private sealed record PipelineProbeResponse(string? ApiKeyId, string? ScopedProjectId);
}
