using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ApiKeyRotationTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task RotateActiveProjectKey_OverwritesInPlace_InvalidatesOldSecret_AndAuditsWithoutSecrets()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"key-rot-admin-{suffix}@company.test";
        var projectSlug = $"rot-proj-{suffix}";

        Guid? projectId = null;
        Guid? apiKeyId = null;

        try
        {
            using var client = factory.CreateClient();

            var createProjResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(Slug: projectSlug, Name: $"Rotation Project {suffix}", DefaultBranch: "main"),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createProjResp.StatusCode);
            var proj = await createProjResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
            Assert.NotNull(proj);
            projectId = proj.Id;

            var initialExpiry = DateTimeOffset.UtcNow.AddDays(30);
            var createKeyResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/api-keys",
                new CreateApiKeyRequest($"ci-{suffix}", projectId, initialExpiry),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createKeyResp.StatusCode);
            var created = await createKeyResp.Content.ReadFromJsonAsync<CreateApiKeyResponse>(JsonOptions);
            Assert.NotNull(created);
            apiKeyId = created.Id;

            // Use the initial key so LastUsedAt is recorded
            var initialPolicyResp = await GetPolicyWithKeyAsync(client, projectSlug, created.RawKey);
            Assert.Equal(HttpStatusCode.OK, initialPolicyResp.StatusCode);

            var beforeList = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/api-keys?projectId={projectId}", AuthRoles.Admin, actor))
                .Content.ReadFromJsonAsync<List<ApiKeyListItem>>(JsonOptions);
            Assert.NotNull(beforeList);
            Assert.Single(beforeList);
            Assert.NotNull(beforeList[0].LastUsedAt);

            // Rotate in place with a new 90-day expiry
            var rotatedExpiry = DateTimeOffset.UtcNow.AddDays(90);
            var rotateResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/rotate",
                new RotateApiKeyRequest(rotatedExpiry),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, rotateResp.StatusCode);
            var rotated = await rotateResp.Content.ReadFromJsonAsync<RotateApiKeyResponse>(JsonOptions);
            Assert.NotNull(rotated);

            Assert.Equal(created.Id, rotated.Id);
            Assert.Equal(created.Name, rotated.Name);
            Assert.Equal(projectId, rotated.ProjectId);
            Assert.Equal(projectSlug, rotated.ProjectSlug);
            Assert.True((created.CreatedAt - rotated.CreatedAt).Duration() < TimeSpan.FromMilliseconds(1));
            Assert.StartsWith("trmb_", rotated.RawKey);
            Assert.NotEqual(created.RawKey, rotated.RawKey);
            Assert.NotEqual(created.KeyPrefix, rotated.KeyPrefix);
            Assert.NotNull(rotated.ExpiresAt);
            Assert.True(Math.Abs((rotated.ExpiresAt.Value - rotatedExpiry).TotalSeconds) < 2);

            // Exactly one row remains, active, with new prefix and reset LastUsedAt
            var afterList = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/api-keys?projectId={projectId}", AuthRoles.Admin, actor))
                .Content.ReadFromJsonAsync<List<ApiKeyListItem>>(JsonOptions);
            Assert.NotNull(afterList);
            Assert.Single(afterList);
            Assert.Equal(rotated.Id, afterList[0].Id);
            Assert.Equal(rotated.KeyPrefix, afterList[0].KeyPrefix);
            Assert.True(afterList[0].IsActive);
            Assert.Null(afterList[0].RevokedAt);
            Assert.Null(afterList[0].LastUsedAt);

            // Old key is rejected immediately; new key works immediately
            var oldKeyResp = await GetPolicyWithKeyAsync(client, projectSlug, created.RawKey);
            Assert.Equal(HttpStatusCode.Unauthorized, oldKeyResp.StatusCode);

            var newKeyResp = await GetPolicyWithKeyAsync(client, projectSlug, rotated.RawKey);
            Assert.Equal(HttpStatusCode.OK, newKeyResp.StatusCode);

            // Audit log records rotation metadata without leaking secrets or hashes
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audit = await db.AuditLogs.AsNoTracking()
                .SingleAsync(a => a.Action == "ApiKey.Rotated" && a.EntityId == apiKeyId.ToString());
            Assert.Equal(actor, audit.Actor);
            Assert.Equal("ApiKey", audit.EntityType);
            Assert.Contains(created.KeyPrefix, audit.DetailsJson);
            Assert.Contains(rotated.KeyPrefix, audit.DetailsJson);
            Assert.DoesNotContain(created.RawKey, audit.DetailsJson);
            Assert.DoesNotContain(rotated.RawKey, audit.DetailsJson);
            Assert.DoesNotContain(ApiKeyHasher.Hash(created.RawKey), audit.DetailsJson);
            Assert.DoesNotContain(ApiKeyHasher.Hash(rotated.RawKey), audit.DetailsJson);

            using var details = JsonDocument.Parse(audit.DetailsJson);
            Assert.False(details.RootElement.GetProperty("WasExpired").GetBoolean());
        }
        finally
        {
            await CleanupAsync(actor, apiKeyId, projectId);
        }
    }

    [Fact]
    public async Task RotateExpiredGlobalKey_ReactivatesInPlace_AndAllowsNullExpiry()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"key-rot-exp-{suffix}@company.test";
        Guid? apiKeyId = null;

        try
        {
            using var client = factory.CreateClient();

            var createResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/api-keys",
                new CreateApiKeyRequest($"global-ci-{suffix}", null, DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            var created = await createResp.Content.ReadFromJsonAsync<CreateApiKeyResponse>(JsonOptions);
            Assert.NotNull(created);
            apiKeyId = created.Id;

            // Force key into expired state
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                await db.ApiKeys.Where(k => k.Id == apiKeyId.Value)
                    .ExecuteUpdateAsync(s => s.SetProperty(k => k.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-5)));
            }

            Assert.Equal(HttpStatusCode.Unauthorized, (await GetPolicyWithKeyAsync(client, null, created.RawKey)).StatusCode);

            // Rotate expired key with no expiry
            var rotateResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/rotate",
                new RotateApiKeyRequest(ExpiresAt: null),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, rotateResp.StatusCode);
            var rotated = await rotateResp.Content.ReadFromJsonAsync<RotateApiKeyResponse>(JsonOptions);
            Assert.NotNull(rotated);
            Assert.Null(rotated.ProjectId);
            Assert.Null(rotated.ExpiresAt);
            Assert.NotEqual(created.RawKey, rotated.RawKey);

            // Old key remains unauthorized; rotated key works globally
            Assert.Equal(HttpStatusCode.Unauthorized, (await GetPolicyWithKeyAsync(client, null, created.RawKey)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await GetPolicyWithKeyAsync(client, null, rotated.RawKey)).StatusCode);

            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var audit = await db.AuditLogs.AsNoTracking()
                    .SingleAsync(a => a.Action == "ApiKey.Rotated" && a.EntityId == apiKeyId.ToString());
                using var details = JsonDocument.Parse(audit.DetailsJson);
                Assert.True(details.RootElement.GetProperty("WasExpired").GetBoolean());
            }
        }
        finally
        {
            await CleanupAsync(actor, apiKeyId, null);
        }
    }

    [Fact]
    public async Task RotateApiKey_RejectsRevoked_NotFound_PastExpiry_AndNonAdmins()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"key-rot-err-{suffix}@company.test";
        Guid? apiKeyId = null;

        try
        {
            using var client = factory.CreateClient();

            // 404 for unknown key
            var missingResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{Guid.NewGuid()}/rotate",
                new RotateApiKeyRequest(DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.NotFound, missingResp.StatusCode);

            var createResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/api-keys",
                new CreateApiKeyRequest($"err-ci-{suffix}", null, DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            var created = await createResp.Content.ReadFromJsonAsync<CreateApiKeyResponse>(JsonOptions);
            Assert.NotNull(created);
            apiKeyId = created.Id;

            // 403 for non-Admin roles
            foreach (var role in new[] { AuthRoles.Dev, AuthRoles.Auditor, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor })
            {
                var forbiddenResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/rotate",
                    new RotateApiKeyRequest(DateTimeOffset.UtcNow.AddDays(30)),
                    role, actor);
                Assert.Equal(HttpStatusCode.Forbidden, forbiddenResp.StatusCode);
            }

            // 400 for past expiry
            var pastExpiryResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/rotate",
                new RotateApiKeyRequest(DateTimeOffset.UtcNow.AddMinutes(-1)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.BadRequest, pastExpiryResp.StatusCode);

            // Key is still active with original secret
            Assert.Equal(HttpStatusCode.OK, (await GetPolicyWithKeyAsync(client, null, created.RawKey)).StatusCode);

            // Revoke key, then attempt rotation -> 409 Conflict
            var revokeResp = await SendAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/revoke", AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, revokeResp.StatusCode);

            var revokedRotateResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/rotate",
                new RotateApiKeyRequest(DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Conflict, revokedRotateResp.StatusCode);

            // Original key remains revoked and unauthorized
            Assert.Equal(HttpStatusCode.Unauthorized, (await GetPolicyWithKeyAsync(client, null, created.RawKey)).StatusCode);
        }
        finally
        {
            await CleanupAsync(actor, apiKeyId, null);
        }
    }

    private async Task CleanupAsync(string actor, Guid? apiKeyId, Guid? projectId)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await db.AuditLogs.Where(a => a.Actor == actor).ExecuteDeleteAsync();
        if (apiKeyId is not null)
        {
            await db.ApiKeys.Where(k => k.Id == apiKeyId.Value).ExecuteDeleteAsync();
        }
        if (projectId is not null)
        {
            await db.Projects.Where(p => p.Id == projectId.Value).ExecuteDeleteAsync();
        }
    }

    private static Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path, string role, string user)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add(AuthHeaders.DevRole, role);
        req.Headers.Add(AuthHeaders.DevUser, user);
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> SendJsonAsync<T>(HttpClient client, HttpMethod method, string path, T body, string role, string user)
    {
        var req = new HttpRequestMessage(method, path)
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.DevRole, role);
        req.Headers.Add(AuthHeaders.DevUser, user);
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> GetPolicyWithKeyAsync(HttpClient client, string? projectSlug, string apiKey)
    {
        var path = projectSlug is null ? "/api/v1/policy" : $"/api/v1/policy?project={Uri.EscapeDataString(projectSlug)}";
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        return client.SendAsync(req);
    }
}
