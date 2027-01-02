using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>AUTH-04: user personal access tokens, single fixed permission, live lifecycle revocation and concurrency.</summary>
public sealed class UserPatAuthTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SameOrigin = "http://localhost";
    private const string Password = "correct-horse-battery-1";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task Issuance_ReturnsOneTimeSecretWithNoStore_AndStoresOnlyHashAndPrefix()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var userId = await SeedUserAsync(host, "dev@tromba.test", UserRole.Dev);
        using var client = host.CreateClient();
        await LoginOkAsync(client, "dev@tromba.test");

        var create = await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "  Laptop CLI  ", expiresInDays = 30 }, SameOrigin);
        Assert.Equal(HttpStatusCode.Created, create.StatusCode);
        Assert.True(create.Headers.CacheControl?.NoStore);

        var created = await create.Content.ReadFromJsonAsync<CreateUserPersonalTokenResponse>(Json);
        Assert.NotNull(created);
        Assert.Equal("Laptop CLI", created.Name);
        Assert.Equal(UserPersonalTokenStatus.Active, created.Status);
        Assert.True(ApiKeyHasher.IsWellFormedUserPat(created.Token));
        Assert.Equal(created.Token[..17], created.TokenPrefix);

        // Database stores only the SHA-256 hash and display prefix, never the raw secret.
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var row = await db.UserPersonalTokens.AsNoTracking().SingleAsync(t => t.Id == created.Id);
            Assert.Equal(ApiKeyHasher.Hash(created.Token), row.TokenHash);
            Assert.Equal(created.TokenPrefix, row.TokenPrefix);
            Assert.DoesNotContain(created.Token, row.TokenHash);

            var audit = await db.AuditLogs.AsNoTracking()
                .SingleAsync(a => a.Action == "UserPat.Created" && a.EntityId == created.Id.ToString());
            Assert.DoesNotContain(created.Token, audit.DetailsJson ?? string.Empty);
        }

        // Subsequent GET never returns the raw token string.
        var listText = await client.GetStringAsync("/api/v1/auth/tokens");
        Assert.DoesNotContain(created.Token, listText);
        var list = JsonSerializer.Deserialize<List<UserPersonalTokenResponse>>(listText, Json)!;
        var item = Assert.Single(list);
        Assert.Equal(created.Id, item.Id);
        Assert.Equal(created.TokenPrefix, item.TokenPrefix);
        Assert.Equal(UserPersonalTokenStatus.Active, item.Status);

        // Token authenticates GET /api/v1/auth/me with live user identity.
        using var patClient = host.CreateClient();
        using var meReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        meReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", created.Token);
        var meRes = await patClient.SendAsync(meReq);
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);
        var me = await meRes.Content.ReadFromJsonAsync<CurrentUserResponse>(Json);
        Assert.NotNull(me);
        Assert.Equal("dev@tromba.test", me.Email);
        Assert.Equal(AuthSchemes.UserPat, me.AuthScheme);
        Assert.Contains(AuthRoles.Dev, me.Roles);
        Assert.False(me.MustChangePassword);

        // Validation rules: blank name, >100 chars, control chars, expiry <1 or >365 are rejected.
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "   " }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = new string('a', 101) }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "bad\nname" }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "ok", expiresInDays = 0 }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "ok", expiresInDays = 366 }, SameOrigin)).StatusCode);

        // Cross-origin POST is rejected by cookie CSRF middleware.
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(client, "/api/v1/auth/tokens", new { name = "evil" }, "https://evil.example")).StatusCode);
        _ = userId;
    }

    [Fact]
    public async Task SingleFixedPermission_EvenAdminPatCannotManageTokensOrReachOtherRoutes()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var adminId = await SeedUserAsync(host, "admin@tromba.test", UserRole.Admin);
        using var adminSession = host.CreateClient();
        await LoginOkAsync(adminSession, "admin@tromba.test");

        var created = await CreatePatAsync(adminSession, "Admin CLI");

        using var patClient = host.CreateClient();
        patClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", created.Token);

        // Allowed: GET /api/v1/auth/me and read-only policy routes (IDE-01).
        var meRes = await patClient.GetAsync("/api/v1/auth/me");
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await patClient.GetAsync("/api/v1/policy")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostJsonAsync(patClient, "/api/v1/policy/packages",
            new { packages = new[] { new { ecosystem = "nuget", name = "Newtonsoft.Json", version = "13.0.3", license = "MIT" } } })).StatusCode);

        // Rejected with 403 pat_cannot_manage_tokens on both self and admin token management routes.
        var tokenRoutes = new[]
        {
            new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/tokens"),
            JsonRequest(HttpMethod.Post, "/api/v1/auth/tokens", new { name = "nested" }, null),
            new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/auth/tokens/{created.Id}"),
            new HttpRequestMessage(HttpMethod.Get, $"/api/v1/admin/users/{adminId}/tokens"),
            new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/admin/users/{adminId}/tokens/{created.Id}")
        };

        foreach (var req in tokenRoutes)
        {
            var res = await patClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            Assert.Equal("pat_cannot_manage_tokens", doc.RootElement.GetProperty("code").GetString());
        }

        // Denied on unrelated APIs, settings, scans, mutating policy sync, suppressions and password change even for an Admin PAT.
        Assert.Equal(HttpStatusCode.Forbidden, (await patClient.GetAsync("/api/v1/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await patClient.GetAsync("/api/v1/admin/ai-review/settings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await patClient.GetAsync("/api/v1/projects")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await patClient.GetAsync("/api/v1/suppressions")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await patClient.GetAsync("/api/v1/auth/email-settings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(patClient, "/api/v1/auth/change-password",
            new { currentPassword = Password, newPassword = "another-strong-password-2" })).StatusCode);
        // RequirePipeline challenges the ApiKey scheme directly, so a PAT without X-Api-Key gets 401.
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(patClient, "/api/v1/scans", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(patClient, "/api/v1/policy/sync?project=demo",
            new { branch = "main", rules = Array.Empty<object>() })).StatusCode);
    }

    [Fact]
    public async Task PolicyReadEndpoints_AllowValidUserPatAcrossRoles_AndEnforceLifecycleAndPasswordChange()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var devId = await SeedUserAsync(host, "dev@tromba.test", UserRole.Dev);
        await SeedUserAsync(host, "lic@tromba.test", UserRole.LicenseAuditor);

        using var devSession = host.CreateClient();
        await LoginOkAsync(devSession, "dev@tromba.test");
        var devPat = await CreatePatAsync(devSession, "Dev IDE");

        using var licSession = host.CreateClient();
        await LoginOkAsync(licSession, "lic@tromba.test");
        var licPat = await CreatePatAsync(licSession, "License IDE");

        foreach (var token in new[] { devPat.Token, licPat.Token })
        {
            using var patClient = host.CreateClient();
            patClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var policyRes = await patClient.GetAsync("/api/v1/policy");
            Assert.Equal(HttpStatusCode.OK, policyRes.StatusCode);
            var etag = policyRes.Headers.ETag;
            Assert.NotNull(etag);

            // ETag conditional request returns 304 Not Modified.
            using var condReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/policy");
            condReq.Headers.IfNoneMatch.Add(etag);
            var notModified = await patClient.SendAsync(condReq);
            Assert.Equal(HttpStatusCode.NotModified, notModified.StatusCode);

            // Unknown project slug still returns 404.
            Assert.Equal(HttpStatusCode.NotFound, (await patClient.GetAsync("/api/v1/policy?project=no-such-project")).StatusCode);

            var pkgRes = await PostJsonAsync(patClient, "/api/v1/policy/packages",
                new { packages = new[] { new { ecosystem = "npm", name = "lodash", version = "4.17.21", license = "MIT" } } });
            Assert.Equal(HttpStatusCode.OK, pkgRes.StatusCode);
        }

        // User with MustChangePassword = true is rejected at authentication (401) by UserPatAuthenticationHandler.
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.Users.Where(u => u.Id == devId).ExecuteUpdateAsync(s => s.SetProperty(u => u.MustChangePassword, true));
        }

        using (var blockedPatClient = host.CreateClient())
        {
            blockedPatClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", devPat.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await blockedPatClient.GetAsync("/api/v1/policy")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(blockedPatClient, "/api/v1/policy/packages",
                new { packages = new[] { new { ecosystem = "npm", name = "lodash", version = "4.17.21", license = "MIT" } } })).StatusCode);
        }

        // Revoked PAT receives 401 on policy read endpoints.
        Assert.Equal(HttpStatusCode.NoContent, (await DeleteAsync(licSession, $"/api/v1/auth/tokens/{licPat.Id}", SameOrigin)).StatusCode);
        using (var revokedClient = host.CreateClient())
        {
            revokedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", licPat.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await revokedClient.GetAsync("/api/v1/policy")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(revokedClient, "/api/v1/policy/packages",
                new { packages = new[] { new { ecosystem = "npm", name = "lodash", version = "4.17.21", license = "MIT" } } })).StatusCode);
        }
    }

    [Fact]
    public async Task MixedCredentialsAndInvalidPats_PreserveApiKeyPrecedence_AndNeverFallback()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "dev@tromba.test", UserRole.Dev);

        using var sessionClient = host.CreateClient();
        await LoginOkAsync(sessionClient, "dev@tromba.test");
        var pat = await CreatePatAsync(sessionClient, "Dev CLI");

        // Create a pipeline API key directly in the DB.
        var (rawApiKey, prefix, hash) = ApiKeyHasher.Generate();
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ApiKeys.Add(new ApiKey
            {
                Id = Guid.NewGuid(),
                Name = "ci-key",
                KeyPrefix = prefix,
                KeyHash = hash,
                CreatedBy = "test",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        // Invalid or malformed PAT + valid session cookie: must return 401 and NEVER fall back to session cookie.
        foreach (var badToken in new[] { "tromba_pat_short", "tromba_pat_" + new string('A', 43) })
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", badToken);
            var res = await sessionClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
        }

        // Valid PAT + valid session cookie: PAT wins over cookie, so token management returns 403 pat_cannot_manage_tokens.
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/tokens"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat.Token);
            var res = await sessionClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            Assert.Equal("pat_cannot_manage_tokens", doc.RootElement.GetProperty("code").GetString());
        }

        // X-Api-Key + valid PAT: API key precedence preserved (Policy read succeeds as Pipeline; /me fails 403 because Pipeline lacks user roles).
        using var anonClient = host.CreateClient();
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/policy"))
        {
            req.Headers.Add(AuthHeaders.ApiKey, rawApiKey);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat.Token);
            Assert.Equal(HttpStatusCode.OK, (await anonClient.SendAsync(req)).StatusCode);
        }

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Add(AuthHeaders.ApiKey, rawApiKey);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat.Token);
            Assert.Equal(HttpStatusCode.Forbidden, (await anonClient.SendAsync(req)).StatusCode);
        }

        // Dev auth header cannot manage PATs even in Dev mode.
        await using var devHost = Host(("AUTH_MODE", "Dev"), ("Auth:EnableDevAuth", "true"));
        using var devClient = devHost.CreateClient();
        using var devReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/tokens");
        devReq.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.Forbidden, (await devClient.SendAsync(devReq)).StatusCode);
    }

    [Fact]
    public async Task ExpiryBoundaries_AndImmediateRevocation_AndOwnerIsolation()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var aliceId = await SeedUserAsync(host, "alice@tromba.test", UserRole.Dev);
        var bobId = await SeedUserAsync(host, "bob@tromba.test", UserRole.Dev);

        using var aliceClient = host.CreateClient();
        await LoginOkAsync(aliceClient, "alice@tromba.test");
        using var bobClient = host.CreateClient();
        await LoginOkAsync(bobClient, "bob@tromba.test");

        var alicePat = await CreatePatAsync(aliceClient, "Alice CLI");
        var expiringPat = await CreatePatAsync(aliceClient, "Expiring CLI");

        // Move expiringPat's ExpiresAtUtc to exact past boundary -> 401 and status Expired.
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.UserPersonalTokens
                .Where(t => t.Id == expiringPat.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresAtUtc, DateTimeOffset.UtcNow.AddSeconds(-1)));
        }

        using var patClient = host.CreateClient();
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", expiringPat.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }

        var aliceList = await aliceClient.GetFromJsonAsync<List<UserPersonalTokenResponse>>("/api/v1/auth/tokens", Json);
        Assert.Equal(UserPersonalTokenStatus.Expired, aliceList!.Single(t => t.Id == expiringPat.Id).Status);

        // Bob cannot see or revoke Alice's token (404).
        var bobList = await bobClient.GetFromJsonAsync<List<UserPersonalTokenResponse>>("/api/v1/auth/tokens", Json);
        Assert.Empty(bobList!);
        Assert.Equal(HttpStatusCode.NotFound, (await DeleteAsync(bobClient, $"/api/v1/auth/tokens/{alicePat.Id}", SameOrigin)).StatusCode);

        // Alice revokes her own token (204, idempotent) -> immediate 401.
        Assert.Equal(HttpStatusCode.NoContent, (await DeleteAsync(aliceClient, $"/api/v1/auth/tokens/{alicePat.Id}", SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await DeleteAsync(aliceClient, $"/api/v1/auth/tokens/{alicePat.Id}", SameOrigin)).StatusCode);

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", alicePat.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }

        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audits = await db.AuditLogs.AsNoTracking()
                .Where(a => a.Action == "UserPat.Revoked" && a.EntityId == alicePat.Id.ToString())
                .ToListAsync();
            var audit = Assert.Single(audits);
            Assert.DoesNotContain(alicePat.Token, audit.DetailsJson ?? string.Empty);
            using var auditDoc = JsonDocument.Parse(audit.DetailsJson!);
            Assert.False(auditDoc.RootElement.GetProperty("revokedByAdmin").GetBoolean());
            Assert.Equal(aliceId.ToString(), auditDoc.RootElement.GetProperty("targetUserId").GetString());
        }

        _ = (aliceId, bobId);
    }

    [Fact]
    public async Task AccountLifecycle_DisableReactivate_Reset_RoleChange_AndAdminRevocation()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "admin@tromba.test", UserRole.Admin);
        var devId = await SeedUserAsync(host, "dev@tromba.test", UserRole.Dev);

        using var adminClient = host.CreateClient();
        await LoginOkAsync(adminClient, "admin@tromba.test");
        using var devClient = host.CreateClient();
        await LoginOkAsync(devClient, "dev@tromba.test");

        var pat1 = await CreatePatAsync(devClient, "Workstation");
        var pat2 = await CreatePatAsync(devClient, "Build Box");

        // Admin sees active PAT count and metadata (never raw secrets), and can revoke one token.
        var users = await adminClient.GetFromJsonAsync<List<AdminUserResponse>>("/api/v1/admin/users", Json);
        Assert.Equal(2, users!.Single(u => u.Id == devId).ActivePatCount);

        var adminTokenText = await adminClient.GetStringAsync($"/api/v1/admin/users/{devId}/tokens");
        Assert.DoesNotContain(pat1.Token, adminTokenText);
        Assert.DoesNotContain(pat2.Token, adminTokenText);

        Assert.Equal(HttpStatusCode.NoContent, (await DeleteAsync(adminClient, $"/api/v1/admin/users/{devId}/tokens/{pat2.Id}", SameOrigin)).StatusCode);

        using var patClient = host.CreateClient();
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat2.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }

        // Role change reflects immediately on the remaining live PAT.
        Assert.Equal(HttpStatusCode.OK, (await PatchJsonAsync(adminClient, $"/api/v1/admin/users/{devId}", new { role = UserRole.AppSecAuditor }, SameOrigin)).StatusCode);
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat1.Token);
            var res = await patClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            var me = await res.Content.ReadFromJsonAsync<CurrentUserResponse>(Json);
            Assert.Contains(AuthRoles.AppSecAuditor, me!.Roles);
        }

        // Disabling the user revokes active PATs in the same transaction; reactivation NEVER restores them.
        Assert.Equal(HttpStatusCode.OK, (await PatchJsonAsync(adminClient, $"/api/v1/admin/users/{devId}", new { isActive = false }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PatchJsonAsync(adminClient, $"/api/v1/admin/users/{devId}", new { isActive = true }, SameOrigin)).StatusCode);

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat1.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }

        // After re-login, create another PAT and verify Admin password reset revokes it transactionally.
        await LoginOkAsync(devClient, "dev@tromba.test");
        var pat3 = await CreatePatAsync(devClient, "Post-Reactivation");

        var resetRes = await PostJsonAsync(adminClient, $"/api/v1/admin/users/{devId}/reset-password", new { }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, resetRes.StatusCode);
        var resetBody = await resetRes.Content.ReadFromJsonAsync<ResetPasswordResponse>(Json);
        Assert.Equal(0, resetBody!.User.ActivePatCount);

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat3.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }

        // Verify non-Admin local session cannot inspect or revoke another user's tokens.
        var devAfterReset = host.CreateClient();
        await LoginOkAsync(devAfterReset, "dev@tromba.test", resetBody.TemporaryPassword!);
        Assert.Equal(HttpStatusCode.Forbidden, (await devAfterReset.GetAsync("/api/v1/auth/tokens")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(devAfterReset, "/api/v1/auth/change-password",
            new { currentPassword = resetBody.TemporaryPassword, newPassword = Password }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await devAfterReset.GetAsync($"/api/v1/admin/users/{devId}/tokens")).StatusCode);

        // Verify password reset via e-mail link (PasswordLinkService.SetPasswordAsync) also revokes active PATs transactionally.
        var pat4 = await CreatePatAsync(devAfterReset, "Before Link Reset");
        const string resetLinkToken = "pat-reset-link-test-token-123456";
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var tokenHash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(resetLinkToken)));
            db.PasswordLinks.Add(new PasswordLink
            {
                UserId = devId,
                Purpose = PasswordLinkPurpose.Reset,
                TokenHash = tokenHash,
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(1)
            });
            await db.SaveChangesAsync();
        }

        Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(host.CreateClient(), "/api/v1/auth/set-password",
            new { token = resetLinkToken, newPassword = "brand-new-password-999" }, SameOrigin)).StatusCode);

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat4.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await patClient.SendAsync(req)).StatusCode);
        }
    }

    [Fact]
    public async Task ConcurrentCreation_EnforcesTenActiveTokenLimit()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var userId = await SeedUserAsync(host, "dev@tromba.test", UserRole.Dev);

        using var client = host.CreateClient();
        await LoginOkAsync(client, "dev@tromba.test");

        // Seed 8 active tokens and 2 expired tokens (expired tokens must NOT count toward the 10-token cap).
        for (var i = 0; i < 8; i++)
        {
            await CreatePatAsync(client, $"Token-{i}");
        }

        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            for (var i = 0; i < 2; i++)
            {
                var (_, prefix, hash) = ApiKeyHasher.GenerateUserPat();
                db.UserPersonalTokens.Add(new UserPersonalToken
                {
                    Id = Guid.NewGuid(),
                    UserId = userId,
                    Name = $"Expired-{i}",
                    TokenPrefix = prefix,
                    TokenHash = hash,
                    CreatedAtUtc = DateTimeOffset.UtcNow.AddDays(-10),
                    ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5)
                });
            }

            await db.SaveChangesAsync();
        }

        // Fire 6 concurrent creations when 2 slots remain: exactly 2 succeed (201) and 4 conflict (409).
        var cookie = await ExtractSessionCookieAsync(host, "dev@tromba.test");
        var tasks = Enumerable.Range(0, 6).Select(async i =>
        {
            using var c = host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
            using var req = JsonRequest(HttpMethod.Post, "/api/v1/auth/tokens", new { name = $"Race-{i}" }, SameOrigin);
            req.Headers.Add("Cookie", cookie);
            return await c.SendAsync(req);
        });

        var responses = await Task.WhenAll(tasks);
        Assert.Equal(2, responses.Count(r => r.StatusCode == HttpStatusCode.Created));
        Assert.Equal(4, responses.Count(r => r.StatusCode == HttpStatusCode.Conflict));

        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var activeCount = await db.UserPersonalTokens.CountAsync(
                t => t.UserId == userId && t.RevokedAtUtc == null && t.ExpiresAtUtc > DateTimeOffset.UtcNow);
            Assert.Equal(UserPatEndpoints.MaxActiveTokensPerUser, activeCount);
        }
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    private WebApplicationFactory<Program> Host(params (string Key, string? Value)[] settings) =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                var values = new Dictionary<string, string?>
                {
                    ["AUTH_MODE"] = null,
                    ["Auth:Mode"] = null,
                    ["Auth:EnableDevAuth"] = "false",
                    ["Auth:CookieSecure"] = "false",
                    ["Auth:BootstrapAdminEmail"] = null,
                    ["Auth:BootstrapAdminPassword"] = null,
                    ["Auth:BootstrapApiKey"] = null,
                    ["Database:AutoMigrate"] = "true"
                };
                foreach (var (key, value) in settings)
                {
                    values[key] = value;
                }

                config.AddInMemoryCollection(values);
            });
        });

    private async Task ResetUsersAsync()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await db.Database.MigrateAsync();
        await db.UserPersonalTokens.ExecuteDeleteAsync();
        await db.Users.ExecuteDeleteAsync();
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
            UpdatedAtUtc = now
        };
        user.PasswordHash = hasher.HashPassword(user, Password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user.Id;
    }

    private static async Task LoginOkAsync(HttpClient client, string email, string password = Password)
    {
        var res = await PostJsonAsync(client, "/api/v1/auth/login", new { email, password }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    private static async Task<string> ExtractSessionCookieAsync(WebApplicationFactory<Program> host, string email)
    {
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        var res = await PostJsonAsync(client, "/api/v1/auth/login", new { email, password = Password }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var setCookie = res.Headers.GetValues("Set-Cookie").First(c => c.StartsWith($"{SessionCookie.Name}=", StringComparison.Ordinal));
        return setCookie.Split(';', 2)[0];
    }

    private static async Task<CreateUserPersonalTokenResponse> CreatePatAsync(HttpClient client, string name, int? expiresInDays = null)
    {
        var res = await PostJsonAsync(client, "/api/v1/auth/tokens", new { name, expiresInDays }, SameOrigin);
        Assert.Equal(HttpStatusCode.Created, res.StatusCode);
        return (await res.Content.ReadFromJsonAsync<CreateUserPersonalTokenResponse>(Json))!;
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        client.SendAsync(JsonRequest(HttpMethod.Post, url, body, origin));

    private static Task<HttpResponseMessage> PatchJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        client.SendAsync(JsonRequest(HttpMethod.Patch, url, body, origin));

    private static Task<HttpResponseMessage> DeleteAsync(HttpClient client, string url, string? origin = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Delete, url);
        if (origin is not null)
        {
            req.Headers.Add("Origin", origin);
        }

        return client.SendAsync(req);
    }

    private static HttpRequestMessage JsonRequest(HttpMethod method, string url, object body, string? origin)
    {
        var req = new HttpRequestMessage(method, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, new MediaTypeHeaderValue("application/json"))
        };
        if (origin is not null)
        {
            req.Headers.Add("Origin", origin);
        }

        return req;
    }
}
