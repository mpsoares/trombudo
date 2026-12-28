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
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>AUTH-01: local accounts, cookie session, lockout, CSRF origin check and admin user management.</summary>
public sealed class LocalAuthTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SameOrigin = "http://localhost";
    private const string StrongPassword = "correct-horse-battery-1";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    // ---- configuration & modes -------------------------------------------------------------------------------

    [Theory]
    [InlineData("Local", true, false)]
    [InlineData("EntraId", false, true)]
    [InlineData("Hybrid", true, true)]
    public async Task AuthConfig_ReportsWhichSignInMethodsTheModeOffers(string mode, bool local, bool entra)
    {
        await using var host = Host(("AUTH_MODE", mode));
        using var client = host.CreateClient();

        var config = await client.GetFromJsonAsync<AuthConfigResponse>("/api/v1/auth/config", Json);

        Assert.NotNull(config);
        Assert.Equal(mode, config.Mode);
        Assert.Equal(local, config.LocalLoginEnabled);
        Assert.Equal(entra, config.EntraIdEnabled);
        Assert.False(config.DevAuthEnabled);
        Assert.Equal(12, config.MinPasswordLength);
    }

    [Fact]
    public async Task WithoutAuthMode_KeepsTheLegacyDevBehaviour_AndLocalLoginIsOff()
    {
        await using var host = Host(("AUTH_MODE", null));
        using var client = host.CreateClient();

        var config = await client.GetFromJsonAsync<AuthConfigResponse>("/api/v1/auth/config", Json);
        Assert.NotNull(config);
        Assert.Equal("Dev", config.Mode);
        Assert.True(config.DevAuthEnabled);
        Assert.False(config.LocalLoginEnabled);

        using var me = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        me.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(me)).StatusCode);

        var login = await PostJsonAsync(client, "/api/v1/auth/login", new { email = "a@b.test", password = StrongPassword });
        Assert.Equal(HttpStatusCode.NotFound, login.StatusCode);
    }

    [Theory]
    [InlineData("EntraId")]
    public async Task Login_IsNotAvailableWhenModeHasNoLocalAccounts(string mode)
    {
        await using var host = Host(("AUTH_MODE", mode));
        using var client = host.CreateClient();

        var response = await PostJsonAsync(client, "/api/v1/auth/login", new { email = "a@b.test", password = StrongPassword });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task DevHeader_IsIgnoredInLocalMode_EvenInDevelopmentWithEnableDevAuth()
    {
        await using var host = Host(("AUTH_MODE", "Local"), ("Auth:EnableDevAuth", "true"));
        using var client = host.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/users");
        request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(request)).StatusCode);
    }

    [Theory]
    [InlineData("Dev", "Production")]
    [InlineData("Bogus", "Development")]
    public void StartupFails_ForDevModeOutsideDevelopment_AndForUnknownModes(string mode, string environment)
    {
        var host = HostIn(environment, ("AUTH_MODE", mode));

        Assert.ThrowsAny<Exception>(() => host.CreateClient());
    }

    // ---- bootstrap admin -------------------------------------------------------------------------------------

    [Fact]
    public async Task Bootstrap_CreatesAnAdminThatMustChangeItsPassword_AndOnlyWhenNoAdminExists()
    {
        await ResetUsersAsync();
        var settings = new (string, string?)[]
        {
            ("AUTH_MODE", "Local"),
            ("AUTH_BOOTSTRAP_ADMIN_EMAIL", "Root@Tromba.Test"),
            ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", "first-run-password-1")
        };

        await using var host = Host(settings);
        using var client = host.CreateClient();

        var admin = Assert.Single(await ListUsersAsync(host));
        Assert.Equal("root@tromba.test", admin.Email);
        Assert.Equal(UserRole.Admin, admin.Role);
        Assert.True(admin.MustChangePassword);
        Assert.True(admin.IsActive);
        Assert.NotNull(await FindAuditAsync("User.BootstrapAdminCreated", admin.Id.ToString()));

        // First login works, but the account is held at /auth/*: everything else is forbidden until the password changes.
        var login = await LoginAsync(client, "root@tromba.test", "first-run-password-1");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.True((await login.Content.ReadFromJsonAsync<CurrentUserResponse>(Json))!.MustChangePassword);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/projects")).StatusCode);
        // Policy sync accepts API keys and users, and is not a way around the forced change either.
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/policy")).StatusCode);

        var change = await PostJsonAsync(client, "/api/v1/auth/change-password",
            new { currentPassword = "first-run-password-1", newPassword = StrongPassword }, SameOrigin);
        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);

        var me = await client.GetFromJsonAsync<CurrentUserResponse>("/api/v1/auth/me", Json);
        Assert.False(me!.MustChangePassword);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/admin/users")).StatusCode);

        // Another start with different bootstrap settings must not add or reset anything: an Admin already exists.
        await using var again = Host(
            ("AUTH_MODE", "Local"),
            ("AUTH_BOOTSTRAP_ADMIN_EMAIL", "second@tromba.test"),
            ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", "another-password-123"));
        using var _ = again.CreateClient();
        var users = await ListUsersAsync(again);
        Assert.Equal("root@tromba.test", Assert.Single(users).Email);
    }

    [Fact]
    public async Task Bootstrap_IsSkippedWhenLocalSignInIsOff_AndRejectsWeakPasswords()
    {
        await ResetUsersAsync();

        await using (var entra = Host(
                         ("AUTH_MODE", "EntraId"),
                         ("AUTH_BOOTSTRAP_ADMIN_EMAIL", "root@tromba.test"),
                         ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", "first-run-password-1")))
        {
            using var _ = entra.CreateClient();
            Assert.Empty(await ListUsersAsync(entra));
        }

        var weak = Host(
            ("AUTH_MODE", "Local"),
            ("AUTH_BOOTSTRAP_ADMIN_EMAIL", "root@tromba.test"),
            ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", "short"));
        var error = Assert.ThrowsAny<Exception>(() => weak.CreateClient());
        Assert.DoesNotContain("short\"", error.ToString());
        Assert.Empty(await ListUsersAsync(factory));
    }

    // ---- login, lockout, enumeration ------------------------------------------------------------------------

    [Fact]
    public async Task Login_FailuresAreIndistinguishable_NoMatterWhyTheyFailed()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "active@tromba.test", StrongPassword, UserRole.Dev);
        await SeedUserAsync(host, "disabled@tromba.test", StrongPassword, UserRole.Dev, isActive: false);
        using var client = host.CreateClient();

        var since = DateTimeOffset.UtcNow.AddSeconds(-1);
        var unknown = await LoginAsync(client, "nobody@tromba.test", StrongPassword);
        var wrong = await LoginAsync(client, "active@tromba.test", "not-the-password-1");
        var disabled = await LoginAsync(client, "disabled@tromba.test", StrongPassword);

        foreach (var response in new[] { unknown, wrong, disabled })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        var bodies = await Task.WhenAll(new[] { unknown, wrong, disabled }.Select(ProblemSummaryAsync));
        Assert.All(bodies, body => Assert.Equal(bodies[0], body));
        Assert.Contains("Invalid credentials", bodies[0]);
        Assert.False(unknown.Headers.Contains("Set-Cookie"));

        // The audit entry for an unknown email must hold nothing derived from what was typed.
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var failure = await db.AuditLogs.AsNoTracking()
            .Where(a => a.Action == "Auth.LoginFailed" && a.Timestamp >= since && a.EntityId == "unknown")
            .SingleAsync();
        Assert.Equal("anonymous", failure.Actor);
        Assert.DoesNotContain("nobody", failure.DetailsJson);
        Assert.DoesNotContain("attempted", failure.DetailsJson);
    }

    [Fact]
    public async Task Login_LocksTheAccountAfterFiveConsecutiveFailures_ThenAllowsItAfterTheLockoutEnds()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var userId = await SeedUserAsync(host, "lock@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient();

        // A success in between resets the streak, so these four do not lock the account.
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(client, "lock@tromba.test", "wrong-password-12")).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, "lock@tromba.test", StrongPassword)).StatusCode);

        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(client, "lock@tromba.test", "wrong-password-12")).StatusCode);
        }

        // Locked: even the right password gets the same generic 401.
        var locked = await LoginAsync(client, "lock@tromba.test", StrongPassword);
        Assert.Equal(HttpStatusCode.Unauthorized, locked.StatusCode);
        Assert.Contains("Invalid credentials", await ProblemSummaryAsync(locked));

        var row = await GetUserAsync(host, userId);
        Assert.NotNull(row.LockoutUntilUtc);
        Assert.InRange(row.LockoutUntilUtc!.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(14), TimeSpan.FromMinutes(15.5));

        await UpdateUserAsync(host, userId, u => u.LockoutUntilUtc = DateTimeOffset.UtcNow.AddSeconds(-1));
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, "lock@tromba.test", StrongPassword)).StatusCode);
        Assert.Equal(0, (await GetUserAsync(host, userId)).FailedLoginCount);
        Assert.Contains(await AuditActionsAsync(), a => a == "Auth.LoginFailed");
    }

    [Fact]
    public async Task Login_UsesConfiguredLockoutLimit()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"), ("AUTH_LOCKOUT_MAX_ATTEMPTS", "2"), ("AUTH_LOCKOUT_MINUTES", "30"));
        var userId = await SeedUserAsync(host, "cfg@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient();

        await LoginAsync(client, "cfg@tromba.test", "wrong-password-12");
        await LoginAsync(client, "cfg@tromba.test", "wrong-password-12");

        var row = await GetUserAsync(host, userId);
        Assert.InRange(row.LockoutUntilUtc!.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(29), TimeSpan.FromMinutes(30.5));
    }

    // ---- session cookie --------------------------------------------------------------------------------------

    [Fact]
    public async Task SessionCookie_IsHttpOnlySameSiteLaxSecure_AndBoundedBySessionHours()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"), ("AUTH_COOKIE_SECURE", null), ("AUTH_SESSION_HOURS", "2"));
        await SeedUserAsync(host, "cookie@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = false
        });

        var response = await PostJsonAsync(client, "/api/v1/auth/login",
            new { email = "cookie@tromba.test", password = StrongPassword }, "https://localhost");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), c => c.StartsWith("tromba.session=", StringComparison.Ordinal));
        var lower = cookie.ToLowerInvariant();
        Assert.Contains("; httponly", lower);
        Assert.Contains("; secure", lower);
        Assert.Contains("samesite=lax", lower);

        var expires = lower.Split(';').Select(p => p.Trim()).Single(p => p.StartsWith("expires=", StringComparison.Ordinal))["expires=".Length..];
        var lifetime = DateTimeOffset.Parse(expires) - DateTimeOffset.UtcNow;
        Assert.InRange(lifetime, TimeSpan.FromHours(1.9), TimeSpan.FromHours(2.1));
    }

    [Fact]
    public async Task SessionCookie_OmitsSecureOnlyWhenExplicitlyConfiguredForLocalHttp()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"), ("AUTH_COOKIE_SECURE", "false"));
        await SeedUserAsync(host, "plain@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });

        var response = await LoginAsync(client, "plain@tromba.test", StrongPassword);

        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie")).ToLowerInvariant();
        Assert.DoesNotContain("; secure", cookie);
        Assert.Contains("; httponly", cookie);
    }

    [Fact]
    public async Task Me_ReturnsTheSignedInUser_AndLogoutEndsTheBrowserSession()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "me@tromba.test", StrongPassword, UserRole.Auditor, displayName: "Mia Auditor");
        using var client = host.CreateClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, "ME@Tromba.Test ", StrongPassword)).StatusCode);

        var me = await client.GetFromJsonAsync<CurrentUserResponse>("/api/v1/auth/me", Json);
        Assert.Equal("me@tromba.test", me!.User);
        Assert.Equal("Mia Auditor", me.DisplayName);
        Assert.Contains("Auditor", me.Roles);
        Assert.Equal(AuthSchemes.Session, me.AuthScheme);
        Assert.False(me.DevAuthEnabled);
        Assert.Equal("Local", me.AuthMode);

        Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(client, "/api/v1/auth/logout", new { }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/auth/me")).StatusCode);

        // Logging out again, or with no session at all, is not an error.
        Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(client, "/api/v1/auth/logout", new { })).StatusCode);
    }

    // ---- sessions die with the account state -----------------------------------------------------------------

    [Fact]
    public async Task DisablingAUser_EndsTheirSessionOnTheNextRequest_AndReEnablingDoesNotRevive_It()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "boss@tromba.test", StrongPassword, UserRole.Admin);
        var victimId = await SeedUserAsync(host, "victim@tromba.test", StrongPassword, UserRole.Dev);
        using var admin = host.CreateClient();
        using var victim = host.CreateClient();
        await LoginAsync(admin, "boss@tromba.test", StrongPassword);
        await LoginAsync(victim, "victim@tromba.test", StrongPassword);
        Assert.Equal(HttpStatusCode.OK, (await victim.GetAsync("/api/v1/auth/me")).StatusCode);

        var disable = await PatchJsonAsync(admin, $"/api/v1/admin/users/{victimId}", new { isActive = false }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, disable.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await victim.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(victim, "victim@tromba.test", StrongPassword)).StatusCode);

        var enable = await PatchJsonAsync(admin, $"/api/v1/admin/users/{victimId}", new { isActive = true }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, enable.StatusCode);
        using var staleCookieClient = host.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(staleCookieClient, "victim@tromba.test", StrongPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await victim.GetAsync("/api/v1/auth/me")).StatusCode);

        var actions = await AuditActionsAsync();
        Assert.Contains("User.Disabled", actions);
        Assert.Contains("User.Enabled", actions);
    }

    [Fact]
    public async Task ResettingAPassword_EndsActiveSessions_AndForcesTheNextLoginToChangeIt()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "boss@tromba.test", StrongPassword, UserRole.Admin);
        var targetId = await SeedUserAsync(host, "target@tromba.test", StrongPassword, UserRole.Dev);
        using var admin = host.CreateClient();
        using var target = host.CreateClient();
        await LoginAsync(admin, "boss@tromba.test", StrongPassword);
        await LoginAsync(target, "target@tromba.test", StrongPassword);

        var reset = await PostJsonAsync(admin, $"/api/v1/admin/users/{targetId}/reset-password", new { }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        var body = (await reset.Content.ReadFromJsonAsync<ResetPasswordResponse>(Json))!;
        Assert.False(string.IsNullOrEmpty(body.TemporaryPassword));
        Assert.True(body.User.MustChangePassword);

        Assert.Equal(HttpStatusCode.Unauthorized, (await target.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(target, "target@tromba.test", StrongPassword)).StatusCode);

        var login = await LoginAsync(target, "target@tromba.test", body.TemporaryPassword!);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.True((await login.Content.ReadFromJsonAsync<CurrentUserResponse>(Json))!.MustChangePassword);
        Assert.Equal(HttpStatusCode.Forbidden, (await target.GetAsync("/api/v1/projects")).StatusCode);

        // The admin cannot reset their own password here.
        var self = await GetUserByEmailAsync(host, "boss@tromba.test");
        Assert.Equal(HttpStatusCode.Conflict,
            (await PostJsonAsync(admin, $"/api/v1/admin/users/{self.Id}/reset-password", new { }, SameOrigin)).StatusCode);
    }

    [Fact]
    public async Task ChangingYourPassword_KeepsThisSession_AndEndsEveryOtherOne()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "pw@tromba.test", StrongPassword, UserRole.Dev);
        using var here = host.CreateClient();
        using var elsewhere = host.CreateClient();
        await LoginAsync(here, "pw@tromba.test", StrongPassword);
        await LoginAsync(elsewhere, "pw@tromba.test", StrongPassword);

        var wrongCurrent = await PostJsonAsync(here, "/api/v1/auth/change-password",
            new { currentPassword = "wrong-password-12", newPassword = "brand-new-password-1" }, SameOrigin);
        Assert.Equal(HttpStatusCode.BadRequest, wrongCurrent.StatusCode);

        var tooShort = await PostJsonAsync(here, "/api/v1/auth/change-password",
            new { currentPassword = StrongPassword, newPassword = "short" }, SameOrigin);
        Assert.Equal(HttpStatusCode.BadRequest, tooShort.StatusCode);

        var same = await PostJsonAsync(here, "/api/v1/auth/change-password",
            new { currentPassword = StrongPassword, newPassword = StrongPassword }, SameOrigin);
        Assert.Equal(HttpStatusCode.BadRequest, same.StatusCode);

        var changed = await PostJsonAsync(here, "/api/v1/auth/change-password",
            new { currentPassword = StrongPassword, newPassword = "brand-new-password-1" }, SameOrigin);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await here.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await elsewhere.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(elsewhere, "pw@tromba.test", StrongPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(elsewhere, "pw@tromba.test", "brand-new-password-1")).StatusCode);
    }

    [Fact]
    public async Task ChangePassword_IsRefusedWhileLockedOut_SoAHijackedSessionCannotKeepGuessing()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"), ("AUTH_LOCKOUT_MAX_ATTEMPTS", "3"));
        var userId = await SeedUserAsync(host, "guess@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient();
        await LoginAsync(client, "guess@tromba.test", StrongPassword);

        for (var i = 0; i < 3; i++)
        {
            var wrong = await PostJsonAsync(client, "/api/v1/auth/change-password",
                new { currentPassword = "wrong-password-12", newPassword = "brand-new-password-1" }, SameOrigin);
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        }

        Assert.NotNull((await GetUserAsync(host, userId)).LockoutUntilUtc);
        var locked = await PostJsonAsync(client, "/api/v1/auth/change-password",
            new { currentPassword = StrongPassword, newPassword = "brand-new-password-1" }, SameOrigin);
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(client, "guess@tromba.test", "brand-new-password-1")).StatusCode);
    }

    // ---- authorization ---------------------------------------------------------------------------------------

    [Theory]
    [InlineData(UserRole.Dev)]
    [InlineData(UserRole.LicenseAuditor)]
    [InlineData(UserRole.AppSecAuditor)]
    [InlineData(UserRole.Auditor)]
    public async Task AdminUserEndpoints_AreForbiddenForNonAdmins(UserRole role)
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var someoneId = await SeedUserAsync(host, "someone@tromba.test", StrongPassword, UserRole.Dev);
        await SeedUserAsync(host, "plain@tromba.test", StrongPassword, role);
        using var anonymous = host.CreateClient();
        using var client = host.CreateClient();
        await LoginAsync(client, "plain@tromba.test", StrongPassword);

        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/admin/users")).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(client, "/api/v1/admin/users",
            new { email = "x@tromba.test", displayName = "X", role = "Admin" }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PatchJsonAsync(client, $"/api/v1/admin/users/{someoneId}",
            new { role = "Admin" }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(client, $"/api/v1/admin/users/{someoneId}/reset-password",
            new { }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/projects")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/policy?project=none-such")).StatusCode);
    }

    [Fact]
    public async Task AdminCanCreateListAndUpdateUsers_WithoutEverSeeingSecrets()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "boss@tromba.test", StrongPassword, UserRole.Admin);
        using var admin = host.CreateClient();
        await LoginAsync(admin, "boss@tromba.test", StrongPassword);

        var created = await PostJsonAsync(admin, "/api/v1/admin/users",
            new { email = "  New.Person@Tromba.Test ", displayName = "New Person", role = "Auditor" }, SameOrigin);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var createdBody = (await created.Content.ReadFromJsonAsync<CreateAdminUserResponse>(Json))!;
        Assert.Equal("new.person@tromba.test", createdBody.User.Email);
        Assert.Equal(UserRole.Auditor, createdBody.User.Role);
        Assert.True(createdBody.User.MustChangePassword);
        Assert.True(createdBody.TemporaryPassword!.Length >= AuthOptions.MinPasswordLength);

        // The generated password works once, and forces a change.
        using var newcomer = host.CreateClient();
        var login = await LoginAsync(newcomer, "new.person@tromba.test", createdBody.TemporaryPassword!);
        Assert.True((await login.Content.ReadFromJsonAsync<CurrentUserResponse>(Json))!.MustChangePassword);

        var duplicate = await PostJsonAsync(admin, "/api/v1/admin/users",
            new { email = "NEW.person@tromba.test", displayName = "Dup", role = "Dev" }, SameOrigin);
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);

        var weak = await PostJsonAsync(admin, "/api/v1/admin/users",
            new { email = "weak@tromba.test", displayName = "Weak", role = "Dev", temporaryPassword = "short" }, SameOrigin);
        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);

        var invalid = await PostJsonAsync(admin, "/api/v1/admin/users",
            new { email = "not-an-email", displayName = "", role = "Dev" }, SameOrigin);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

        var chosen = await PostJsonAsync(admin, "/api/v1/admin/users",
            new { email = "chosen@tromba.test", displayName = "Chosen", role = "Dev", temporaryPassword = "chosen-password-123" }, SameOrigin);
        Assert.Equal(HttpStatusCode.Created, chosen.StatusCode);
        Assert.Null((await chosen.Content.ReadFromJsonAsync<CreateAdminUserResponse>(Json))!.TemporaryPassword);

        var patched = await PatchJsonAsync(admin, $"/api/v1/admin/users/{createdBody.User.Id}",
            new { displayName = "Renamed", role = "Dev" }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        var patchedBody = (await patched.Content.ReadFromJsonAsync<AdminUserResponse>(Json))!;
        Assert.Equal("Renamed", patchedBody.DisplayName);
        Assert.Equal(UserRole.Dev, patchedBody.Role);
        Assert.Equal(HttpStatusCode.NotFound,
            (await PatchJsonAsync(admin, $"/api/v1/admin/users/{Guid.NewGuid()}", new { displayName = "Ghost" }, SameOrigin)).StatusCode);

        var listJson = await admin.GetStringAsync("/api/v1/admin/users");
        Assert.Equal(3, JsonDocument.Parse(listJson).RootElement.GetArrayLength());
        Assert.DoesNotContain("passwordHash", listJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("securityStamp", listJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(createdBody.TemporaryPassword!, listJson);
    }

    [Fact]
    public async Task TheLastActiveAdmin_CannotBeDisabledOrDemoted()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        var bossId = await SeedUserAsync(host, "boss@tromba.test", StrongPassword, UserRole.Admin);
        using var admin = host.CreateClient();
        await LoginAsync(admin, "boss@tromba.test", StrongPassword);

        Assert.Equal(HttpStatusCode.Conflict,
            (await PatchJsonAsync(admin, $"/api/v1/admin/users/{bossId}", new { isActive = false }, SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await PatchJsonAsync(admin, $"/api/v1/admin/users/{bossId}", new { role = "Dev" }, SameOrigin)).StatusCode);

        var secondId = await SeedUserAsync(host, "second@tromba.test", StrongPassword, UserRole.Admin);
        Assert.Equal(HttpStatusCode.OK,
            (await PatchJsonAsync(admin, $"/api/v1/admin/users/{secondId}", new { isActive = false }, SameOrigin)).StatusCode);
    }

    // ---- CSRF ------------------------------------------------------------------------------------------------

    [Fact]
    public async Task CookieSession_RejectsStateChangingRequestsFromOtherOrigins()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"), ("Cors:AllowedOrigins:0", "http://127.0.0.1:5173"));
        await SeedUserAsync(host, "boss@tromba.test", StrongPassword, UserRole.Admin);
        using var admin = host.CreateClient();
        await LoginAsync(admin, "boss@tromba.test", StrongPassword);

        object body(string email) => new { email, displayName = "Csrf", role = "Dev" };

        Assert.Equal(HttpStatusCode.Forbidden,
            (await PostJsonAsync(admin, "/api/v1/admin/users", body("evil@tromba.test"), "https://evil.example")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await PostJsonAsync(admin, "/api/v1/admin/users", body("none@tromba.test"), origin: null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await PostJsonAsync(admin, "/api/v1/admin/users", body("null@tromba.test"), "null")).StatusCode);

        // The portal itself, and the SPA origin listed in Cors:AllowedOrigins, are fine. A Referer stands in for a missing Origin.
        Assert.Equal(HttpStatusCode.Created, (await PostJsonAsync(admin, "/api/v1/admin/users", body("same@tromba.test"), SameOrigin)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await PostJsonAsync(admin, "/api/v1/admin/users", body("spa@tromba.test"), "http://127.0.0.1:5173")).StatusCode);
        using var withReferer = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users") { Content = JsonContent.Create(body("ref@tromba.test")) };
        withReferer.Headers.Referrer = new Uri("http://localhost/admin/users");
        Assert.Equal(HttpStatusCode.Created, (await admin.SendAsync(withReferer)).StatusCode);

        // Reads are never blocked by origin, and the rejected requests changed nothing.
        using var crossRead = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/users");
        crossRead.Headers.Add("Origin", "https://evil.example");
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(crossRead)).StatusCode);
        var emails = (await ListUsersAsync(host)).Select(u => u.Email).ToArray();
        Assert.DoesNotContain("evil@tromba.test", emails);
        Assert.DoesNotContain("none@tromba.test", emails);
    }

    [Fact]
    public async Task Login_RejectsAForeignOrigin_ButAcceptsClientsThatSendNone()
    {
        await ResetUsersAsync();
        await using var host = Host(("AUTH_MODE", "Local"));
        await SeedUserAsync(host, "csrf@tromba.test", StrongPassword, UserRole.Dev);
        using var client = host.CreateClient();

        var forged = await PostJsonAsync(client, "/api/v1/auth/login",
            new { email = "csrf@tromba.test", password = StrongPassword }, "https://evil.example");
        Assert.Equal(HttpStatusCode.Forbidden, forged.StatusCode);
        Assert.False(forged.Headers.Contains("Set-Cookie"));

        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(client, "csrf@tromba.test", StrongPassword)).StatusCode);
    }

    // ---- API keys keep working -------------------------------------------------------------------------------

    [Theory]
    [InlineData("Local")]
    [InlineData("Hybrid")]
    public async Task ApiKeys_StillAuthenticatePipelineEndpoints_WithoutOriginOrCookie(string mode)
    {
        await using var host = Host(("AUTH_MODE", mode));
        var key = ApiKeyHasher.Generate();
        var keyId = Guid.NewGuid();
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ApiKeys.Add(new ApiKey
            {
                Id = keyId,
                Name = $"auth01-{keyId:N}",
                KeyPrefix = key.Prefix,
                KeyHash = key.Hash,
                CreatedBy = "test",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        try
        {
            using var client = host.CreateClient();
            var slug = $"auth01-{Guid.NewGuid():N}"[..24];
            var scan = new CreateScanRequest(
                ProjectSlug: slug,
                ProjectName: "AUTH-01 pipeline probe",
                CreateProject: true,
                DefaultBranch: "main",
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: new string('a', 40),
                Source: ScanSource.CI,
                ScannedAt: DateTimeOffset.UtcNow,
                Packages: [new ScanPackageInput("nuget", $"Auth01.Probe.{slug}", "1.0.0", IsTransitive: false)],
                Findings: []);

            // A browser session is not involved, so no Origin header is needed (and none is sent).
            using var post = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans") { Content = JsonContent.Create(scan, options: Json) };
            post.Headers.Add(AuthHeaders.ApiKey, key.RawKey);
            Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(post)).StatusCode);

            using var policy = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/policy?project={slug}");
            policy.Headers.Add(AuthHeaders.ApiKey, key.RawKey);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(policy)).StatusCode);

            // And an API key is not a user session.
            using var asUser = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/users");
            asUser.Headers.Add(AuthHeaders.ApiKey, key.RawKey);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(asUser)).StatusCode);
        }
        finally
        {
            using var scope = host.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.ApiKeys.Where(k => k.Id == keyId).ExecuteDeleteAsync();
        }
    }

    // ---- audit trail & secrecy -------------------------------------------------------------------------------

    [Fact]
    public async Task AuthEvents_AreAudited_AndNoSecretReachesTheAuditLogOrTheApplicationLog()
    {
        await ResetUsersAsync();
        var since = DateTimeOffset.UtcNow.AddSeconds(-1);
        var logs = new CapturingLoggerProvider();
        const string bootstrapPassword = "bootstrap-secret-pw-1";
        const string newPassword = "rotated-secret-pw-12";
        const string wrongPassword = "wrong-secret-pw-123";

        await using var host = Host(
            [("AUTH_MODE", "Local"), ("AUTH_BOOTSTRAP_ADMIN_EMAIL", "root@tromba.test"), ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", bootstrapPassword)],
            logs);
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });

        // Unknown user typing a password into the email field, a wrong password, then a real session.
        await LoginAsync(client, wrongPassword, wrongPassword);
        await LoginAsync(client, "root@tromba.test", wrongPassword);
        var login = await LoginAsync(client, "root@tromba.test", bootstrapPassword);
        var cookie = login.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("tromba.session=", StringComparison.Ordinal)).Split(';')[0];
        var cookieValue = cookie["tromba.session=".Length..];
        client.DefaultRequestHeaders.Add("Cookie", cookie);

        var change = await PostJsonAsync(client, "/api/v1/auth/change-password",
            new { currentPassword = bootstrapPassword, newPassword }, SameOrigin);
        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);
        var freshCookie = change.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("tromba.session=", StringComparison.Ordinal)).Split(';')[0];
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", freshCookie);

        var created = await PostJsonAsync(client, "/api/v1/admin/users",
            new { email = "audit@tromba.test", displayName = "Audit", role = "Dev" }, SameOrigin);
        var generated = (await created.Content.ReadFromJsonAsync<CreateAdminUserResponse>(Json))!;
        var userId = generated.User.Id;
        var patched = await PatchJsonAsync(client, $"/api/v1/admin/users/{userId}", new { role = "Auditor" }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        var reset = await PostJsonAsync(client, $"/api/v1/admin/users/{userId}/reset-password", new { }, SameOrigin);
        var resetPassword = (await reset.Content.ReadFromJsonAsync<ResetPasswordResponse>(Json))!.TemporaryPassword!;
        Assert.Equal(HttpStatusCode.NoContent, (await PostJsonAsync(client, "/api/v1/auth/logout", new { }, SameOrigin)).StatusCode);

        var actions = await AuditActionsAsync(since);
        foreach (var expected in new[]
                 {
                     "User.BootstrapAdminCreated", "Auth.LoginFailed", "Auth.LoginSucceeded", "Auth.PasswordChanged",
                     "User.Created", "User.Updated", "User.PasswordReset", "Auth.Logout"
                 })
        {
            Assert.Contains(expected, actions);
        }

        string[] secrets =
        [
            bootstrapPassword, newPassword, wrongPassword, generated.TemporaryPassword!, resetPassword,
            cookieValue, freshCookie["tromba.session=".Length..]
        ];
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var hashes = await db.Users.Select(u => u.PasswordHash!).ToListAsync();
        var audit = await db.AuditLogs.AsNoTracking().Where(a => a.Timestamp >= since).ToListAsync();
        var auditText = string.Join('\n', audit.Select(a => $"{a.Actor}|{a.Action}|{a.EntityId}|{a.DetailsJson}"));

        foreach (var secret in secrets.Concat(hashes))
        {
            Assert.DoesNotContain(secret, auditText);
            Assert.DoesNotContain(secret, logs.Text);
        }

        Assert.DoesNotContain("AQAAAA", auditText);
        Assert.DoesNotContain("AQAAAA", logs.Text);
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    private WebApplicationFactory<Program> Host(params (string Key, string? Value)[] settings) =>
        Build(Environments.Development, settings, null);

    private WebApplicationFactory<Program> Host((string Key, string? Value)[] settings, CapturingLoggerProvider logs) =>
        Build(Environments.Development, settings, logs);

    private WebApplicationFactory<Program> HostIn(string environment, params (string Key, string? Value)[] settings) =>
        Build(environment, settings, null);

    private WebApplicationFactory<Program> Build(string environment, (string Key, string? Value)[] settings, CapturingLoggerProvider? logs) =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(environment);
            builder.ConfigureAppConfiguration((_, config) =>
            {
                var values = new Dictionary<string, string?> { ["AUTH_COOKIE_SECURE"] = "false" };
                foreach (var (key, value) in settings)
                {
                    values[key] = value;
                }

                config.AddInMemoryCollection(values);
            });
            if (logs is not null)
            {
                builder.ConfigureLogging(logging => logging.AddProvider(logs));
            }
        });

    private static Task<HttpResponseMessage> LoginAsync(HttpClient client, string email, string password) =>
        PostJsonAsync(client, "/api/v1/auth/login", new { email, password }, SameOrigin);

    private static async Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        await client.SendAsync(JsonRequest(HttpMethod.Post, url, body, origin));

    private static async Task<HttpResponseMessage> PatchJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        await client.SendAsync(JsonRequest(HttpMethod.Patch, url, body, origin));

    private static HttpRequestMessage JsonRequest(HttpMethod method, string url, object body, string? origin)
    {
        var request = new HttpRequestMessage(method, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, new MediaTypeHeaderValue("application/json"))
        };
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        return request;
    }

    private static async Task<string> ProblemSummaryAsync(HttpResponseMessage response)
    {
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = doc.RootElement;
        return $"{(int)response.StatusCode}|{root.GetProperty("title").GetString()}|{root.GetProperty("detail").GetString()}";
    }

    private async Task ResetUsersAsync()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await db.Database.MigrateAsync();
        await db.Users.ExecuteDeleteAsync();
    }

    private static async Task<Guid> SeedUserAsync(
        WebApplicationFactory<Program> host,
        string email,
        string password,
        UserRole role,
        bool isActive = true,
        bool mustChangePassword = false,
        string? displayName = null)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var now = DateTimeOffset.UtcNow;
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = User.NormalizeEmail(email),
            DisplayName = displayName ?? email,
            AuthProvider = UserAuthProvider.Local,
            Role = role,
            IsActive = isActive,
            MustChangePassword = mustChangePassword,
            SecurityStamp = User.NewSecurityStamp(),
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        user.PasswordHash = hasher.HashPassword(user, password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user.Id;
    }

    private async Task<List<AdminUserResponse>> ListUsersAsync(WebApplicationFactory<Program> host)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var users = await db.Users.AsNoTracking().OrderBy(u => u.Email).ToListAsync();
        return users.Select(u => new AdminUserResponse(
            u.Id, u.Email, u.DisplayName, u.AuthProvider, u.Role, u.IsActive, u.MustChangePassword,
            u.LockoutUntilUtc, u.LastLoginAtUtc, u.CreatedAtUtc, u.UpdatedAtUtc)).ToList();
    }

    private static async Task<User> GetUserAsync(WebApplicationFactory<Program> host, Guid id)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        return await db.Users.AsNoTracking().FirstAsync(u => u.Id == id);
    }

    private static async Task<User> GetUserByEmailAsync(WebApplicationFactory<Program> host, string email)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        return await db.Users.AsNoTracking().FirstAsync(u => u.Email == email);
    }

    private static async Task UpdateUserAsync(WebApplicationFactory<Program> host, Guid id, Action<User> change)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var user = await db.Users.FirstAsync(u => u.Id == id);
        change(user);
        await db.SaveChangesAsync();
    }

    private async Task<AuditLog?> FindAuditAsync(string action, string entityId)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        return await db.AuditLogs.AsNoTracking().OrderByDescending(a => a.Timestamp)
            .FirstOrDefaultAsync(a => a.Action == action && a.EntityId == entityId);
    }

    private async Task<List<string>> AuditActionsAsync(DateTimeOffset? since = null)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var from = since ?? DateTimeOffset.UtcNow.AddMinutes(-10);
        return await db.AuditLogs.AsNoTracking().Where(a => a.Timestamp >= from).Select(a => a.Action).Distinct().ToListAsync();
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> _lines = new();

        public string Text => string.Join('\n', _lines);

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, _lines);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(string category, System.Collections.Concurrent.ConcurrentQueue<string> lines) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                lines.Enqueue($"{category}: {formatter(state, exception)} {exception}");
        }
    }
}
