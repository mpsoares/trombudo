using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Api.Auth;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class LocalAuthUnitTests
{
    private static IHostEnvironment Env(string name) => new TestEnvironment(name);

    private static AuthOptions Load(params (string Key, string? Value)[] settings) =>
        AuthOptions.Load(new ConfigurationBuilder().AddInMemoryCollection(
            settings.ToDictionary(s => s.Key, s => s.Value)).Build());

    // ---- mode resolution -------------------------------------------------------------------------------------

    [Theory]
    [InlineData(null, "Development", true, AuthMode.Dev)]
    [InlineData(null, "Development", false, AuthMode.EntraId)]
    [InlineData(null, "Production", true, AuthMode.EntraId)]
    [InlineData("", "Production", false, AuthMode.EntraId)]
    [InlineData("local", "Production", false, AuthMode.Local)]
    [InlineData("Hybrid", "Production", true, AuthMode.Hybrid)]
    [InlineData("Local", "Development", true, AuthMode.Local)]
    [InlineData("Dev", "Development", false, AuthMode.Dev)]
    public void ResolveMode_KeepsTheLegacyDefaultWhenUnset(string? mode, string environment, bool enableDevAuth, AuthMode expected)
    {
        var options = new AuthOptions { Mode = mode, EnableDevAuth = enableDevAuth };

        Assert.Equal(expected, options.ResolveMode(Env(environment)));
    }

    [Theory]
    [InlineData("Dev", "Development", true)]
    [InlineData("Dev", "Production", false)]
    [InlineData("Local", "Development", false)]
    [InlineData("Hybrid", "Development", false)]
    [InlineData("EntraId", "Development", false)]
    public void DevAuth_IsOnlyActiveInDevModeOnDevelopment(string mode, string environment, bool expected) =>
        Assert.Equal(expected, new AuthOptions { Mode = mode, EnableDevAuth = true }.IsDevAuthActive(Env(environment)));

    [Fact]
    public void FlatEnvironmentNames_OverrideTheAuthSection()
    {
        var options = Load(
            ("Auth:Mode", "EntraId"),
            ("Auth:SessionHours", "3"),
            ("AUTH_MODE", "Hybrid"),
            ("AUTH_SESSION_HOURS", "8"),
            ("AUTH_COOKIE_SECURE", "false"),
            ("AUTH_LOCKOUT_MAX_ATTEMPTS", "7"),
            ("AUTH_LOCKOUT_MINUTES", "20"),
            ("AUTH_BOOTSTRAP_ADMIN_EMAIL", " root@tromba.test "));

        Assert.Equal("Hybrid", options.Mode);
        Assert.Equal(8, options.SessionHours);
        Assert.False(options.CookieSecure);
        Assert.Equal(7, options.LockoutMaxAttempts);
        Assert.Equal(20, options.LockoutMinutes);
        Assert.Equal("root@tromba.test", options.BootstrapAdminEmail);
    }

    [Fact]
    public void Defaults_MatchTheSpec()
    {
        var options = Load();

        Assert.Equal(12, options.SessionHours);
        Assert.True(options.CookieSecure);
        Assert.Equal(5, options.LockoutMaxAttempts);
        Assert.Equal(15, options.LockoutMinutes);
        Assert.Equal(12, AuthOptions.MinPasswordLength);
    }

    // ---- startup validation ----------------------------------------------------------------------------------

    [Theory]
    [InlineData("Bogus", "Development")]
    [InlineData("Dev", "Production")]
    [InlineData("Dev", "Staging")]
    public void Validator_RejectsUnknownModes_AndDevOutsideDevelopment(string mode, string environment) =>
        Assert.Throws<InvalidOperationException>(() =>
            AuthOptionsValidator.ThrowIfInvalid(new AuthOptions { Mode = mode }, Env(environment)));

    [Fact]
    public void Validator_RequiresBootstrapEmailAndPasswordTogether_AndAStrongPassword()
    {
        var env = Env("Production");

        Assert.Throws<InvalidOperationException>(() =>
            AuthOptionsValidator.ThrowIfInvalid(new AuthOptions { BootstrapAdminEmail = "a@b.test" }, env));
        Assert.Throws<InvalidOperationException>(() =>
            AuthOptionsValidator.ThrowIfInvalid(new AuthOptions { BootstrapAdminPassword = "long-enough-password" }, env));
        var weak = Assert.Throws<InvalidOperationException>(() =>
            AuthOptionsValidator.ThrowIfInvalid(
                new AuthOptions { BootstrapAdminEmail = "a@b.test", BootstrapAdminPassword = "tooshort" }, env));
        Assert.DoesNotContain("tooshort", weak.Message);

        AuthOptionsValidator.ThrowIfInvalid(
            new AuthOptions { BootstrapAdminEmail = "a@b.test", BootstrapAdminPassword = "long-enough-password" }, env);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(721)]
    public void Validator_BoundsTheSessionLifetime(int hours) =>
        Assert.Throws<InvalidOperationException>(() =>
            AuthOptionsValidator.ThrowIfInvalid(new AuthOptions { SessionHours = hours }, Env("Production")));

    [Fact]
    public void AddTrombaAuth_FailsAtRegistration_ForDevModeInProduction()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["AUTH_MODE"] = "Dev" });

        Assert.Throws<InvalidOperationException>(() => builder.Services.AddTrombaAuth(builder.Configuration, builder.Environment));
    }

    // ---- password policy -------------------------------------------------------------------------------------

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("12345678901", false)]
    [InlineData("123456789012", true)]
    [InlineData("a password with spaces is fine", true)]
    public void Password_NeedsAtLeastTwelveCharacters(string? password, bool valid) =>
        Assert.Equal(valid, LocalPasswordPolicy.TryValidate(password, out _));

    [Fact]
    public void Password_HasAnUpperBound_SoHashingCannotBeAbused() =>
        Assert.False(LocalPasswordPolicy.TryValidate(new string('x', AuthOptions.MaxPasswordLength + 1), out _));

    [Fact]
    public void GeneratedTemporaryPasswords_AreStrongAndDifferent()
    {
        var first = LocalPasswordPolicy.GenerateTemporary();
        var second = LocalPasswordPolicy.GenerateTemporary();

        Assert.True(LocalPasswordPolicy.TryValidate(first, out _));
        Assert.NotEqual(first, second);
    }

    // ---- CSRF origin check -----------------------------------------------------------------------------------

    [Theory]
    [InlineData("http://portal.test", true)]
    [InlineData("HTTP://PORTAL.TEST", true)]
    [InlineData("http://portal.test:8080", false)]
    [InlineData("https://portal.test", false)]
    [InlineData("https://evil.example", false)]
    [InlineData("http://portal.test.evil.example", false)]
    [InlineData("null", false)]
    [InlineData("", false)]
    [InlineData("javascript:alert(1)", false)]
    public void OriginPolicy_OnlyAllowsTheSameOrigin(string origin, bool allowed)
    {
        var request = Request("http", "portal.test");

        Assert.Equal(allowed, OriginPolicy.IsAllowed(request, origin, []));
    }

    [Fact]
    public void OriginPolicy_AllowsListedOrigins_EvenWhenAProxyDropsThePortFromHost()
    {
        var request = Request("http", "127.0.0.1");
        string[] allowed = ["http://127.0.0.1:5173", "https://tromba.example.com/"];

        Assert.True(OriginPolicy.IsAllowed(request, "http://127.0.0.1:5173", allowed));
        Assert.True(OriginPolicy.IsAllowed(request, "https://tromba.example.com", allowed));
        Assert.False(OriginPolicy.IsAllowed(request, "http://127.0.0.1:9999", allowed));
    }

    [Theory]
    [InlineData("https://portal.test", true)]
    [InlineData("https://portal.test/tromba/", true)]
    [InlineData("ftp://portal.test", false)]
    [InlineData("https://user:secret@portal.test", false)]
    [InlineData("", false)]
    public void OriginPolicy_AllowsThePublicAddress_BehindAnHttpsProxy(string publicUrl, bool allowed)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Portal:PublicUrl"] = publicUrl }).Build();
        // The proxy ends HTTPS, so the portal itself sees http.
        var request = Request("http", "portal.test");

        Assert.Equal(allowed, OriginPolicy.IsAllowed(request, "https://portal.test", OriginPolicy.ConfiguredOrigins(configuration)));
        Assert.False(OriginPolicy.IsAllowed(request, "https://other.test", OriginPolicy.ConfiguredOrigins(configuration)));
    }

    [Theory]
    [InlineData("GET", false)]
    [InlineData("HEAD", false)]
    [InlineData("OPTIONS", false)]
    [InlineData("POST", true)]
    [InlineData("PUT", true)]
    [InlineData("PATCH", true)]
    [InlineData("DELETE", true)]
    public void OriginPolicy_ClassifiesUnsafeMethods(string method, bool unsafeMethod) =>
        Assert.Equal(unsafeMethod, OriginPolicy.IsUnsafeMethod(method));

    private static HttpRequest Request(string scheme, string host)
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = scheme;
        context.Request.Host = new HostString(host);
        return context.Request;
    }

    private sealed class TestEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
