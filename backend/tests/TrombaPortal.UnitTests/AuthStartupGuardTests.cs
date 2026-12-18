using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Api.Auth;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class AuthStartupGuardTests
{
    private static void Register(Dictionary<string, string?> settings)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddTrombaAuth(builder.Configuration, builder.Environment);
    }

    [Fact]
    public void TenantWithoutAudienceOrClientId_FailsAtStartup()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            Register(new() { ["Auth:EntraId:TenantId"] = "11111111-1111-1111-1111-111111111111" }));
        Assert.Contains("Audience", error.Message);
    }

    [Fact]
    public void TenantWithClientId_Starts() =>
        Register(new()
        {
            ["Auth:EntraId:TenantId"] = "11111111-1111-1111-1111-111111111111",
            ["Auth:EntraId:ClientId"] = "22222222-2222-2222-2222-222222222222"
        });

    [Fact]
    public void NoTenant_Starts() => Register(new());
}
