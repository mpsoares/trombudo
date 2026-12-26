using System.Net;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class ApiTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>
{
    private HttpClient Client() => root.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("PORTAL_VERSION", "1.4.0");
        builder.ConfigureTestServices(services => services.AddSingleton<ICluster>(
            new FakeCluster().With("company-acme", FakeCluster.Installed("1.3.0"))));
    }).CreateClient();

    [Fact]
    public async Task TheList_NamesStatesInWords()
    {
        var json = await Client().GetStringAsync("/api/companies");
        Assert.Contains("\"portalVersion\":\"1.4.0\"", json);
        Assert.Contains("\"state\":\"Running\"", json);
        Assert.Contains("\"versionStatus\":\"Behind\"", json);
    }

    [Theory]
    [InlineData("localhost:9000", HttpStatusCode.OK)]
    [InlineData("127.0.0.1:18080", HttpStatusCode.OK)]
    [InlineData("evil.example", HttpStatusCode.BadRequest)]
    [InlineData("localhost.evil.example", HttpStatusCode.BadRequest)]
    [InlineData("10.0.0.7:8080", HttpStatusCode.BadRequest)]
    public async Task OnlyLocalNames_AreAnswered(string host, HttpStatusCode expected)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/companies");
        request.Headers.Host = host;
        Assert.Equal(expected, (await Client().SendAsync(request)).StatusCode);
    }

    /// <summary>The page is generated from this file. After a change, run the tests with UPDATE_OPENAPI=1, then `npm run gen:api`.</summary>
    [Fact]
    public async Task TheContractOfThePage_IsCurrent()
    {
        var actual = (await Client().GetStringAsync("/openapi/v1.json")).ReplaceLineEndings("\n");
        var file = Path.Combine(Path.GetDirectoryName(ThisFile())!, "../../web/openapi.json");
        if (Environment.GetEnvironmentVariable("UPDATE_OPENAPI") == "1") await File.WriteAllTextAsync(file, actual);
        Assert.Equal((await File.ReadAllTextAsync(file)).ReplaceLineEndings("\n"), actual);
    }

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
