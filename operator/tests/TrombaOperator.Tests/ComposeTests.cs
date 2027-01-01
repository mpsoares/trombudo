using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class ComposeTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task ComposeHasNoClusterOrManagementEvenWithDatabaseHost()
    {
        using var app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("OPERATOR_MODE", "Compose");
            builder.UseSetting("DATABASE_HOST", "ignored");
            builder.ConfigureTestServices(services =>
                services.AddHttpClient<ComposePortal>().ConfigurePrimaryHttpMessageHandler(() => new Probes()));
        });
        using var client = app.CreateClient();
        Assert.Null(app.Services.GetService<ICluster>());
        Assert.Null(app.Services.GetService<CompanyManager>());
        Assert.Contains("Local portal", await client.GetStringAsync("/api/companies"));
        using var write = new HttpRequestMessage(HttpMethod.Post, "/api/companies/local/suspend");
        write.Headers.Add("Origin", "http://localhost");
        Assert.Equal(HttpStatusCode.NotFound, (await client.SendAsync(write)).StatusCode);
        client.DefaultRequestHeaders.Host = "other.example";
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/companies")).StatusCode);
    }

    [Fact]
    public async Task ReportsBothFailuresThenRecovers()
    {
        var handler = new Probes { Fail = true };
        using var client = new HttpClient(handler);
        var portal = new ComposePortal(client, new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["FRONTEND_PORT"] = "5123" }).Build());
        var local = Assert.Single((await portal.ReadAsync(default)).Companies);
        Assert.Equal(CompanyState.NotReady, local.State);
        Assert.Equal(2, local.Problems.Count);
        Assert.Equal("http://127.0.0.1:5123", local.Address);
        handler.Fail = false;
        handler.ProxyFailure = true;
        var degraded = Assert.Single((await portal.ReadAsync(default)).Companies);
        Assert.Equal(CompanyState.NotReady, degraded.State);
        Assert.Contains("proxy", Assert.Single(degraded.Problems));
        handler.ProxyFailure = false;
        Assert.Equal(CompanyState.Running, Assert.Single((await portal.ReadAsync(default)).Companies).State);
    }

    private sealed class Probes : HttpMessageHandler
    {
        public bool Fail { get; set; }
        public bool ProxyFailure { get; set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var status = request.RequestUri!.AbsoluteUri switch
            {
                "http://backend:8080/readyz" => Fail ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK,
                "http://frontend/health" => ProxyFailure ? HttpStatusCode.NotFound : HttpStatusCode.OK,
                "http://frontend/" => Fail ? throw new TaskCanceledException() : HttpStatusCode.OK,
                _ => throw new InvalidOperationException()
            };
            return Task.FromResult(new HttpResponseMessage(status));
        }
    }
}
