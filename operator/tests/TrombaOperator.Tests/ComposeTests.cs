using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class ComposeTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>
{
    private sealed class UsageProbe(string key) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal(key, request.Headers.GetValues("X-Quota-Key").Single());
            Assert.Equal("https://acme.internal/internal/operator/usage", request.RequestUri!.AbsoluteUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new ResourceUsage(Calls == 1 ? "another" : "acme", "2027-01", 4, 3, 2, 1, 0))
            });
        }
    }

    [Fact]
    public async Task PrivateUsageNeverMixesTenantsOrSendsKeysOverPlainHttp()
    {
        var key = Guid.NewGuid().ToString("N");
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        var probe = new UsageProbe(key);
        using var client = new HttpClient(probe);
        var reader = new UsageReader(client, config);
        config["QuotaReaders:acme:Key"] = key;
        config["QuotaReaders:acme:Origin"] = "http://acme.internal";
        Assert.Null(await reader.ReadAsync("acme", false, default));
        Assert.Equal(0, probe.Calls);
        config["QuotaReaders:acme:Origin"] = "https://acme.internal";
        Assert.Null(await reader.ReadAsync("acme", false, default));
        Assert.Equal(4, (await reader.ReadAsync("acme", false, default))!.Projects);
    }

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
