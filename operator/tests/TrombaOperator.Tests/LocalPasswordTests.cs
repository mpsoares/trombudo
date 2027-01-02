using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class LocalPasswordTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("operator-local-");
    private readonly string password = Guid.NewGuid().ToString("N");
    private const string Origin = "http://127.0.0.1:8090";

    private WebApplicationFactory<Program> App(string environment = "Development", string runtime = "Compose", bool sandbox = false)
    {
        var path = Path.Combine(folder.FullName, "password");
        File.WriteAllText(path, password);
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(environment);
            builder.UseSetting("OPERATOR_SANDBOX", sandbox.ToString());
            builder.UseSetting("OPERATOR_MODE", runtime);
            builder.UseSetting("OPERATOR_ACCESS", "LocalPassword");
            builder.UseSetting("Local:PasswordFile", path);
            builder.UseSetting("Local:AuditFolder", folder.FullName);
            builder.UseSetting("Local:Port", "8090");
            builder.UseSetting("POLICY_FOLDER", folder.FullName);
        });
    }

    [Theory]
    [InlineData("Production", "Compose")]
    [InlineData("Development", "Kubernetes")]
    public void RefusesCloudAndProduction(string environment, string runtime)
    {
        using var app = App(environment, runtime);
        Assert.Throws<InvalidOperationException>(() => app.CreateClient());
        using var demo = App(environment, runtime, true);
        Assert.Throws<InvalidOperationException>(() => demo.CreateClient());
    }

    [Fact]
    public async Task LoginAndPublishRequirePasswordAndSameOrigin()
    {
        using var app = App();
        using var client = app.CreateClient(new() { BaseAddress = new Uri(Origin) });
        const string login = "/auth/local";
        const string policy = "/api/companies/local/policy";
        var body = new TenantPolicy(1, "local", 1, "Local", "Professional", Limits: new(Projects: 5));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(login, new { password })).StatusCode);
        client.DefaultRequestHeaders.Add("Origin", Origin);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/subscriptions")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PutAsJsonAsync(policy, body)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync(login, new { password = "wrong" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync(login, new { password })).StatusCode);
        var session = await client.GetFromJsonAsync<OperatorAccess.Session>("/auth/session");
        Assert.True(session!.SignedIn && session.LocalPassword);
        Assert.Equal("Owner", Assert.Single(session.Roles));
        Assert.False(session.Sandbox);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/sandbox")).StatusCode);
        var billing = await client.GetFromJsonAsync<SubscriptionList>("/api/subscriptions");
        Assert.Empty(billing!.Records);
        Assert.False(billing.Configured);
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/subscriptions/local/sync",
            new SubscriptionSync("sub_test", 0))).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await client.PutAsJsonAsync(policy, body)).StatusCode);
        Assert.Equal(5, new LocalPolicy(folder.FullName).Read()!.Limits!.Projects);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/auth/login")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/auth/logout", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PutAsJsonAsync(policy, body)).StatusCode);
        Assert.DoesNotContain(password, File.ReadAllText(Path.Combine(folder.FullName, "access.jsonl")));
    }

    [Fact]
    public async Task SandboxRequiresOwnerAndOriginAndNeverWritesToLocalPolicy()
    {
        using var app = App(sandbox: true);
        using var client = app.CreateClient(new() { BaseAddress = new Uri(Origin) });
        const string api = "/api/sandbox";
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(api)).StatusCode);
        client.DefaultRequestHeaders.Add("Origin", Origin);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync("/auth/local", new { password })).StatusCode);
        Assert.True((await client.GetFromJsonAsync<OperatorAccess.Session>("/auth/session"))!.Sandbox);
        var local = new LocalPolicy(folder.FullName);
        local.Publish(new(1, "local", 1, "Real portal", "Enterprise"));
        var original = File.ReadAllBytes(Path.Combine(folder.FullName, "policy.json"));
        var view = (await client.GetFromJsonAsync<SandboxView>(api))!;
        client.DefaultRequestHeaders.Remove("Origin");
        var trial = new SandboxAction("trial", view.Version, "Starter");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(api, trial)).StatusCode);
        client.DefaultRequestHeaders.Add("Origin", Origin);
        foreach (var action in new[] { "trial", "confirm", "reset" })
        {
            var result = await client.PostAsJsonAsync(api, new SandboxAction(action, view.Version, "Starter"));
            view = (await result.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<SandboxView>())!;
            if (action == "confirm") Assert.Equal("Starter", view.Policy.Plan);
        }
        Assert.Null(view.Subscription);
        Assert.Equal(original, File.ReadAllBytes(Path.Combine(folder.FullName, "policy.json")));
        Assert.False(File.Exists(Path.Combine(folder.FullName, "subscriptions.json")));
        Assert.Contains("RunSandbox", File.ReadAllText(Path.Combine(folder.FullName, "access.jsonl")));
    }

    public void Dispose() => folder.Delete(true);
}
