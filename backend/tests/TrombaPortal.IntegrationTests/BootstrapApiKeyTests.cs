using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Has its own schema, because a bootstrap key that exists already changes what the next start does.</summary>
public sealed class BootstrapApiKeyTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string _schema = "bootstrap_" + Guid.NewGuid().ToString("N");
    private readonly string _secret = ApiKeyHasher.Generate().RawKey;
    private string _connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await SqlAsync($"CREATE SCHEMA {_schema}");
    }

    public Task DisposeAsync() => SqlAsync($"DROP SCHEMA {_schema} CASCADE");

    [Theory]
    [InlineData("rotate")]
    [InlineData("revoke")]
    public async Task ARestart_DoesNotBringBackASecretThatWasReplaced(string action)
    {
        string? replacement = null;
        await using (var first = Start())
        {
            Assert.Equal(HttpStatusCode.OK, await UseAsync(first, _secret));
            Guid id;
            using (var scope = first.Services.CreateScope())
                id = (await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().ApiKeys.SingleAsync()).Id;

            using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/api-keys/{id}/{action}")
                { Content = JsonContent.Create(new RotateApiKeyRequest(null)) };
            request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
            using var client = first.CreateClient();
            var response = (await client.SendAsync(request)).EnsureSuccessStatusCode();
            if (action == "rotate") replacement = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("rawKey").GetString();
            Assert.Equal(HttpStatusCode.Unauthorized, await UseAsync(first, _secret));
        }

        await using var second = Start();
        Assert.Equal(HttpStatusCode.Unauthorized, await UseAsync(second, _secret));
        if (replacement != null) Assert.Equal(HttpStatusCode.OK, await UseAsync(second, replacement));
    }

    [Fact]
    public async Task ARestart_KeepsAnUnchangedKey()
    {
        await using (var first = Start()) Assert.Equal(HttpStatusCode.OK, await UseAsync(first, _secret));
        await using var second = Start();
        Assert.Equal(HttpStatusCode.OK, await UseAsync(second, _secret));
    }

    private WebApplicationFactory<Program> Start() => root.WithWebHostBuilder(builder =>
    {
        builder.UseEnvironment(Environments.Development);
        builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
        builder.UseSetting("Database:AutoMigrate", "true");
        builder.UseSetting("Auth:BootstrapApiKey", _secret);
        foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync" })
            builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
    });

    private static async Task<HttpStatusCode> UseAsync(WebApplicationFactory<Program> app, string key)
    {
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/policy");
        request.Headers.Add(AuthHeaders.ApiKey, key);
        return (await client.SendAsync(request)).StatusCode;
    }

    private async Task SqlAsync(string sql)
    {
        await using var connection = new NpgsqlConnection(_connection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }
}
