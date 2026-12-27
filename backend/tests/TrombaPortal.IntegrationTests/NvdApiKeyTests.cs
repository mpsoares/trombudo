using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed partial class AdvisoryFeedsTests
{
    private const string NvdSettings = Settings + "/nvd";
    private const string NvdKey = "synthetic-nvd-key";
    private const string NvdFallback = "synthetic-nvd-environment-key";

    private readonly List<string?> nvdKeys = [];

    private WebApplicationFactory<Program> StartNvd(Func<HttpResponseMessage>? respond = null, string env = NvdFallback, bool enabled = true) =>
        Start(_ => throw new InvalidOperationException("No other request expected"), configure: builder =>
        {
            builder.UseSetting("NVD_API_KEY", env);
            builder.ConfigureServices(services =>
            {
                services.PostConfigure<ScanningOptions>(o => o.NvdEnabled = enabled);
                services.AddHttpClient(NvdRatings.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new Stub(request =>
                {
                    Assert.Equal("services.nvd.nist.gov", request.RequestUri!.Host);
                    Assert.DoesNotContain("synthetic", request.RequestUri.AbsoluteUri);
                    nvdKeys.Add(request.Headers.TryGetValues("apiKey", out var values) ? string.Join(',', values) : null);
                    return respond?.Invoke() ?? Json(new { vulnerabilities = Array.Empty<object>() });
                }));
            });
        });

    [Fact]
    public async Task NvdKey_IsAdminOnly_WriteOnly_Encrypted_AndFallsBackWhenCleared()
    {
        await using (var app = StartNvd())
        {
            using var dev = Client(app, AuthRoles.Dev);
            Assert.Equal(HttpStatusCode.Forbidden, (await dev.PutAsJsonAsync(NvdSettings, new { apiKey = NvdKey })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsync(NvdSettings + "/test", null)).StatusCode);

            using var admin = Client(app, AuthRoles.Admin);
            (await admin.PutAsJsonAsync(Settings, new { gitHubToken = Saved })).EnsureSuccessStatusCode();
            var saved = await admin.PutAsJsonAsync(NvdSettings, new { apiKey = $" {NvdKey} " });
            saved.EnsureSuccessStatusCode();
            Assert.DoesNotContain("synthetic", await saved.Content.ReadAsStringAsync());
            Assert.Equal(new AdvisoryFeedStatus(true, true, true, true), await saved.Content.ReadFromJsonAsync<AdvisoryFeedStatus>());
            Assert.Equal(new AdvisoryFeedStatus(true, true, true, true), await admin.GetFromJsonAsync<AdvisoryFeedStatus>(Settings));

            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var encrypted = (await db.AdvisoryFeedSettings.AsNoTracking().SingleAsync()).ProtectedNvdApiKey;
            Assert.False(string.IsNullOrEmpty(encrypted));
            Assert.DoesNotContain(NvdKey, encrypted);
            var audit = await db.AuditLogs.AsNoTracking().SingleAsync(a => a.Action == "Integration.NvdApiKey.Updated");
            Assert.Equal((nameof(AdvisoryFeedSettings), "1", "advisory@test.example"), (audit.EntityType, audit.EntityId, audit.Actor));
            Assert.DoesNotContain(NvdKey, audit.DetailsJson);
        }

        // Each process waits 6 seconds between requests, so each one here sends a single request.
        await using (var restarted = StartNvd())
        {
            using var admin = Client(restarted, AuthRoles.Admin);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync(NvdSettings + "/test", null)).StatusCode);
            var cleared = await admin.PutAsJsonAsync(NvdSettings, new { clearSavedKey = true });
            Assert.Equal(new AdvisoryFeedStatus(true, true, false, true), await cleared.Content.ReadFromJsonAsync<AdvisoryFeedStatus>());
            using var scope = restarted.Services.CreateScope();
            Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().AuditLogs.CountAsync(a => a.Action == "Integration.NvdApiKey.Cleared"));
        }

        await using var last = StartNvd();
        using var client = Client(last, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync(NvdSettings + "/test", null)).StatusCode);
        Assert.Equal([NvdKey, NvdFallback], nvdKeys);
    }

    [Fact]
    public async Task NvdKey_InvalidInputIsRefused()
    {
        await using var app = StartNvd();
        using var admin = Client(app, AuthRoles.Admin);
        foreach (var body in new object[]
        {
            new { }, new { apiKey = " " }, new { apiKey = NvdKey, clearSavedKey = true }, new { apiKey = "two words" },
            new { apiKey = "line\nbreak" }, new { apiKey = "schl\u00fcssel" }, new { apiKey = new string('a', 513) }
        })
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync(NvdSettings, body)).StatusCode);
        Assert.False((await admin.GetFromJsonAsync<AdvisoryFeedStatus>(Settings))!.HasSavedNvdKey);
    }

    [Theory]
    [InlineData("Invalid apiKey.", "API key")]
    [InlineData("Something else.", "NVD lookup failed")]
    public async Task NvdTest_SaysWhetherTheKeyIsTheProblem(string message, string title)
    {
        await using var app = StartNvd(() => new HttpResponseMessage(HttpStatusCode.NotFound) { Headers = { { "message", message } } });
        using var admin = Client(app, AuthRoles.Admin);

        var response = await admin.PostAsync(NvdSettings + "/test", null);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Contains(title, await response.Content.ReadAsStringAsync());
        Assert.Equal([NvdFallback], nvdKeys);
    }

    [Fact]
    public async Task NvdTest_WithAnUnreadableKey_IsRefusedWithoutARequest()
    {
        await using var app = StartNvd();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.AdvisoryFeedSettings.Add(new() { Id = 1, ProtectedNvdApiKey = "unreadable" });
        await db.SaveChangesAsync();
        using var admin = Client(app, AuthRoles.Admin);

        var response = await admin.PostAsync(NvdSettings + "/test", null);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.DoesNotContain("unreadable", await response.Content.ReadAsStringAsync());
        Assert.Empty(nvdKeys);
    }

    [Fact]
    public async Task NvdTest_SaysWhenNvdIsTurnedOff()
    {
        await using var app = StartNvd(enabled: false);
        using var admin = Client(app, AuthRoles.Admin);

        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync(NvdSettings + "/test", null)).StatusCode);
        Assert.Empty(nvdKeys);
    }

    [Fact]
    public void NvdClient_DoesNotFollowRedirects()
    {
        // .NET would send the key on to the new address.
        var handler = root.Services.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(NvdRatings.HttpClientName);
        while (handler is DelegatingHandler { InnerHandler: { } inner }) handler = inner;

        Assert.False(Assert.IsType<HttpClientHandler>(handler).AllowAutoRedirect);
    }
}
