using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class SubscriptionTests : IDisposable
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Provider : HttpMessageHandler
    {
        public DateTimeOffset Until { get; set; }
        public string Status { get; set; } = "trialing";
        public string Price { get; set; } = "price_paid";
        public string EventSubscription { get; set; } = "sub_one";
        public bool Live { get; set; }
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal("https://api.stripe.com", request.RequestUri!.GetLeftPart(UriPartial.Authority));
            Assert.Equal("Basic", request.Headers.Authorization!.Scheme);
            Assert.Equal(HttpMethod.Get, request.Method);
            var result = request.RequestUri.AbsolutePath switch
            {
                "/v1/events/evt_one" => JsonContent.Create(new
                {
                    id = "evt_one", livemode = Live, type = "customer.subscription.updated",
                    data = new { @object = new { id = EventSubscription, @object = "subscription", status = "canceled" } }
                }),
                "/v1/subscriptions/sub_one" => JsonContent.Create(new
                {
                    id = "sub_one", @object = "subscription", livemode = Live, status = Status,
                    trial_end = Until.ToUnixTimeSeconds(),
                    items = new { has_more = false, data = new[] { new
                    {
                        current_period_start = Until.AddDays(-30).ToUnixTimeSeconds(),
                        current_period_end = Until.ToUnixTimeSeconds(), price = new { id = Price }
                    } } }
                }),
                _ => throw new InvalidOperationException()
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = result });
        }
    }

    private readonly Clock clock = new();
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("operator-subscriptions-");
    private readonly Provider provider = new();
    private readonly HttpClient client;
    private readonly IConfiguration config;
    private readonly LocalPolicy local;
    private readonly AccessSettings settings;
    private Subscriptions Start() => new(settings, new StripeReader(client, config), clock, local);

    public SubscriptionTests()
    {
        client = new(provider);
        provider.Until = clock.Now.AddDays(1);
        var keyFile = Path.Combine(folder.FullName, "key");
        File.WriteAllText(keyFile, "rk_test_fixture");
        config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["OPERATOR_MODE"] = "Compose", ["Stripe:Mode"] = "Test",
            ["Stripe:Prices:Professional"] = "price_paid", ["Stripe:KeyFile"] = keyFile
        }).Build();
        settings = new("", "", "", "", null, "", "", folder.FullName);
        local = new LocalPolicy(folder.FullName);
        local.Publish(new(1, "local", 1, "Local", "Professional", new() { ["reports"] = true },
            Regions: new("West Europe"), Limits: new(Projects: 3)));
    }

    [Fact]
    public async Task ReplayedEventsAreIdempotentAcrossRestartAndUseCurrentState()
    {
        var service = Start();
        await service.SyncAsync("local", new("sub_one", 0), default);
        provider.Status = "active";
        var input = new SubscriptionSync("sub_one", 1, "evt_one");
        await Task.WhenAll(service.SyncAsync("local", input, default), service.SyncAsync("local", input, default));
        await Start().SyncAsync("local", input, default);
        Assert.Equal(3, provider.Calls);
        var finance = Assert.Single((await service.ListAsync(false, default)).Records);
        Assert.Equal(2, finance.Version);
        Assert.Equal("Active", finance.State);
        Assert.Null(finance.SubscriptionId);
        Assert.Null(finance.Proposal);
        Assert.Null(finance.Previous);
        var persisted = File.ReadAllText(Path.Combine(folder.FullName, "subscriptions.json"));
        Assert.DoesNotContain("rk_test", persisted);
        Assert.DoesNotContain("canceled", persisted);
    }

    [Fact]
    public async Task SevenDaysThenOwnerConfirmsAndPreviousEntitlementsSurvive()
    {
        var service = Start();
        await service.SyncAsync("local", new("sub_one", 0), default);
        async Task<SubscriptionSummary> Read() => Assert.Single((await Start().ListAsync(true, default)).Records);
        Assert.Equal("Trial", (await Read()).State);
        clock.Now = provider.Until;
        Assert.Equal("Grace", (await Read()).State);
        var request = new PlanConfirmation(1, 1, "Starter");
        clock.Now = provider.Until.AddDays(7).AddTicks(-1);
        Assert.Null((await Read()).Proposal);
        await Assert.ThrowsAsync<ManagementException>(() => service.ConfirmAsync("local", request, default));
        clock.Now = clock.Now.AddTicks(1);
        Assert.Equal("Expired", (await Read()).State);
        Assert.Equal("Starter", (await Read()).Proposal);
        var before = local.Read()!;
        Assert.Equal("Professional", before.Plan);
        await service.ConfirmAsync("local", request, default);
        var after = local.Read()!;
        Assert.True(after.SameAs(before with { Plan = "Starter", Revision = 2 }));
        Assert.Contains("reports", after.Modules);
        Assert.Equal(before.Modules, (await Read()).Previous!.Modules);
        await Assert.ThrowsAsync<ManagementException>(() => service.ConfirmAsync("local", request, default));
    }

    [Fact]
    public async Task RenewalAtExpiryInvalidatesOutstandingDowngrade()
    {
        var service = Start();
        await service.SyncAsync("local", new("sub_one", 0), default);
        clock.Now = provider.Until.AddDays(7);
        provider.Status = "active";
        provider.Until = clock.Now.AddDays(30);
        await Assert.ThrowsAsync<ManagementException>(() => service.ConfirmAsync("local", new(1, 1, "Starter"), default));
        Assert.Equal("Professional", local.Read()!.Plan);
        Assert.Equal("Active", Assert.Single((await Start().ListAsync(true, default)).Records).State);
    }

    [Fact]
    public async Task RefusesWrongPriceTenantEventOrMode()
    {
        var service = Start();
        Task Sync() => service.SyncAsync("local", new("sub_one", 0), default);
        await Assert.ThrowsAsync<ManagementException>(() => service.SyncAsync("other", new("sub_one", 0), default));
        provider.Price = "price_unknown";
        await Assert.ThrowsAsync<ManagementException>(Sync);
        provider.Price = "price_paid";
        provider.Live = true;
        await Assert.ThrowsAsync<ManagementException>(Sync);
        provider.Live = false;
        await Sync();
        provider.EventSubscription = "sub_different";
        await Assert.ThrowsAsync<ManagementException>(() => service.SyncAsync("local", new("sub_one", 1, "evt_one"), default));
        config["Stripe:Mode"] = "Live";
        Assert.False(new StripeReader(client, config).Configured);
    }

    public void Dispose()
    {
        client.Dispose();
        folder.Delete(true);
    }
}
