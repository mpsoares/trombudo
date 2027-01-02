using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using TrombaPortal.Api;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class AiSpendTests : IDisposable
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 31, 23, 58, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private readonly Clock clock = new();
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("ai-cost-");
    private readonly AiBudget budget = new("2027-01", false, 300, 1m, 300, 1m, [new("example", 2m, 1m, 3m)]);
    private string Source => Path.Combine(folder.FullName, "policy.json");
    private void Publish(long revision, AiBudget value) => File.WriteAllText(Source, JsonSerializer.Serialize(
        new PolicyDocument(1, "local", revision, "Local", ["ai-review","ai-fix"], Budget: value), JsonSerializerOptions.Web));

    private AiSpend Start()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Policy:Installation"] = "local", ["Policy:Source"] = Source, ["Policy:Cache"] = Source + ".cache"
        }).Build();
        return new AiSpend(new InstallationPolicy(config, NullLogger<InstallationPolicy>.Instance), clock, NullLogger<AiSpend>.Instance);
    }

    [Fact]
    public void LocalDevelopmentKeepsPortalLimitsUntilTheFirstOperatorBudget()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Policy:Installation"] = "local", ["Policy:Source"] = Source, ["Policy:Cache"] = Source + ".cache",
            ["Policy:LocalDevelopment"] = "true", ["DOTNET_RUNNING_IN_CONTAINER"] = "true"
        }).Build();
        Assert.Throws<InvalidOperationException>(() => new InstallationPolicy(config, NullLogger<InstallationPolicy>.Instance));
        using var host = new Microsoft.Extensions.Hosting.HostBuilder()
            .UseEnvironment("Development").Build();
        var env = host.Services.GetRequiredService<Microsoft.Extensions.Hosting.IHostEnvironment>();
        var policy = new InstallationPolicy(config, NullLogger<InstallationPolicy>.Instance, env);
        var spend = new AiSpend(policy, clock, NullLogger<AiSpend>.Instance);
        bool Allowed() => spend.Reserve("review", "unpriced", "s", "p", 10, out _);
        Assert.False(Allowed());
        Publish(1, null!);
        Assert.True(Allowed());
        Publish(2, budget);
        Assert.False(Allowed());
        Publish(3, null!);
        Assert.False(Allowed());
        config["Policy:Installation"] = "cloud";
        Assert.Throws<InvalidOperationException>(() => new InstallationPolicy(config, NullLogger<InstallationPolicy>.Instance, env));
    }

    [Fact]
    public void ConcurrentAdmissionSurvivesRestartAndNeverBorrows()
    {
        Publish(1, budget);
        var spend = Start();
        var accepted = 0;
        Parallel.For(0, 10, i =>
        {
            if (spend.Reserve("review", "example", "system", "prompt", 10, out var ticket))
            {
                Interlocked.Increment(ref accepted);
                spend.Settle(ticket!.Value, JsonSerializer.SerializeToElement(new { prompt_tokens = 20 }));
            }
        });
        Assert.Equal(1, accepted);
        spend = Start();
        Assert.Equal(1, Assert.Single(spend.History()).Unconfirmed);
        Assert.False(spend.Reserve("review", "example", "", "", 10, out _));
        Assert.True(spend.Reserve("fix", "example", "", "", 10, out _));
        clock.Now = clock.Now.AddMinutes(3);
        Assert.False(spend.Reserve("review", "example", "", "", 10, out _));
        Publish(2, budget with { Month = "2027-02" });
        Assert.True(spend.Reserve("review", "example", "", "", 10, out _));
        Assert.Equal(3, spend.History().Length);
    }

    [Fact]
    public void PricesAtAdmissionAndSettlesOnce()
    {
        Publish(1, budget);
        var spend = Start();
        Assert.False(spend.Reserve("review", "unknown", "", "", 10, out _));
        Assert.True(spend.Reserve("review", "example", "", "", 10, out var ticket));
        Publish(2, budget with { Prices = [new("example", 10, 5, 15)], Paused = true });
        Assert.False(spend.Reserve("fix", "example", "", "", 10, out _));
        var usage = JsonSerializer.SerializeToElement(new { prompt_tokens = 20, completion_tokens = 4,
            prompt_tokens_details = new { cached_tokens = 8 } });
        spend.Settle(ticket!.Value, usage);
        spend.Settle(ticket.Value, usage);
        var result = Assert.Single(spend.History());
        Assert.Equal(24, result.Tokens);
        Assert.Equal(0.000044m, result.EstimatedEur);
        Assert.Equal(0, result.Unconfirmed);
        Publish(3, budget with { FixEur = 0 });
        Assert.False(spend.Reserve("fix", "example", "", "", 10, out _));
        Assert.True(spend.Reserve("review", "example", "", "", 10, out _));
    }

    public void Dispose() => folder.Delete(true);
}
