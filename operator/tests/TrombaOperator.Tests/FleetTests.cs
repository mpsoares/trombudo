using Microsoft.Extensions.Configuration;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class FleetTests : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("fleet-");
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 31, 23, 59, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void FailedPublicationAndReductionsNeverFreeMoneyInTheSameMonth()
    {
        var clock = new Clock();
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["AI_FLEET_EUR"] = "100" }).Build();
        var settings = new AccessSettings("", "", "", "", null, "", "", folder.FullName);
        var fleet = new FleetBudget(settings, config, clock);
        var budget = new AiBudget("2027-01", false, 100000, 60, 100000, 20, [new("m", 1, 0, 1)]);
        var first = new TenantPolicy(1, "one", 1, "One", Budget: budget);
        fleet.Reserve(first);
        fleet.Reserve(first);
        fleet = new FleetBudget(settings, config, clock);
        fleet.Reserve(first with { Budget = budget with { ReviewEur = 10 } });
        Assert.Throws<ManagementException>(() => fleet.Reserve(first with { Budget = budget with { ReviewEur = 0, FixEur = 80 } }));
        var second = first with { Installation = "two", Budget = budget with { ReviewEur = 0 } };
        fleet.Reserve(second);
        Assert.Equal(100m, Assert.Single(fleet.Summary()).ReservedEur);
        Assert.Throws<ManagementException>(() => fleet.Reserve(first, "recreated-namespace"));
        Assert.Throws<ManagementException>(() => fleet.Reserve(first with { Installation = "three" }));
        clock.Now = clock.Now.AddDays(1);
        Assert.Throws<ManagementException>(() => fleet.Reserve(first));
        fleet.Reserve(first with { Budget = budget with { Month = "2027-02" } });
        Assert.Equal(80m, fleet.Summary()[0].ReservedEur);
    }

    public void Dispose() => folder.Delete(true);
}
