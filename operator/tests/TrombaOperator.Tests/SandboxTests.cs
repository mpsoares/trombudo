using Xunit;

namespace TrombaOperator.Tests;

public sealed class SandboxTests
{
    [Fact]
    public async Task ClockPaymentRenewalCancellationAndExplicitDowngrade()
    {
        using var demo = new DeveloperSandbox();
        var initial = await demo.Run();
        var trial = await demo.Run(new("trial", initial.Version, "Enterprise"));
        Assert.Equal("Trial", trial.Subscription!.State);
        var confirmed = await demo.Run(new("confirm", trial.Version, "Enterprise"));
        Assert.Equal("Enterprise", confirmed.Policy.Plan);
        var grace = await demo.Run(new("advance", confirmed.Version, Days: 7));
        Assert.Equal("Grace", grace.Subscription!.State);
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("confirm", grace.Version, "Starter")));
        var paid = await demo.Run(new("pay", grace.Version, "Enterprise"));
        Assert.Equal("Active", paid.Subscription!.State);
        var expired = await demo.Run(new("advance", paid.Version, Days: 30));
        var renewed = await demo.Run(new("renew", expired.Version));
        Assert.Equal("Active", renewed.Subscription!.State);
        var cancel = await demo.Run(new("cancel", renewed.Version));
        var end = await demo.Run(new("advance", cancel.Version, Days: 7));
        Assert.Equal("Expired", end.Subscription!.State);
        Assert.Equal("Enterprise", end.Policy.Plan);
        Assert.Equal("Starter", end.Subscription.Proposal);
        var starter = await demo.Run(new("confirm", end.Version, "Starter"));
        Assert.Equal("Starter", starter.Policy.Plan);
        Assert.Contains("reports", starter.Policy.Modules);
        Assert.Equal("Enterprise", starter.Subscription!.Previous!.Plan);
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("reset", end.Version)));
    }

    [Fact]
    public async Task RegionalSignaturesOutageAndResetAreIsolated()
    {
        using var demo = new DeveloperSandbox();
        var view = await demo.Run();
        const string west = "West Europe";
        var first = await demo.Export(west);
        var second = await demo.Export("North Europe");
        Assert.NotEqual(first.Snapshot.Installations[0].Uid, second.Snapshot.Installations[0].Uid);
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("import", view.Version, Import: first with { Signature = second.Signature })));
        view = await demo.Run(new("import", view.Version, Import: first));
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("import", view.Version, Import: first)));
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("place", view.Version, Region: west, Placement: new(west, "East US", west))));
        var placement = new VerifiedRegions(west, "North Europe", west);
        view = await demo.Run(new("place", view.Version, Region: west, Placement: placement));
        view = await demo.Run(new("outage", view.Version, Region: west));
        await Assert.ThrowsAsync<ManagementException>(() => demo.Export(west));
        view = await demo.Run(new("advance", view.Version, Days: 1));
        Assert.Equal("Stale", view.Observations.Single(r => r.Region == west).Status);
        Assert.Equal(placement, view.Regions.Single(r => r.Name == west).Placement);
        view = await demo.Run(new("reset", view.Version));
        Assert.All(view.Observations, r => Assert.Equal("Unknown", r.Status));
        await Assert.ThrowsAsync<ManagementException>(() => demo.Run(new("import", view.Version, Import: first)));
    }
}
