using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class PolicyTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("operator-policy-");
    private readonly TenantPolicy first = new(1, "local", 1, "Example");

    [Fact]
    public void NoPlanImplicitlyAddsLimitsAndComposeRejectsContainerChanges()
    {
        var local = new LocalPolicy(root.FullName);
        Assert.Null(first.Limits);
        var limits = new ResourceLimits(Projects: 0, MonthlyUploads: 0, RetentionDays: 15);
        Assert.True(local.Publish(first with { Limits = limits }));
        Assert.Equal(limits, local.Read()!.Limits);
        Assert.False((limits with { ActiveUsers = 0 }).Valid());
        Assert.False((limits with { ConcurrentUploads = 257 }).Valid());
        Assert.Throws<ManagementException>(() => local.Publish(first with
            { Revision = 2, Limits = limits with { BackendCpuMillicores = 800 } }));
        Assert.Equal(limits, local.Read()!.Limits);
    }

    [Fact]
    public void LocaleChangesKeepIndependentVerifiedRegions()
    {
        var local = new LocalPolicy(root.FullName);
        var initial = first with { Regions = new("West Europe", null, "us-east-1") };
        local.Publish(initial);
        var next = initial with { Revision = 2, Locale = new("pt-PT", "Europe/Lisbon", "GBP") };
        Assert.True(local.Publish(next));
        Assert.Equal(initial.Regions, local.Read()!.Regions);
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["AI_FLEET_EUR"] = "100" }).Build();
        var settings = new AccessSettings("", "", "", "", null, "", "", root.FullName);
        var fleet = new FleetBudget(settings, config, TimeProvider.System);
        var publisher = new LocalPolicy(root.FullName, fleet);
        var month = DateTimeOffset.UtcNow.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture);
        var budget = new AiBudget(month, false, 50, 20, 50, 30, [new("private-model", 5, 1, 10)]);
        Assert.True(publisher.Publish(next with { Revision = 3, Budget = budget }));
        var funded = publisher.Read()!;
        var reserved = fleet.Summary();
        Assert.Equal(50m, Assert.Single(reserved).ReservedEur);
        Assert.True(publisher.Publish(funded with { Revision = 4, Locale = new("en-GB", "UTC", "USD") }));
        var switched = publisher.Read()!;
        Assert.Equal(reserved, fleet.Summary());
        Assert.Equal(JsonSerializer.Serialize(budget), JsonSerializer.Serialize(switched.Budget));
        Assert.Equal(initial.Regions, switched.Regions);
        Assert.False((next with { Locale = new("pt-PT", "GMT Standard Time", "EUR") }).ValidFor("local"));
        Assert.False((next with { Regions = new("bad\nvalue") }).ValidFor("local"));
    }

    [Fact]
    public void AtomicPublicationIsIdempotentAndScoped()
    {
        var local = new LocalPolicy(root.FullName);
        Assert.True(local.Publish(first));
        Assert.False(local.Publish(first));
        foreach (var invalid in new[] { first with { Installation = "other" }, first with { SchemaVersion = 2 },
            first with { Revision = 3 }, first with { DisplayName = "conflicting" }, first with { Revision = 0 } })
            Assert.Throws<ManagementException>(() => local.Publish(invalid));
        Assert.Equal(first, new LocalPolicy(root.FullName).Read());
        Assert.True(local.Publish(first with { Revision = 2 }));
        Assert.Throws<ManagementException>(() => local.Publish(first));
    }

    [Fact]
    public void OverrideIsScopedAndDerivesModulesOnTheServer()
    {
        Assert.Empty(first.Modules);
        var professional = first with { Plan = "Professional" };
        Assert.Contains("watchlist", professional.Modules);
        var limited = professional with { Overrides = new() { ["watchlist"] = false } };
        Assert.DoesNotContain("watchlist", limited.Modules);
        Assert.Contains("watchlist", professional.Modules);
        Assert.False((professional with { Overrides = new() { ["ai-review"] = false } }).ValidFor("local"));
        Assert.False((first with { Overrides = new() { ["sso"] = true } }).ValidFor("local"));
        Assert.False((first with { Plan = "unknown" }).ValidFor("local"));
        var copy = JsonSerializer.Deserialize<TenantPolicy>(JsonSerializer.Serialize(limited, JsonSerializerOptions.Web), JsonSerializerOptions.Web);
        Assert.True(limited.SameAs(copy));
    }

    [Fact]
    public void ReportsAppliedOnlyAfterRollout()
    {
        var metadata = new Dictionary<string, string>
        {
            ["tromba.dev/policy-schema"] = "1",
            ["tromba.dev/policy"] = JsonSerializer.Serialize(first, JsonSerializerOptions.Web)
        };
        Assert.Null(TenantPolicy.Describe(metadata, "other", true));
        Assert.Null(TenantPolicy.Describe(metadata, "local", false)!.AppliedRevision);
        Assert.Equal(1L, TenantPolicy.Describe(metadata, "local", true)!.AppliedRevision);
    }

    public void Dispose() => root.Delete(true);
}
