using System.Text.Json;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class PolicyTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("operator-policy-");
    private readonly TenantPolicy first = new(1, "local", 1, "Example");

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
