using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using TrombaPortal.Api;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class InstallationPolicyTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("tenant-policy-");
    private string Source => Path.Combine(root.FullName, "policy.json");
    private InstallationPolicy Open(string target) => new(new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { ["Policy:Installation"] = target, ["Policy:Source"] = Source,
            ["Policy:Cache"] = Path.Combine(root.FullName, "cache.json") }).Build(), NullLogger<InstallationPolicy>.Instance);

    [Fact]
    public void ValidPolicySurvivesInvalidUpdatesAndRestart()
    {
        var policy = Open("acme");
        Assert.True(policy.Managed);
        Assert.Null(policy.Refresh());
        var document = new PolicyDocument(1,"acme",2,"Acme");
        void Publish(PolicyDocument doc) => File.WriteAllText(Source, JsonSerializer.Serialize(doc, JsonSerializerOptions.Web));
        Publish(document);
        Assert.Equal(document, policy.Refresh());
        foreach (var other in new[] { document with { Revision = 1 }, document with { DisplayName = "conflict" },
            document with { SchemaVersion = 2, Revision = 3 }, document with { Installation = "other", Revision = 3 } })
        {
            Publish(other);
            Assert.Equal(document, policy.Refresh());
        }
        File.WriteAllText(Source, "{");
        Assert.Equal(document, Open("acme").Refresh());
        Assert.Null(Open("other").Refresh());
        File.Delete(Source);
        Assert.Equal(document, Open("acme").Refresh());
    }

    [Theory]
    [InlineData("/api/v1/projects/{slug}/pr-reviews/config", "ai-review")]
    [InlineData("/api/v1/projects/{slug}/ai-fix/findings", "ai-fix")]
    [InlineData("/api/v1/system-advisories", "watchlist")]
    [InlineData("/api/v1/ai-reviews/findings/{id}/work-item", "integrations")]
    [InlineData("/api/v1/reports", "reports")]
    [InlineData("/api/v1/incidents", "war-room")]
    [InlineData("/api/v1/sla/metrics", "sla")]
    public void OptionalModulesFailClosedAndChangesTakeEffect(string route, string module)
    {
        var policy = Open("acme");
        Assert.Contains(module, ModuleAccess.ForRoute(route));
        Assert.False(policy.Allows(module));
        Assert.Empty(ModuleAccess.ForRoute("/api/v1/integrations/advisory-feeds"));
        var doc = new PolicyDocument(1, "acme", 1, "Acme", [module]);
        File.WriteAllText(Source, JsonSerializer.Serialize(doc, JsonSerializerOptions.Web));
        Assert.True(policy.Allows(module));
        File.WriteAllText(Source, JsonSerializer.Serialize(doc with { Revision = 2, Modules = [] }, JsonSerializerOptions.Web));
        Assert.False(policy.Allows(module));
        Assert.False(policy.Allows(ModuleAccess.ForJob("ReportGenerator")));
        Assert.True(policy.Allows(ModuleAccess.ForJob("ActiveScan")));
    }

    [Fact]
    public void UnmanagedIsTheDefault()
    {
        var policy = new InstallationPolicy(new ConfigurationBuilder().Build(), NullLogger<InstallationPolicy>.Instance);
        Assert.False(policy.Managed);
        Assert.Null(policy.Refresh());
    }

    public void Dispose() => root.Delete(true);
}
