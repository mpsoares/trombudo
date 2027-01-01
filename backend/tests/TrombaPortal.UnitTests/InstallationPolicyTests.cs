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

    [Fact]
    public void UnmanagedIsTheDefault()
    {
        var policy = new InstallationPolicy(new ConfigurationBuilder().Build(), NullLogger<InstallationPolicy>.Instance);
        Assert.False(policy.Managed);
        Assert.Null(policy.Refresh());
    }

    public void Dispose() => root.Delete(true);
}
