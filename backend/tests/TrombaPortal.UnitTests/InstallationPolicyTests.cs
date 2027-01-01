using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using TrombaPortal.Api;
using TrombaPortal.Infrastructure;
using TrombaPortal.Modules.Integrations.Contracts;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class InstallationPolicyTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("tenant-policy-");

    [Fact]
    public void LocaleIsOptionalAndInvalidUpdatesKeepTheLastGoodRevision()
    {
        var policy = Open("acme");
        Assert.Null(policy.Locale);
        var locale = new RegionalDefaults("pt-PT", "Europe/Lisbon", "GBP");
        var doc = new PolicyDocument(1, "acme", 1, "Acme", Locale: locale, Regions: new("West Europe"));
        void Write(PolicyDocument value) => File.WriteAllText(Source, JsonSerializer.Serialize(value, JsonSerializerOptions.Web));
        Write(doc);
        Assert.Equal(locale, policy.Locale);
        foreach (var invalid in new[] { locale with { Currency = "XXX" }, locale with { TimeZone = "Mars" }, locale with { Language = "fr" } })
        {
            Write(doc with { Revision = 2, Locale = invalid });
            Assert.Equal(doc, policy.Refresh());
        }
        Assert.Equal(locale, Open("acme").Locale);
    }

    [Theory]
    [InlineData("pt-PT", "Prazo:")]
    [InlineData("en-GB", "Deadline:")]
    public void DeadlineEmailKeepsTheExactInstantAcrossLisbonDst(string language, string label)
    {
        var locale = new RegionalDefaults(language, "Europe/Lisbon", "EUR");
        var at = new DateTimeOffset(2026, 3, 29, 1, 30, 0, TimeSpan.Zero);
        Assert.Contains("00:30", locale.Timestamp(at.AddHours(-1)));
        var mail = EmailReminder.ForDeadline("Review", "12", at, "/case", locale);
        Assert.Contains(label, mail.Text);
        Assert.Contains("02:30", mail.Text);
        Assert.Contains("01:30 UTC", mail.Text);
        Assert.Equal("/case", mail.Path);
    }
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
