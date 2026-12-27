using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>Which fixed version a finding gets when an OSV advisory lists several. The records are shortened copies of real ones.</summary>
public sealed class OsvFixedVersionTests
{
    // GHSA-c2qf-rxjj-qqgw: one entry per release line, newest first.
    private const string Semver = """
        [{"package":{"name":"semver","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"7.0.0"},{"fixed":"7.5.2"}]}]},
         {"package":{"name":"semver","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"6.0.0"},{"fixed":"6.3.1"}]}]},
         {"package":{"name":"semver","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0-alpha"},{"fixed":"5.7.2"}]}]}]
        """;

    // GHSA-jfh8-c2jp-5v3q: release lines of one package, and other packages.
    private const string Log4j = """
        [{"package":{"name":"org.ops4j.pax.logging:pax-logging-log4j2","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.8.0"},{"fixed":"1.9.2"}]}],"versions":["1.8.0"]},
         {"package":{"name":"org.apache.logging.log4j:log4j-core","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}],"versions":["2.13.0","2.14.1"]},
         {"package":{"name":"org.apache.logging.log4j:log4j-core","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-beta9"},{"fixed":"2.3.1"}]}],"versions":["2.0","2.0-beta9","2.0-rc1"]},
         {"package":{"name":"org.apache.logging.log4j:log4j-core","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.4"},{"fixed":"2.12.2"}]}],"versions":["2.10.0","2.12.1"]}]
        """;

    // PYSEC-2023-74: the first "fixed" is a git commit.
    private const string Requests = """
        [{"package":{"name":"requests","ecosystem":"PyPI"},"ranges":[
            {"type":"GIT","events":[{"introduced":"0"},{"fixed":"74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}]},
            {"type":"ECOSYSTEM","events":[{"introduced":"2.3.0"},{"fixed":"2.31.0"}]}],"versions":["2.10.0","2.30.0"]}]
        """;

    // GO-2023-2102: two release lines in one range, and a second package.
    private const string GoHttp2 = """
        [{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.20.10"},{"introduced":"1.21.0-0"},{"fixed":"1.21.3"}]}]},
         {"package":{"name":"golang.org/x/net","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.17.0"}]}]}]
        """;

    [Theory]
    [InlineData("5.7.1", "5.7.2")]
    [InlineData("6.3.0", "6.3.1")]
    [InlineData("7.5.1", "7.5.2")]
    public async Task TakesTheFixOfTheInstalledReleaseLine(string installed, string expected) =>
        Assert.Equal(expected, await FixedVersion(Semver, "npm", "semver", installed));

    [Theory]
    [InlineData("2.14.1", "2.15.0")]
    [InlineData("2.12.1", "2.12.2")]
    [InlineData("2.0-rc1", "2.3.1")] // Not plain numbers: found through the listed versions.
    public async Task Maven_TakesTheFixOfTheInstalledReleaseLine(string installed, string expected) =>
        Assert.Equal(expected, await FixedVersion(Log4j, "maven", "org.apache.logging.log4j:log4j-core", installed));

    [Fact]
    public async Task IgnoresGitCommits() =>
        Assert.Equal("2.31.0", await FixedVersion(Requests, "pypi", "requests", "2.30.0"));

    [Fact]
    public async Task ReadsEveryFixOfOneRange() =>
        Assert.Equal("1.21.3", await FixedVersion(GoHttp2, "go", "stdlib", "1.21.1"));

    [Fact]
    public async Task IgnoresFixesOfOtherPackages() =>
        Assert.Equal("0.17.0", await FixedVersion(GoHttp2, "go", "golang.org/x/net", "0.10.0"));

    [Fact]
    public async Task HasNoFixWhenNoneIsNewerThanTheInstalledVersion() =>
        Assert.Null(await FixedVersion(Semver, "npm", "semver", "8.0.0"));

    [Fact]
    public async Task HasNoFixWhenTheReleaseLineIsUnclear() =>
        Assert.Null(await FixedVersion(Log4j, "maven", "org.apache.logging.log4j:log4j-core", "2.11.0-custom"));

    [Theory]
    [InlineData("nuget", "NuGet", "newtonsoft.json", "Newtonsoft.Json")]
    [InlineData("pypi", "PyPI", "ruamel-yaml", "ruamel.yaml")]
    public async Task MatchesNamesTheWayTheEcosystemDoes(string ecosystem, string osvEcosystem, string installedName, string osvName)
    {
        var affected = $$"""
            [{"package":{"name":"Other","ecosystem":"{{osvEcosystem}}"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.0.0"}]}]},
             {"package":{"name":"{{osvName}}","ecosystem":"{{osvEcosystem}}"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"13.0.1"}]}]}]
            """;
        Assert.Equal("13.0.1", await FixedVersion(affected, ecosystem, installedName, "12.0.3"));
    }

    [Fact]
    public async Task PackagesThatShareAnAdvisoryEachGetTheirOwnFix()
    {
        FeedPackageQuery old = new(Guid.NewGuid(), "npm", "semver", "5.7.1"), current = new(Guid.NewGuid(), "npm", "semver", "7.5.1");

        var found = await Query(Semver, old, current);

        Assert.Equal("5.7.2", Assert.Single(found[old.PackageId]).FixedVersion);
        Assert.Equal("7.5.2", Assert.Single(found[current.PackageId]).FixedVersion);
    }

    private static async Task<string?> FixedVersion(string affected, string ecosystem, string name, string version)
    {
        var package = new FeedPackageQuery(Guid.NewGuid(), ecosystem, name, version);
        return Assert.Single((await Query(affected, package))[package.PackageId]).FixedVersion;
    }

    private static Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> Query(string affected, params FeedPackageQuery[] packages)
    {
        var batch = JsonSerializer.Serialize(new { results = packages.Select(_ => new { vulns = new[] { new { id = "GHSA-test" } } }) });
        var handler = new StubHandler(request => request.Method == HttpMethod.Post ? batch : $$"""{"id":"GHSA-test","affected":{{affected}}}""");
        return new HttpVulnerabilityFeedClient(new StubFactory(handler), Options.Create(new ScanningOptions()),
            NullLogger<HttpVulnerabilityFeedClient>.Instance).QueryOsvAsync(packages, CancellationToken.None);
    }

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, string> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respond(request), Encoding.UTF8, "application/json")
            });
    }
}
