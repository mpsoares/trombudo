using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class IncidentQueryTests
{
    [Theory]
    [InlineData("pkg@>=1.2.0 <1.10.0", "1.9.9", true)]
    [InlineData("pkg@>=1.2.0, <1.10.0", "1.10.0", false)]
    [InlineData("nuget:Foo.Bar@[1.0,2.0)", "2.0.0", false)]
    [InlineData("pkg@1.2.3", "1.2.4", false)]
    [InlineData("pkg@1.2.3", "1.2.3+build", true)]
    [InlineData("pkg@>=1.2.3-alpha <1.2.3", "1.2.3-beta", true)]
    [InlineData("pkg@<1.0 || >=2.0", "2.0.0", true)]
    [InlineData("pkg@*", "unversioned", true)]
    [InlineData("pkg@<2.0", "unversioned", false)]
    public void ComparesVersions(string text, string version, bool expected) =>
        Assert.Equal(expected, IncidentQuery.Parse(text)!.Matches!(version));

    [Theory]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.14.0")]
    [InlineData("pkg:npm/%40scope/name@1.0", "npm", "@scope/name", "1.0.0", "1.0.1")]
    [InlineData("pkg:golang/golang.org/x/net@v0.17.0?type=module", "go", "golang.org/x/net", "0.17.0", "0.18.0")]
    [InlineData("pkg:nuget/Foo.Bar", "nuget", "foo.bar", "anything", null)]
    public void ParsesPackageUrls(string text, string ecosystem, string package, string match, string? other)
    {
        var query = IncidentQuery.Parse(text)!;
        Assert.Equal((ecosystem, package), (query.Ecosystem, query.Package));
        Assert.True(query.Matches!(match));
        if (other is not null) Assert.False(query.Matches(other));
        // A response repeats the query as the preview returned it.
        Assert.Equal(query.Subject, IncidentQuery.Parse(query.Subject)!.Subject);
    }

    [Theory]
    [InlineData("npm:@scope/name@<4.2.0", "npm", "@scope/name")]
    [InlineData("NuGet:Foo.Bar@1.0", "nuget", "foo.bar")]
    [InlineData("@scope/name@*", null, "@scope/name")]
    public void ParsesPackages(string text, string? ecosystem, string package)
    {
        var query = IncidentQuery.Parse(text);
        Assert.Equal(ecosystem, query!.Ecosystem);
        Assert.Equal(package, query.Package);
    }

    [Theory]
    [InlineData("")]
    [InlineData("CVE-1234")]
    [InlineData("https://example.test/")]
    [InlineData("@scope/name")]
    [InlineData("pkg@>=1.0 ||")]
    [InlineData("pkg@1.0,")]
    [InlineData("pkg:deb/debian/curl@7.0")]
    [InlineData("pkg@<not-a-version")]
    [InlineData("pkg@")]
    [InlineData("other:pkg@1.0")]
    public void RejectsUnsupportedInput(string input) => Assert.Null(IncidentQuery.Parse(input));
}
