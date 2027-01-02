using TrombaPortal.Infrastructure.Packages;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class PackageUrlTests
{
    [Theory]
    [InlineData("pkg:nuget/Newtonsoft.Json@13.0.3", "nuget", "Newtonsoft.Json", "13.0.3")]
    [InlineData("pkg:npm/lodash@4.17.21", "npm", "lodash", "4.17.21")]
    [InlineData("pkg:npm/%40angular/core@18.2.0", "npm", "@angular/core", "18.2.0")]
    [InlineData("pkg:npm/@angular/common@18.2.0?vcs_url=git+https://example.org#sub/path", "npm", "@angular/common", "18.2.0")]
    [InlineData("pkg:npm/angular/core@18.2.0", "npm", "@angular/core", "18.2.0")]
    [InlineData("pkg:pypi/Django_REST.Framework@3.15.2", "pypi", "django-rest-framework", "3.15.2")]
    [InlineData("pkg:pypi/requests@2.32.3", "pypi", "requests", "2.32.3")]
    [InlineData("pkg:maven/org.apache.commons/commons-lang3@3.14.0?classifier=sources", "maven", "org.apache.commons:commons-lang3", "3.14.0")]
    [InlineData("pkg:golang/golang.org/x/net@v0.17.0", "go", "golang.org/x/net", "0.17.0")]
    [InlineData("pkg:golang/golang.org/x/net@0.17.0", "go", "golang.org/x/net", "0.17.0")]
    [InlineData("pkg:golang/github.com/gin-gonic/gin@v1.10.0#binding", "go", "github.com/gin-gonic/gin", "1.10.0")]
    [InlineData("pkg:cargo/serde@1.0.210", "cargo", "serde", "1.0.210")]
    [InlineData("pkg:nuget/My%20Pkg@1.0.0%2Bbuild.1", "nuget", "My Pkg", "1.0.0+build.1")]
    public void TryParse_SupportedTypes_NormalizesKeys(string raw, string expectedEco, string expectedName, string expectedVersion)
    {
        Assert.True(PackageUrl.TryParse(raw, out var parsed, out var error, out var unsupported));
        Assert.Equal(PackageUrlError.None, error);
        Assert.Null(unsupported);
        Assert.NotNull(parsed);
        Assert.Equal(expectedEco, parsed!.Ecosystem);
        Assert.Equal(expectedName, parsed.Name);
        Assert.Equal(expectedVersion, parsed.Version);
    }

    [Theory]
    [InlineData("pkg:gem/rack@3.0.0", "gem")]
    [InlineData("pkg:composer/symfony/console@7.0.0", "composer")]
    [InlineData("pkg:deb/debian/libc6@2.36", "deb")]
    [InlineData("pkg:apk/alpine/busybox@1.36", "apk")]
    [InlineData("pkg:oci/debian@sha256:abc", "oci")]
    [InlineData("pkg:github/owner/repo@v1.0.0", "github")]
    [InlineData("pkg:generic/openssl@3.0.0", "generic")]
    public void TryParse_UnsupportedType_ReturnsUnsupportedType(string raw, string expectedType)
    {
        Assert.False(PackageUrl.TryParse(raw, out var parsed, out var error, out var unsupported));
        Assert.Null(parsed);
        Assert.Equal(PackageUrlError.UnsupportedType, error);
        Assert.Equal(expectedType, unsupported);
    }

    [Theory]
    [InlineData("pkg:npm/lodash")]
    [InlineData("pkg:npm/%40angular/core")]
    [InlineData("pkg:npm/@angular/core")]
    [InlineData("pkg:pypi/requests@")]
    [InlineData("pkg:npm/lodash@%20")]
    [InlineData("pkg:nuget/Newtonsoft.Json?foo=bar")]
    public void TryParse_MissingVersion_ReturnsMissingVersion(string raw)
    {
        Assert.False(PackageUrl.TryParse(raw, out var parsed, out var error, out _));
        Assert.Null(parsed);
        Assert.Equal(PackageUrlError.MissingVersion, error);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-purl")]
    [InlineData("pkg:")]
    [InlineData("pkg:/lodash@1.0.0")]
    [InlineData("pkg:123/lodash@1.0.0")]
    [InlineData("pkg:maven/no-group@1.0.0")]
    [InlineData("pkg:nuget/ns/name@1.0.0")]
    [InlineData("pkg:npm/a/b/c@1.0.0")]
    [InlineData("pkg:npm/bad%ZZ@1.0.0")]
    public void TryParse_Malformed_ReturnsInvalidPurl(string raw)
    {
        Assert.False(PackageUrl.TryParse(raw, out var parsed, out var error, out _));
        Assert.Null(parsed);
        Assert.Equal(PackageUrlError.InvalidPurl, error);
    }

    [Theory]
    [InlineData("maven", "org.apache.commons:commons-lang3", "3.14.0", "pkg:maven/org.apache.commons/commons-lang3@3.14.0")]
    [InlineData("npm", "@angular/core", "18.2.0", "pkg:npm/%40angular/core@18.2.0")]
    [InlineData("go", "golang.org/x/net", "0.17.0", "pkg:golang/golang.org/x/net@v0.17.0")]
    [InlineData("go", "golang.org/x/exp", "0.0.0-20231006140011-7918f672742d", "pkg:golang/golang.org/x/exp@v0.0.0-20231006140011-7918f672742d")]
    [InlineData("go", "stdlib", "1.21.1", "pkg:golang/stdlib@1.21.1")] // Go releases have no "v".
    [InlineData("go", "example.com/app", "(devel)", "pkg:golang/example.com/app@%28devel%29")]
    public void ExportedPurl_IsReadBackAsTheSamePackage(string ecosystem, string name, string version, string expected)
    {
        var purl = PackageUrl.Build(ecosystem, name, version);

        Assert.Equal(expected, purl);
        Assert.True(PackageUrl.TryParse(purl, out var parsed, out _, out _));
        Assert.Equal((ecosystem, name, version), (parsed!.Ecosystem, parsed.Name, parsed.Version));
    }
}
