using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class CycloneDxExportTests
{
    private static JsonElement Export(string? license, string? repositoryUrl = null)
    {
        var project = new Project { Slug = "shop", Name = "Shop", DefaultBranch = "main", RepositoryUrl = repositoryUrl };
        using var doc = JsonDocument.Parse(ComplianceReportBuilder.BuildCycloneDxJson(
            project, [new SbomExportRow("nuget", "Pkg", "1.0.0", license, false)], DateTimeOffset.UnixEpoch));
        return doc.RootElement.Clone();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("UNKNOWN")]
    [InlineData("NOASSERTION")]
    public void MissingLicense_IsLeftOut(string? stored) =>
        Assert.False(Export(stored).GetProperty("components")[0].TryGetProperty("licenses", out _));

    [Theory]
    [InlineData("MIT", """{"license":{"id":"MIT"}}""")]
    [InlineData("(apache-2.0)", """{"license":{"id":"Apache-2.0"}}""")]
    [InlineData("GPL-2.0+", """{"license":{"id":"GPL-2.0+"}}""")]
    [InlineData("MPL-2.0+", """{"expression":"MPL-2.0+"}""")]
    [InlineData("(MIT or CC0-1.0)", """{"expression":"MIT OR CC0-1.0"}""")]
    [InlineData("MIT OR MS-NET-LIBRARY", """{"expression":"MIT OR LicenseRef-MS-NET-LIBRARY"}""")]
    [InlineData("GPL-2.0-only with classpath-exception-2.0", """{"expression":"GPL-2.0-only WITH Classpath-exception-2.0"}""")]
    [InlineData("LicenseRef-DevExpress", """{"expression":"LicenseRef-DevExpress"}""")]
    [InlineData("MS-NET-LIBRARY", """{"license":{"name":"MS-NET-LIBRARY"}}""")]
    [InlineData("SEE LICENSE IN A OR B", """{"license":{"name":"SEE LICENSE IN A OR B"}}""")]
    [InlineData("UNLICENSED", """{"license":{"name":"UNLICENSED"}}""")]
    [InlineData("MIT AND UNKNOWN", """{"license":{"name":"MIT AND UNKNOWN"}}""")]
    public void License_IsAnIdAnExpressionOrAName(string stored, string expected)
    {
        var entry = Assert.Single(Export(stored).GetProperty("components")[0].GetProperty("licenses").EnumerateArray());

        Assert.Equal(expected, JsonSerializer.Serialize(entry, new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
    }

    [Fact]
    public void ProjectWithoutRepository_HasNoExternalReferences()
    {
        Assert.False(Export("MIT").GetProperty("metadata").GetProperty("component").TryGetProperty("externalReferences", out _));
        Assert.Equal("https://example.org/shop", Export("MIT", "https://example.org/shop").GetProperty("metadata").GetProperty("component")
            .GetProperty("externalReferences")[0].GetProperty("url").GetString());
    }
}
