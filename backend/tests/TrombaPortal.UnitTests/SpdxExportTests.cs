using System.Text.Json;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SpdxExportTests
{
    private static JsonElement Export(params string?[] licenses)
    {
        var rows = licenses.Select((l, i) => new SbomExportRow("nuget", $"Pkg{i}", "1.0.0", l, false)).ToList();
        var project = new Project { Slug = "shop", Name = "Shop", DefaultBranch = "main" };
        var created = new DateTimeOffset(2026, 12, 27, 10, 29, 7, TimeSpan.FromHours(2)).AddTicks(5698342);
        var json = ComplianceReportBuilder.BuildSpdxJson(project, rows, created);
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    private static List<string> Licenses(JsonElement doc) =>
        doc.GetProperty("packages").EnumerateArray().Skip(1).Select(p =>
        {
            Assert.Equal(p.GetProperty("licenseConcluded").GetString(), p.GetProperty("licenseDeclared").GetString());
            return p.GetProperty("licenseDeclared").GetString()!;
        }).ToList();

    [Fact]
    public void Created_IsUtcInWholeSeconds() =>
        Assert.Equal("2026-12-27T08:29:07Z", Export().GetProperty("creationInfo").GetProperty("created").GetString());

    [Theory]
    [InlineData(null, "NOASSERTION")]
    [InlineData(" ", "NOASSERTION")]
    [InlineData("UNKNOWN", "NOASSERTION")]
    [InlineData("unknown", "NOASSERTION")]
    [InlineData("NONE", "NOASSERTION")]
    [InlineData("MIT", "MIT")]
    [InlineData("apache-2.0", "Apache-2.0")]
    [InlineData("(MIT or CC0-1.0)", "MIT OR CC0-1.0")]
    [InlineData("MIT AND (ISC OR 0BSD)", "MIT AND (ISC OR 0BSD)")]
    [InlineData("GPL-2.0+", "GPL-2.0+")]
    [InlineData("MPL-2.0+", "MPL-2.0+")]
    [InlineData("GPL-2.0-only with classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0")]
    public void ListedOrMissingLicense_NeedsNoDeclaration(string? stored, string expected)
    {
        var doc = Export(stored);

        Assert.Equal([expected], Licenses(doc));
        Assert.False(doc.TryGetProperty("hasExtractedLicensingInfos", out _));
    }

    [Theory]
    [InlineData("MS-NET-LIBRARY", "LicenseRef-MS-NET-LIBRARY", "MS-NET-LIBRARY")]
    [InlineData("LicenseRef-DevExpress", "LicenseRef-DevExpress", "LicenseRef-DevExpress")]
    [InlineData("MIT OR MS-NET-LIBRARY", "MIT OR LicenseRef-MS-NET-LIBRARY", "MS-NET-LIBRARY")]
    [InlineData("MIT AND UNKNOWN", "LicenseRef-MIT-AND-UNKNOWN", "MIT AND UNKNOWN")]
    [InlineData("Acme License, v2", "LicenseRef-Acme-License--v2", "Acme License, v2")]
    [InlineData("Classpath-exception-2.0", "LicenseRef-Classpath-exception-2.0", "Classpath-exception-2.0")]
    [InlineData("(MIT", "LicenseRef--MIT", "(MIT")]
    [InlineData("UNLICENSED", "LicenseRef-Pkg0-1.0.0-UNLICENSED", "UNLICENSED")]
    [InlineData("SEE LICENSE IN LICENSE.txt", "LicenseRef-Pkg0-1.0.0-SEE-LICENSE-IN-LICENSE.txt", "SEE LICENSE IN LICENSE.txt")]
    public void UnlistedLicense_IsDeclaredInTheDocument(string stored, string expected, string declared)
    {
        var doc = Export(stored);

        Assert.Equal([expected], Licenses(doc));
        var info = Assert.Single(doc.GetProperty("hasExtractedLicensingInfos").EnumerateArray());
        Assert.EndsWith(info.GetProperty("licenseId").GetString()!, expected);
        Assert.Equal(declared, info.GetProperty("name").GetString());
        Assert.Contains(declared, info.GetProperty("extractedText").GetString());
    }

    [Fact]
    public void EveryLicenseRef_IsDeclaredOnce_AndDifferentLicensesDoNotShareOne()
    {
        var doc = Export("MS-NET-LIBRARY", "ms-net-library", "Acme 1", "Acme,1", "SEE LICENSE IN LICENSE", "SEE LICENSE IN LICENSE");

        var licenses = Licenses(doc);
        Assert.Equal(licenses[0], licenses[1]);
        Assert.Equal(5, licenses.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        var declared = doc.GetProperty("hasExtractedLicensingInfos").EnumerateArray().Select(i => i.GetProperty("licenseId").GetString()!).ToList();
        Assert.Equal(licenses.Distinct().Order(), declared.Order());
        Assert.All(declared, id => Assert.Matches(new Regex(@"^LicenseRef-[0-9a-zA-Z.\-]+$"), id));
    }

    [Theory]
    [InlineData("https://github.com/acme/shop", "https://github.com/acme/shop")]
    [InlineData("git@github.com:acme/shop.git", "NOASSERTION")]
    [InlineData(null, "NOASSERTION")]
    public void DownloadLocation_IsAUrlOrNoAssertion(string? repositoryUrl, string expected)
    {
        var project = new Project { Slug = "shop", Name = "Shop", DefaultBranch = "main", RepositoryUrl = repositoryUrl };
        using var doc = JsonDocument.Parse(ComplianceReportBuilder.BuildSpdxJson(project, [], DateTimeOffset.UnixEpoch));

        Assert.Equal(expected, doc.RootElement.GetProperty("packages")[0].GetProperty("downloadLocation").GetString());
    }
}
