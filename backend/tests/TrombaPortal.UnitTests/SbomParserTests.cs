using System.Text;
using System.Text.Json;
using TrombaPortal.Modules.Ingestion.Sbom;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SbomParserTests
{
    private static byte[] ReadFixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "sbom", name));

    [Fact]
    public void Parse_SyftCycloneDx15Fixture_ExtractsComponentsDirectnessLicensesHashesAndSkips()
    {
        var result = SbomParser.Parse(ReadFixture("syft-cyclonedx-1.5.json"));

        Assert.Null(result.Error);
        var sbom = result.Sbom!;
        Assert.Equal("CycloneDX", sbom.Format);
        Assert.Equal("1.5", sbom.SpecVersion);
        Assert.Equal(64, sbom.Sha256.Length);
        Assert.Equal("syft 1.18.1", sbom.Generator);
        Assert.Equal("2026-12-20T12:00:00Z", sbom.DocumentTimestamp);

        // 6 components after flattening nested tslib (metadata.component excluded)
        Assert.Equal(6, sbom.TotalComponents);
        Assert.Equal(4, sbom.ImportedCount);
        Assert.Equal(2, sbom.DirectCount);
        Assert.Equal(2, sbom.TransitiveCount);
        Assert.Equal(0, sbom.DuplicateCount);

        var angular = sbom.Packages.Single(p => p.Name == "@angular/core");
        Assert.Equal("npm", angular.Ecosystem);
        Assert.False(angular.IsTransitive);
        Assert.Equal("MIT", angular.License);
        Assert.Equal("sbom", angular.LicenseSource);
        Assert.Null(angular.IsDev);
        Assert.Single(angular.Hashes!);
        Assert.Equal("SHA-512", angular.Hashes![0].Algorithm);

        var rxjs = sbom.Packages.Single(p => p.Name == "rxjs");
        Assert.True(rxjs.IsTransitive);
        Assert.Equal("Apache-2.0 OR MIT", rxjs.License);
        Assert.Null(rxjs.IsDev);

        var tslib = sbom.Packages.Single(p => p.Name == "tslib");
        Assert.True(tslib.IsTransitive);
        Assert.Equal("0BSD AND MIT", tslib.License);
        Assert.True(tslib.IsDev); // scope == "excluded"

        var goNet = sbom.Packages.Single(p => p.Name == "golang.org/x/net");
        Assert.Equal("go", goNet.Ecosystem);
        Assert.Equal("0.17.0", goNet.Version);
        Assert.False(goNet.IsTransitive);
        Assert.Null(goNet.License); // name-only license -> unknown

        Assert.Equal(1, sbom.Skipped["unsupportedType:deb"]);
        Assert.Equal(1, sbom.Skipped["noPurl"]);

        Assert.Contains(sbom.Warnings, w => w.Contains("vulnerabilities section was ignored", StringComparison.Ordinal));
        Assert.Contains(sbom.Warnings, w => w.Contains("not an SPDX ID", StringComparison.Ordinal));
    }

    [Fact]
    public void Parse_FileWithByteOrderMark_IsReadLikeOneWithout()
    {
        var plain = ReadFixture("syft-cyclonedx-1.5.json");
        byte[] marked = [0xEF, 0xBB, 0xBF, .. plain];

        var result = SbomParser.Parse(marked);

        Assert.Null(result.Error);
        Assert.Equal(4, result.Sbom!.ImportedCount);
        // The hash is that of the uploaded file, so it can be compared with the original.
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(marked)).ToLowerInvariant(), result.Sbom.Sha256);
    }

    [Fact]
    public void Parse_Spdx23Fixture_ExtractsSubjectExcludedDirectnessLicensesAndChecksums()
    {
        var result = SbomParser.Parse(ReadFixture("spdx-2.3.json"));

        Assert.Null(result.Error);
        var sbom = result.Sbom!;
        Assert.Equal("SPDX", sbom.Format);
        Assert.Equal("SPDX-2.3", sbom.SpecVersion);
        Assert.Equal("syft-1.18.1", sbom.Generator);
        Assert.Equal("2026-12-20T14:30:00Z", sbom.DocumentTimestamp);

        // Subject package SPDXRef-RootPackage excluded -> 4 packages evaluated, 3 imported, 1 gem skipped
        Assert.Equal(4, sbom.TotalComponents);
        Assert.Equal(3, sbom.ImportedCount);
        Assert.Equal(2, sbom.DirectCount);
        Assert.Equal(1, sbom.TransitiveCount);
        Assert.Equal(1, sbom.Skipped["unsupportedType:gem"]);

        var requests = sbom.Packages.Single(p => p.Ecosystem == "pypi");
        Assert.Equal("requests-lib", requests.Name);
        Assert.False(requests.IsTransitive);
        Assert.Equal("Apache-2.0", requests.License); // fell back from NOASSERTION licenseConcluded
        Assert.Equal("sbom", requests.LicenseSource);
        Assert.Single(requests.Hashes!);
        Assert.Equal("SHA-256", requests.Hashes![0].Algorithm);

        var maven = sbom.Packages.Single(p => p.Ecosystem == "maven");
        Assert.Equal("org.apache.commons:commons-lang3", maven.Name);
        Assert.True(maven.IsTransitive);
        Assert.Equal("LicenseRef-Internal-1.0", maven.License);

        var cargo = sbom.Packages.Single(p => p.Ecosystem == "cargo");
        Assert.Equal("serde", cargo.Name);
        Assert.False(cargo.IsTransitive); // DEPENDENCY_OF root
        Assert.Null(cargo.License); // NONE / NOASSERTION -> null
    }

    /// <summary>The file is from <c>tromba scan --emit spdx3-json</c>, for a small npm project.</summary>
    [Fact]
    public void Parse_Spdx3FromTheCli_KeepsDirectnessPathsScopesHashesAndLicenses()
    {
        var sbom = SbomParser.Parse(ReadFixture("tromba-cli-spdx-3.0.1.json")).Sbom!;

        Assert.Equal(("SPDX", "3.0.1"), (sbom.Format, sbom.SpecVersion));
        Assert.StartsWith("tromba ", sbom.Generator, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(sbom.Skipped);
        Assert.Equal(
            [("@scope/c", false, false), ("a", false, false), ("b", true, null), ("d", false, true), ("e", true, null)],
            sbom.Packages.OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => (p.Name, p.IsTransitive, p.IsDev)));
        Assert.Equal(["shop", "a@1.0.0", "b@2.0.0", "e@5.0.0"], sbom.Packages.Single(p => p.Name == "e").DependencyPath!.Select(h => h.StartsWith("shop", StringComparison.Ordinal) ? "shop" : h));
        Assert.Equal("(MIT OR Apache-2.0)", $"({sbom.Packages.Single(p => p.Name == "b").License!.Trim('(', ')')})");
        Assert.Equal("SHA-512", Assert.Single(sbom.Packages.Single(p => p.Name == "a").Hashes!).Algorithm);
    }

    /// <summary>Other tools write IDs without lists, list the license as an address, and use CONTAINS.</summary>
    [Fact]
    public void Parse_Spdx3_AcceptsOtherWaysToSayTheSame()
    {
        var json = """
        {
          "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
          "@graph": [
            { "type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.0", "created": "2026-01-01T00:00:00Z" },
            { "type": "software_Sbom", "spdxId": "urn:s", "rootElement": "urn:root" },
            { "type": "software_Package", "spdxId": "urn:root", "name": "app" },
            { "type": "software_Package", "spdxId": "urn:x", "name": "x",
              "externalIdentifier": [ { "type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": "pkg:npm/x@1.0.0" } ] },
            { "type": "Relationship", "spdxId": "urn:r1", "relationshipType": "contains", "from": "urn:root", "to": "urn:x" },
            { "type": "Relationship", "spdxId": "urn:r2", "relationshipType": "hasDeclaredLicense", "from": "urn:x", "to": [ "https://spdx.org/licenses/MIT" ] }
          ]
        }
        """;
        var package = Assert.Single(SbomParser.Parse(Encoding.UTF8.GetBytes(json)).Sbom!.Packages);
        Assert.Equal(("x", false, null, "MIT"), (package.Name, package.IsTransitive, package.IsDev, package.License));

        // The root does not count, so one package is allowed and two are not.
        Assert.Null(SbomParser.Parse(Encoding.UTF8.GetBytes(json), 1).Error);
        Assert.Equal("sbom_too_many_components", SbomParser.Parse(ReadFixture("tromba-cli-spdx-3.0.1.json"), 4).Error!.Code);

        // Calling every package the subject of the file is no way around the limit.
        var subjects = Enumerable.Range(0, 200).Select(i => $"urn:p{i}").ToList();
        var many = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["@context"] = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            ["@graph"] = subjects.Select(id => (object)new { type = "software_Package", spdxId = id, name = "x" })
                .Append(new { type = "CreationInfo", specVersion = "3.0.1" }).Append(new { type = "software_Sbom", spdxId = "urn:s", rootElement = subjects })
        });
        Assert.Equal("sbom_too_many_components", SbomParser.Parse(many, 10).Error!.Code);

        var newer = SbomParser.Parse(Encoding.UTF8.GetBytes(json.Replace("3.0.0", "3.1.0", StringComparison.Ordinal)));
        Assert.Contains("found SPDX 3.1.0", newer.Error!.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_NoDependencyGraph_MarksAllPackagesDirectWithWarning()
    {
        var json = """
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "components": [
            { "type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" },
            { "type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21" }
          ]
        }
        """;

        var result = SbomParser.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(result.Error);
        var sbom = result.Sbom!;
        Assert.Equal(1, sbom.ImportedCount);
        Assert.Equal(1, sbom.DirectCount);
        Assert.Equal(0, sbom.TransitiveCount);
        Assert.Equal(1, sbom.DuplicateCount);
        Assert.Contains(sbom.Warnings, w => w.Contains("no dependency graph for its subject", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""{"bomFormat":"CycloneDX","specVersion":"1.3","components":[]}""", "CycloneDX 1.3")]
    [InlineData("""{"spdxVersion":"SPDX-3.0","packages":[]}""", "SPDX-3.0")]
    [InlineData("<bom xmlns=\"http://cyclonedx.org/schema/bom/1.5\"></bom>", "XML")]
    [InlineData("SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", "not a JSON object")]
    [InlineData("""{"hello":"world"}""", "unrecognized JSON")]
    public void Parse_UnsupportedFormats_ReturnsUnsupportedFormatError(string content, string expectedDetailFragment)
    {
        var result = SbomParser.Parse(Encoding.UTF8.GetBytes(content));
        Assert.Null(result.Sbom);
        Assert.NotNull(result.Error);
        Assert.Equal("sbom_unsupported_format", result.Error!.Code);
        Assert.Equal(400, result.Error.StatusCode);
        Assert.Contains(expectedDetailFragment, result.Error.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_InvalidJson_ReturnsSbomInvalidWithLocation()
    {
        var result = SbomParser.Parse(Encoding.UTF8.GetBytes("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": broken\n}"));
        Assert.Null(result.Sbom);
        Assert.NotNull(result.Error);
        Assert.Equal("sbom_invalid", result.Error!.Code);
        Assert.Equal(400, result.Error.StatusCode);
        Assert.Contains("line", result.Error.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_OnlyUnsupportedPurls_ReturnsSbomEmpty422()
    {
        var json = """
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.4",
          "components": [
            { "type": "library", "name": "rack", "version": "3.0.0", "purl": "pkg:gem/rack@3.0.0" }
          ]
        }
        """;

        var result = SbomParser.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(result.Sbom);
        Assert.Equal("sbom_empty", result.Error!.Code);
        Assert.Equal(422, result.Error.StatusCode);
    }

    [Fact]
    public void Parse_ExceedingMaxComponents_ReturnsTooManyComponents()
    {
        var json = """
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "components": [
            { "type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0" },
            { "type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0" },
            { "type": "library", "name": "c", "version": "1.0.0", "purl": "pkg:npm/c@1.0.0" }
          ]
        }
        """;

        var result = SbomParser.Parse(Encoding.UTF8.GetBytes(json), maxComponents: 2);
        Assert.Null(result.Sbom);
        Assert.Equal("sbom_too_many_components", result.Error!.Code);
        Assert.Equal(400, result.Error.StatusCode);
    }

    [Theory]
    // The concluded license wins, wherever it stands and whatever the other one is.
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"declared"}},{"license":{"id":"GPL-3.0-only","acknowledgement":"concluded"}}""", "GPL-3.0-only", false)]
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"concluded"}},{"license":{"id":"GPL-3.0-only"}}""", "MIT", false)]
    [InlineData("""{"license":{"name":"Acme","acknowledgement":"declared"}},{"license":{"id":"MIT","acknowledgement":"concluded"}}""", "MIT", false)]
    [InlineData("""{"expression":"MIT OR ISC","acknowledgement":"declared"},{"expression":"MIT","acknowledgement":"concluded"}""", "MIT", false)]
    [InlineData("""{"expression":"MIT OR ISC","acknowledgement":"declared"},{"license":{"id":"ISC","acknowledgement":"concluded"}}""", "ISC", false)]
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"concluded"}},{"license":{"id":"ISC","acknowledgement":"concluded"}}""", "MIT AND ISC", false)]
    // A concluded license that is not an SPDX ID is unknown. The declared one must not hide it.
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"declared"}},{"license":{"name":"Acme","acknowledgement":"concluded"}}""", null, true)]
    // Nothing usable is concluded, so all entries count, as in files without the mark.
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"declared"}},{"license":{"id":"","acknowledgement":"concluded"}}""", "MIT", false)]
    [InlineData("""{"license":{"id":"MIT","acknowledgement":"declared"}},{"license":{"id":"ISC","acknowledgement":"declared"}}""", "MIT AND ISC", false)]
    [InlineData("""{"license":{"id":"MIT","acknowledgement":1}},{"license":{"id":"ISC"}}""", "MIT AND ISC", false)]
    public void Parse_CycloneDxLicenses_TakesTheConcludedOne(string licenses, string? expected, bool warns)
    {
        var json = $$"""
        {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
          {"type":"library","name":"a","version":"1.0.0","purl":"pkg:npm/a@1.0.0","licenses":[{{licenses}}]}]}
        """;

        var sbom = SbomParser.Parse(Encoding.UTF8.GetBytes(json)).Sbom;

        Assert.NotNull(sbom);
        Assert.Equal(expected, Assert.Single(sbom.Packages).License);
        Assert.Equal(warns, sbom.Warnings.Any(w => w.Contains("not an SPDX ID", StringComparison.Ordinal)));
    }
}
