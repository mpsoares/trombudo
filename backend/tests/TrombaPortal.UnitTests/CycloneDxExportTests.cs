using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>Rules: <c>plan/specs/cyclonedx-16-export.md</c>. The schemas are from release 1.6.2 of CycloneDX/specification, unchanged.</summary>
public sealed class CycloneDxExportTests
{
    private static readonly JsonSchema Schema = ReadSchema("bom-1.6.schema.json");
    private static readonly EvaluationOptions SchemaOptions = LoadReferencedSchemas();
    private static readonly JsonSerializerOptions Relaxed = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static readonly SbomPackage[] EveryKind =
    [
        Package("listed", hashes:
            [$"SHA-1:{new string('a', 40)}", $"SHA-256:{new string('b', 64)}", $"SHA-384:{new string('c', 96)}", $"SHA-512:{new string('d', 128)}"]),
        Package("@scope/expression", "(MIT OR Apache-2.0) AND ISC", null) with { IsDev = null },
        Package("newer", "BOLA-1.1"),
        Package("free-text", "Acme License, v2", "MIT") with { IsDev = true },
        Package("test-only") with { IsTestProject = true, IsExcluded = true },
        Package("unknown", null, null) with { IsTransitive = true },
    ];

    private static JsonSchema ReadSchema(string name) =>
        JsonSchema.FromText(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "cyclonedx", name)));

    /// <summary>
    /// Not in <c>SchemaRegistry.Global</c>: every evaluation copies that registry, and fails if another test class, which runs in
    /// parallel, adds to it at the same time.
    /// </summary>
    private static EvaluationOptions LoadReferencedSchemas()
    {
        var options = new EvaluationOptions();
        options.SchemaRegistry.Register(ReadSchema("spdx.schema.json"));
        options.SchemaRegistry.Register(ReadSchema("jsf-0.82.schema.json"));
        return options;
    }

    private static SbomPackage Package(string name, string? concluded = "MIT", string? declared = "MIT", params string[] hashes) =>
        new("npm", name, "1.0.0", concluded, declared, false, false, false, false, hashes);

    private static SbomSource Source(params SbomPackage[] packages) => new(
        new Project
        {
            Slug = "shop", Name = "Shop", DefaultBranch = "main", OwnerEmail = "jane.doe@example.com",
            RepositoryUrl = "https://org@dev.azure.com/org/shop/_git/shop",
            BaselineAssessmentStatus = AssessmentStatus.Complete, BaselineReportView = "full"
        },
        new Scan { Source = ScanSource.CI, SourceRevision = "0123abc", CommitSha = "0123abc", AssessmentId = "a-1" },
        new CompanyProfile { Name = "Example GmbH", ContactEmail = "security@example.com", Website = "https://example.com" },
        packages, false);

    private static string Json(SbomSource source) =>
        CycloneDxBuilder.Build(source, new DateTimeOffset(2026, 12, 27, 10, 29, 7, TimeSpan.FromHours(2)).AddTicks(5698342));

    private static JsonElement Export(SbomSource source)
    {
        using var doc = JsonDocument.Parse(Json(source));
        return doc.RootElement.Clone();
    }

    private static bool IsValid(string json) => Schema.Evaluate(JsonNode.Parse(json), SchemaOptions).IsValid;
    private static string Compact(JsonElement e) => JsonSerializer.Serialize(e, Relaxed);
    private static List<string> Texts(JsonElement e) => e.EnumerateArray().Select(v => v.GetString()!).ToList();

    private static string? Property(JsonElement owner, string name) => owner.GetProperty("properties").EnumerateArray()
        .Where(p => p.GetProperty("name").GetString() == name).Select(p => p.GetProperty("value").GetString()).SingleOrDefault();

    [Theory]
    [InlineData("every kind of package")]
    [InlineData("no packages, only a website")]
    [InlineData("nothing known")]
    public void Exports_AreValid(string shape)
    {
        var json = Json(shape switch
        {
            "every kind of package" => Source(EveryKind),
            "no packages, only a website" => Source() with { Company = new CompanyProfile { Name = "Example", Website = "https://example.com" } },
            _ => Source() with { Company = null, BaselineScan = null, Project = new Project { Slug = "a b", Name = "A" } }
        });

        Assert.True(IsValid(json), json);
        if (shape == "every kind of package" && Environment.GetEnvironmentVariable("CYCLONEDX_SAMPLE") is { Length: > 0 } path) File.WriteAllText(path, json);
    }

    [Theory]
    [InlineData("\"aggregate\": \"complete\"", "\"aggregate\": \"finished\"")]
    [InlineData("\"id\": \"MIT\"", "\"id\": \"BOLA-1.1\"")]
    [InlineData("\"bom-ref\"", "\"bomRef\"")]
    public void TheSchemaCheck_FindsMistakes(string good, string bad)
    {
        var json = Json(Source(Package("listed")));
        Assert.Contains(good, json, StringComparison.Ordinal);
        Assert.False(IsValid(json.Replace(good, bad, StringComparison.Ordinal)));
    }

    [Fact]
    public void ReferencesAreUnique_AndResolve()
    {
        var bom = Export(Source(EveryKind));
        var refs = bom.GetProperty("components").EnumerateArray().Append(bom.GetProperty("metadata").GetProperty("component"))
            .Select(c => c.GetProperty("bom-ref").GetString()!).ToList();
        Assert.Equal(refs.Count, refs.Distinct(StringComparer.Ordinal).Count());

        var entry = Assert.Single(bom.GetProperty("dependencies").EnumerateArray());
        Assert.Equal("project:shop", entry.GetProperty("ref").GetString());
        Assert.Equal(refs.Take(5), Texts(entry.GetProperty("dependsOn")));
        Assert.Equal(refs.Order(), bom.GetProperty("compositions").EnumerateArray().SelectMany(c => Texts(c.GetProperty("dependencies"))).Order());
    }

    [Theory]
    [InlineData("MIT", """{"license":{"id":"MIT","acknowledgement":"concluded"}}""")]
    [InlineData("(apache-2.0)", """{"license":{"id":"Apache-2.0","acknowledgement":"concluded"}}""")]
    [InlineData("GPL-2.0+", """{"license":{"id":"GPL-2.0+","acknowledgement":"concluded"}}""")]
    [InlineData("BOLA-1.1", """{"expression":"BOLA-1.1","acknowledgement":"concluded"}""")]
    [InlineData("MPL-2.0+", """{"expression":"MPL-2.0+","acknowledgement":"concluded"}""")]
    [InlineData("(MIT or CC0-1.0)", """{"expression":"MIT OR CC0-1.0","acknowledgement":"concluded"}""")]
    [InlineData("MIT OR MS-NET-LIBRARY", """{"expression":"MIT OR LicenseRef-MS-NET-LIBRARY","acknowledgement":"concluded"}""")]
    [InlineData("GPL-2.0-only with classpath-exception-2.0", """{"expression":"GPL-2.0-only WITH Classpath-exception-2.0","acknowledgement":"concluded"}""")]
    [InlineData("LicenseRef-DevExpress", """{"expression":"LicenseRef-DevExpress","acknowledgement":"concluded"}""")]
    [InlineData("MS-NET-LIBRARY", """{"license":{"name":"MS-NET-LIBRARY","acknowledgement":"concluded"}}""")]
    [InlineData("SEE LICENSE IN A OR B", """{"license":{"name":"SEE LICENSE IN A OR B","acknowledgement":"concluded"}}""")]
    [InlineData("UNLICENSED", """{"license":{"name":"UNLICENSED","acknowledgement":"concluded"}}""")]
    [InlineData("MIT AND UNKNOWN", """{"license":{"name":"MIT AND UNKNOWN","acknowledgement":"concluded"}}""")]
    public void Concluded_IsOneIdExpressionOrName_AndDeclaredIsAProperty(string stored, string expected)
    {
        var component = Export(Source(Package("a", stored, "ISC OR MIT"))).GetProperty("components")[0];

        Assert.Equal(expected, Compact(Assert.Single(component.GetProperty("licenses").EnumerateArray())));
        Assert.Equal("ISC OR MIT", Property(component, "tromba:license-declared"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("UNKNOWN")]
    [InlineData("NOASSERTION")]
    public void UnknownLicenses_AreLeftOut(string? stored)
    {
        var component = Export(Source(Package("a", stored, null))).GetProperty("components")[0];
        Assert.False(component.TryGetProperty("licenses", out _));
        Assert.Null(Property(component, "tromba:license-declared"));
    }

    [Fact]
    public void LicenseIdsTheSchemaLacks_AreMarkedInOurList()
    {
        using var reader = new StreamReader(typeof(CycloneDxBuilder).Assembly.GetManifestResourceStream("spdx-license-list.txt")!);
        var sections = new Dictionary<string, List<string>>();
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith('[')) sections[line] = [];
            else if (line.Length > 0 && line[0] != '#') sections.Values.Last().Add(line);
        }

        using var schema = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "cyclonedx", "spdx.schema.json")));
        Assert.Equal(sections["[licenses]"].Except(Texts(schema.RootElement.GetProperty("enum"))), sections["[newer than CycloneDX 1.6]"]);
    }

    [Theory]
    [InlineData(AssessmentStatus.Complete, "full", false, "complete")]
    [InlineData(AssessmentStatus.Complete, "full", true, "incomplete")]
    [InlineData(AssessmentStatus.Complete, "filtered", false, "incomplete")]
    [InlineData(AssessmentStatus.Partial, "full", false, "incomplete")]
    [InlineData(null, null, false, "unknown")]
    public void Completeness_FollowsTheAssessment(AssessmentStatus? status, string? view, bool leftOut, string expected)
    {
        var source = Source(EveryKind) with { PackagesLeftOut = leftOut };
        source.Project.BaselineAssessmentStatus = status;
        source.Project.BaselineReportView = view;

        var compositions = Export(source).GetProperty("compositions");
        Assert.Equal(2, compositions.GetArrayLength());
        Assert.Equal(expected, compositions[0].GetProperty("aggregate").GetString());
        Assert.Equal(["project:shop"], Texts(compositions[0].GetProperty("dependencies")));
        Assert.Equal("unknown", compositions[1].GetProperty("aggregate").GetString());
    }

    [Fact]
    public void Manufacturer_IsTheCompany_ByEmailThenWebsite_ElseLeftOut()
    {
        static void Check(SbomSource source, string? expected)
        {
            var metadata = Export(source).GetProperty("metadata");
            foreach (var owner in new[] { metadata, metadata.GetProperty("component") })
                Assert.Equal(expected, owner.TryGetProperty("manufacturer", out var m) ? Compact(m) : null);
        }

        Check(Source(), """{"name":"Example GmbH","contact":[{"email":"security@example.com"}]}""");
        Check(Source() with { Company = new CompanyProfile { Name = "Example", Website = "https://example.com" } },
            """{"name":"Example","url":["https://example.com"]}""");
        Check(Source() with { Company = null }, null);
    }

    [Fact]
    public void Project_HasCommitAndRepository_ButNoPersonalData()
    {
        var source = Source();
        Assert.DoesNotContain("jane.doe", Json(source), StringComparison.Ordinal);
        var metadata = Export(source).GetProperty("metadata");
        var project = metadata.GetProperty("component");
        Assert.Equal("2026-12-27T08:29:07Z", metadata.GetProperty("timestamp").GetString());
        Assert.Equal("""[{"phase":"pre-build"}]""", Compact(metadata.GetProperty("lifecycles")));
        Assert.Equal("a-1", Property(metadata, "tromba:assessment-id"));
        Assert.Equal("0123abc", project.GetProperty("version").GetString());
        Assert.Equal("""[{"type":"vcs","url":"https://dev.azure.com/org/shop/_git/shop"}]""", Compact(project.GetProperty("externalReferences")));

        source.Project.RepositoryUrl = "git@example.com:org/shop";
        metadata = Export(source with { BaselineScan = new Scan { Source = ScanSource.SbomImport, CommitSha = "sbom-0123456789ab" } }).GetProperty("metadata");
        Assert.False(metadata.TryGetProperty("lifecycles", out _));
        Assert.Equal("main", metadata.GetProperty("component").GetProperty("version").GetString());
        Assert.False(metadata.GetProperty("component").TryGetProperty("externalReferences", out _));
    }

    [Fact]
    public void OurOwnImport_ReadsTheExport()
    {
        var sbom = SbomParser.Parse(Encoding.UTF8.GetBytes(Json(Source(EveryKind)))).Sbom;

        Assert.NotNull(sbom);
        Assert.Equal("1.6", sbom.SpecVersion);
        Assert.Equal(EveryKind.Select(p => (p.Name, p.Version, p.IsTransitive)).Order(), sbom.Packages.Select(p => (p.Name, p.Version, p.IsTransitive)).Order());
        Assert.Equal("MIT", sbom.Packages.Single(p => p.Name == "listed").License);
        Assert.Equal("BOLA-1.1", sbom.Packages.Single(p => p.Name == "newer").License);
        Assert.Equal("(MIT OR Apache-2.0) AND ISC", sbom.Packages.Single(p => p.Name == "@scope/expression").License);
    }

    [Theory]
    [InlineData(ReportFormats.CycloneDx, true)]
    [InlineData(ReportFormats.Spdx3, true)]
    [InlineData(ReportFormats.CycloneDxVex, true)]
    [InlineData(ReportFormats.OpenVex, true)]
    [InlineData(ReportFormats.Spdx, false)]
    [InlineData(ReportFormats.Csv, false)]
    public void OnlySomeFormats_NeedOneProject(string format, bool expected) => Assert.Equal(expected, ReportFormats.NeedsOneProject(format));
}
