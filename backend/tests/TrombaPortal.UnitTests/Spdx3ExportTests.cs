using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>Rules: <c>plan/specs/spdx3-export.md</c>. The schema is <c>https://spdx.org/schema/3.0.1/spdx-json-schema.json</c>, unchanged.</summary>
public sealed class Spdx3ExportTests
{
    private const string Individuals = "https://spdx.org/rdf/3.0.1/terms/";

    private static readonly JsonSchema Schema = JsonSchema.FromText(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "spdx", "spdx-json-schema-3.0.1.json")));

    private static readonly CompanyProfile Company = new() { Name = "Example GmbH", ContactEmail = "security@example.com", Website = "https://example.com" };

    private static Project Shop() => new()
    {
        Slug = "shop", Name = "Shop", DefaultBranch = "main", OwnerEmail = "jane.doe@example.com",
        RepositoryUrl = "https://org@dev.azure.com/org/shop/_git/shop",
        BaselineAssessmentStatus = AssessmentStatus.Complete, BaselineReportView = "full"
    };

    private static SbomPackage Package(string name, string? concluded = "MIT", string? declared = "MIT", bool transitive = false,
        bool? dev = false, bool test = false, params string[] hashes) =>
        new("npm", name, "1.0.0", concluded, declared, transitive, dev, test, false, hashes);

    private static readonly SbomPackage[] EveryKind =
    [
        Package("listed", hashes:
            [$"SHA-1:{new string('a', 40)}", $"SHA-256:{new string('b', 64)}", $"SHA-384:{new string('c', 96)}", $"SHA-512:{new string('d', 128)}"]),
        Package("@scope/expression", "(MIT OR Apache-2.0) AND GPL-2.0-only WITH Classpath-exception-2.0", null, dev: null),
        Package("unlisted", "MS-NET-LIBRARY", "MIT OR MS-NET-LIBRARY"),
        Package("free-text", "Acme License, v2", "Acme License, v2", dev: true),
        Package("own-terms", "SEE LICENSE IN LICENSE.txt", "SEE LICENSE IN LICENSE.txt", test: true),
        Package("unknown", null, "UNKNOWN", transitive: true),
    ];

    private static SbomSource Source(params SbomPackage[] packages) => new(
        Shop(), new Scan { Source = ScanSource.CI, SourceRevision = "0123abc", CommitSha = "0123abc" }, Company, packages, false);

    private static string Json(SbomSource source) =>
        Spdx3Builder.Build(source, new DateTimeOffset(2026, 12, 27, 10, 29, 7, TimeSpan.FromHours(2)).AddTicks(5698342));

    private static List<JsonElement> Graph(SbomSource source)
    {
        using var doc = JsonDocument.Parse(Json(source));
        return doc.RootElement.Clone().GetProperty("@graph").EnumerateArray().ToList();
    }

    private static bool IsValid(string json) => Schema.Evaluate(JsonNode.Parse(json)).IsValid;

    private static string Text(JsonElement e, string property) => e.GetProperty(property).GetString()!;
    private static List<string> Texts(JsonElement e, string property) => e.GetProperty(property).EnumerateArray().Select(v => v.GetString()!).ToList();
    private static JsonElement Single(List<JsonElement> graph, string type) => Assert.Single(graph, e => Text(e, "type") == type);
    private static JsonElement Named(List<JsonElement> graph, string name) =>
        Assert.Single(graph, e => Text(e, "type") == "software_Package" && Text(e, "name") == name);

    private static List<JsonElement> Relationships(List<JsonElement> graph, JsonElement from, string type) =>
        graph.Where(e => e.TryGetProperty("from", out var f) && f.GetString() == Text(from, "spdxId") && Text(e, "relationshipType") == type).ToList();

    private static string License(List<JsonElement> graph, string package, string type)
    {
        var target = Assert.Single(Texts(Assert.Single(Relationships(graph, Named(graph, package), type)), "to"));
        return target.StartsWith(Individuals, StringComparison.Ordinal)
            ? target[(target.LastIndexOf('/') + 1)..]
            : Text(Assert.Single(graph, e => e.TryGetProperty("spdxId", out var id) && id.GetString() == target), "simplelicensing_licenseExpression");
    }

    /// <summary>
    /// One document for each shape the export can take; checking one takes a second or more. SPDX3_SAMPLE names a file for the first
    /// one, to run the SHACL rules on it.
    /// </summary>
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
        if (shape == "every kind of package" && Environment.GetEnvironmentVariable("SPDX3_SAMPLE") is { Length: > 0 } path) File.WriteAllText(path, json);
    }

    [Theory]
    [InlineData("\"relationshipType\": \"dependsOn\"", "\"relationshipType\": \"needs\"")]
    [InlineData("\"software_packageUrl\"", "\"packageUrl\"")]
    [InlineData("\"specVersion\": \"3.0.1\",", "")]
    public void TheSchemaCheck_FindsMistakes(string good, string bad)
    {
        var json = Json(Source(Package("listed")));
        Assert.Contains(good, json, StringComparison.Ordinal);
        Assert.False(IsValid(json.Replace(good, bad, StringComparison.Ordinal)));
    }

    [Fact]
    public void TheImport_ReadsTheSamePackagesBack()
    {
        var sbom = SbomParser.Parse(System.Text.Encoding.UTF8.GetBytes(Json(Source(EveryKind)))).Sbom!;

        Assert.Equal(("SPDX", "3.0.1", "Tromba Portal"), (sbom.Format, sbom.SpecVersion, sbom.Generator));
        Assert.Equal(EveryKind.Select(p => (p.Name, p.Version, p.IsTransitive, IsDev: p.IsTransitive ? null : p.IsTestProject ? true : p.IsDev)).Order(),
            sbom.Packages.Select(p => (p.Name, p.Version, p.IsTransitive, p.IsDev)).Order());
        Assert.Equal("(MIT OR Apache-2.0) AND GPL-2.0-only WITH Classpath-exception-2.0", sbom.Packages.Single(p => p.Name == "@scope/expression").License);
        Assert.Null(sbom.Packages.Single(p => p.Name == "unknown").License);
        Assert.Equal(["SHA-1", "SHA-256", "SHA-384", "SHA-512"], sbom.Packages.Single(p => p.Name == "listed").Hashes!.Select(h => h.Algorithm));
    }

    [Fact]
    public void IdsAreUnique_AndEveryReferenceResolves()
    {
        var graph = Graph(Source(EveryKind));
        var ids = graph.Skip(1).Select(e => Text(e, "spdxId")).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());

        var known = ids.Append(Text(graph[0], "@id")).ToHashSet(StringComparer.Ordinal);
        string[] references = ["creationInfo", "createdBy", "createdUsing", "originatedBy", "dataLicense", "rootElement", "element", "from", "to"];
        foreach (var property in graph.SelectMany(e => e.EnumerateObject()).Where(p => references.Contains(p.Name)))
        {
            var targets = property.Value.ValueKind == JsonValueKind.Array ? property.Value.EnumerateArray().ToList() : [property.Value];
            Assert.All(targets, t => Assert.True(known.Contains(t.GetString()!)
                || t.GetString() is Individuals + "Core/NoAssertionElement" or Individuals + "ExpandedLicensing/NoAssertionLicense", t.GetString()));
        }

        // Together, the two lists name every element but the document itself.
        var listed = Texts(Single(graph, "SpdxDocument"), "element").Concat(Texts(Single(graph, "software_Sbom"), "element"));
        Assert.Equal(ids.Where(id => id != Text(Single(graph, "SpdxDocument"), "spdxId")).Order(), listed.Order());
    }

    [Fact]
    public void EveryLicenseRef_IsMapped_AndNoOther()
    {
        var graph = Graph(Source(EveryKind));
        var texts = graph.Where(e => Text(e, "type") == "simplelicensing_SimpleLicensingText").ToDictionary(e => Text(e, "spdxId"));
        var expressions = graph.Where(e => Text(e, "type") == "simplelicensing_LicenseExpression").ToList();

        foreach (var e in expressions)
        {
            var used = Text(e, "simplelicensing_licenseExpression").Split(' ', '(', ')').Where(t => t.StartsWith("LicenseRef-", StringComparison.Ordinal));
            var map = e.TryGetProperty("simplelicensing_customIdToUri", out var m) ? m.EnumerateArray().ToList() : [];
            Assert.Equal(used.Order(), map.Select(x => Text(x, "key")).Order());
            Assert.All(map, x => Assert.EndsWith("#" + Text(x, "key"), Text(texts[Text(x, "value")], "spdxId")));
            Assert.Equal("3.29.0", Text(e, "simplelicensing_licenseListVersion"));
        }

        Assert.Equal(3, texts.Count);
        Assert.Equal(expressions.Count - 1, expressions.Where(e => !Text(e, "spdxId").EndsWith("#data-license", StringComparison.Ordinal))
            .Select(e => Text(e, "simplelicensing_licenseExpression")).Distinct().Count());
    }

    [Fact]
    public void ConcludedAndDeclared_AreSeparate()
    {
        var graph = Graph(Source(EveryKind));
        Assert.Equal("LicenseRef-MS-NET-LIBRARY", License(graph, "unlisted", "hasConcludedLicense"));
        Assert.Equal("MIT OR LicenseRef-MS-NET-LIBRARY", License(graph, "unlisted", "hasDeclaredLicense"));
        Assert.Equal("NoAssertionLicense", License(graph, "@scope/expression", "hasDeclaredLicense"));
        Assert.Equal("NoAssertionLicense", License(graph, "unknown", "hasConcludedLicense"));
        Assert.Equal("NoAssertionLicense", License(graph, "unknown", "hasDeclaredLicense"));
    }

    [Theory]
    [InlineData("MIT", null, null, null, null, "MIT")]
    [InlineData("LicenseRef-Ours", LicenseCurationStatus.Curated, "GPL-3.0-only", null, null, "GPL-3.0-only")]
    [InlineData("LicenseRef-Ours", LicenseCurationStatus.Curated, "UNKNOWN", null, null, null)]
    [InlineData("MIT", LicenseCurationStatus.Preserved, "MIT", null, null, "MIT")]
    [InlineData("UNKNOWN", null, null, "ISC", "registry", "ISC")]
    [InlineData(null, null, null, "ISC", null, null)]
    [InlineData(null, null, null, null, null, null)]
    public void Declared_IsOnlyWhatThePackageSays(
        string? reported, LicenseCurationStatus? curation, string? detected, string? package, string? packageSource, string? expected) =>
        Assert.Equal(expected, SbomSource.DeclaredLicense(reported, curation, detected, package, packageSource));

    [Theory]
    [InlineData(AssessmentStatus.Complete, "full", false, "complete")]
    [InlineData(AssessmentStatus.Complete, "full", true, "incomplete")]
    [InlineData(AssessmentStatus.Complete, "filtered", false, "incomplete")]
    [InlineData(AssessmentStatus.Complete, null, false, "noAssertion")]
    [InlineData(AssessmentStatus.Partial, "full", false, "incomplete")]
    [InlineData(null, null, false, "noAssertion")]
    public void Completeness_FollowsTheAssessment(AssessmentStatus? status, string? view, bool leftOut, string expected)
    {
        var source = Source(EveryKind) with { PackagesLeftOut = leftOut };
        source.Project.BaselineAssessmentStatus = status;
        source.Project.BaselineReportView = view;
        var graph = Graph(source);

        Assert.All(Relationships(graph, Named(graph, "Shop"), "dependsOn"), r => Assert.Equal(expected, Text(r, "completeness")));
        Assert.All(Relationships(graph, Named(graph, "listed"), "dependsOn"), r =>
        {
            Assert.Equal("noAssertion", Text(r, "completeness"));
            Assert.Equal([Individuals + "Core/NoAssertionElement"], Texts(r, "to"));
        });
    }

    [Fact]
    public void DirectDependencies_AreGroupedByScope_AndIndirectOnesAreOnlyListed()
    {
        var graph = Graph(Source(EveryKind));
        var byScope = Relationships(graph, Named(graph, "Shop"), "dependsOn")
            .ToDictionary(r => r.TryGetProperty("scope", out var s) ? s.GetString()! : "", r => Texts(r, "to"));

        Assert.Equal([Text(Named(graph, "listed"), "spdxId"), Text(Named(graph, "unlisted"), "spdxId")], byScope["runtime"]);
        Assert.Equal([Text(Named(graph, "free-text"), "spdxId")], byScope["development"]);
        Assert.Equal([Text(Named(graph, "own-terms"), "spdxId")], byScope["test"]);
        Assert.Equal([Text(Named(graph, "@scope/expression"), "spdxId")], byScope[""]);
        Assert.Contains("Indirect", Text(Named(graph, "unknown"), "comment"), StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutDirectDependencies_NoneIsSaid_OnlyWhenThatIsKnown()
    {
        string Target(SbomSource source)
        {
            var graph = Graph(source);
            var r = Assert.Single(Relationships(graph, Named(graph, "Shop"), "dependsOn"));
            return $"{Assert.Single(Texts(r, "to"))[(Individuals + "Core/").Length..]} {Text(r, "completeness")}";
        }

        Assert.Equal("NoneElement complete", Target(Source()));
        Assert.Equal("NoAssertionElement incomplete", Target(Source() with { PackagesLeftOut = true }));
        Assert.Equal("NoAssertionElement noAssertion", Target(Source(Package("indirect", transitive: true))));
    }

    [Fact]
    public void Creator_IsTheCompany_ByEmailThenWebsite_ElseThePortal()
    {
        var graph = Graph(Source());
        var company = Single(graph, "Organization");
        var identifier = Assert.Single(company.GetProperty("externalIdentifier").EnumerateArray());
        Assert.Equal(("email", "security@example.com"), (Text(identifier, "externalIdentifierType"), Text(identifier, "identifier")));
        Assert.Equal([Text(company, "spdxId")], Texts(graph[0], "createdBy"));
        Assert.Equal([Text(company, "spdxId")], Texts(Named(graph, "Shop"), "originatedBy"));
        Assert.Equal("2026-12-27T08:29:07Z", Text(graph[0], "created"));

        company = Single(Graph(Source() with { Company = new CompanyProfile { Name = "Example", Website = "https://example.com" } }), "Organization");
        identifier = Assert.Single(company.GetProperty("externalIdentifier").EnumerateArray());
        Assert.Equal(("urlScheme", "https://example.com"), (Text(identifier, "externalIdentifierType"), Text(identifier, "identifier")));

        graph = Graph(Source() with { Company = null });
        Assert.Equal([Text(Single(graph, "SoftwareAgent"), "spdxId")], Texts(graph[0], "createdBy"));
        Assert.False(Named(graph, "Shop").TryGetProperty("originatedBy", out _));
    }

    [Fact]
    public void Project_HasCommitAndRepository_ButNoPersonalData()
    {
        var source = Source();
        var project = Named(Graph(source), "Shop");
        Assert.Equal("0123abc", Text(project, "software_packageVersion"));
        Assert.Equal(["https://dev.azure.com/org/shop/_git/shop"], Texts(Assert.Single(project.GetProperty("externalRef").EnumerateArray()), "locator"));
        Assert.DoesNotContain("jane.doe", Json(source), StringComparison.Ordinal);

        source.Project.RepositoryUrl = "git@example.com:org/shop";
        var imported = Graph(source with { BaselineScan = new Scan { Source = ScanSource.SbomImport, CommitSha = "sbom-0123456789ab" } });
        Assert.Equal("main", Text(Named(imported, "Shop"), "software_packageVersion"));
        Assert.False(Named(imported, "Shop").TryGetProperty("externalRef", out _));
        Assert.False(Single(imported, "software_Sbom").TryGetProperty("software_sbomType", out _));
    }

    [Theory]
    [InlineData("spdx", ReportFormats.Spdx)]
    [InlineData("spdx-json", ReportFormats.Spdx)]
    [InlineData("spdx3", ReportFormats.Spdx3)]
    [InlineData("SPDX3-json", ReportFormats.Spdx3)]
    public void FormatNames_KeepTheirMeaning(string name, string expected) => Assert.Equal(expected, ReportFormats.Normalize(name));
}
