using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Tests.Integration;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, sections 3.1 and 3.2. The schemas are the official ones, unchanged.</summary>
public sealed class SbomVexTests
{
    private static readonly string Src = "local:" + Path.Combine(TestSupport.FixturesDir, "advisories");
    private static readonly EvaluationOptions Options = WithReferencedSchemas(OutputFormat.Flag);
    private static readonly JsonSchema CycloneDx = Schema("bom-1.6.schema.json");
    private static readonly JsonSchema Spdx = Schema("spdx-schema-2.3.json");
    private static readonly JsonSchema Spdx3 = Schema("spdx-json-schema-3.0.1.json");
    private static readonly JsonSchema OpenVex = Schema("openvex-0.2.0.schema.json");

    private static string Fixture(params string[] path) => File.ReadAllText(Path.Combine([TestSupport.FixturesDir, .. path]));
    private static JsonSchema Schema(string name) => JsonSchema.FromText(Fixture("sbom-schemas", name));

    private static EvaluationOptions WithReferencedSchemas(OutputFormat format)
    {
        var options = new EvaluationOptions { OutputFormat = format };
        options.SchemaRegistry.Register(Schema("spdx.schema.json"));
        options.SchemaRegistry.Register(Schema("jsf-0.82.schema.json"));
        return options;
    }

    private static JsonElement Valid(JsonSchema schema, string json)
    {
        var node = JsonNode.Parse(json);
        if (!schema.Evaluate(node, Options).IsValid)
        {
            // Collecting the errors is slow for SPDX 3, so it is done only for a document that failed.
            var errors = schema.Evaluate(node, WithReferencedSchemas(OutputFormat.List));
            Assert.Fail(string.Join('\n', errors.Details.Where(d => d.HasErrors)
                .Select(d => $"{d.InstanceLocation}: {string.Join("; ", d.Errors!.Values)}").Take(10)));
        }

        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    /// <summary>Checking one SPDX 3 element takes about a second, so elements with the same properties are checked once.</summary>
    private static JsonElement ValidSpdx3(string json)
    {
        var doc = JsonNode.Parse(json)!.AsObject();
        doc["@graph"] = new JsonArray([.. doc["@graph"]!.AsArray()
            .DistinctBy(e => string.Join(',', e!.AsObject().Select(p => p.Key)) + e["type"] + e["relationshipType"])
            .Select(e => e!.DeepClone())]);
        Valid(Spdx3, doc.ToJsonString());
        return JsonDocument.Parse(json).RootElement;
    }

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static async Task<ScanOutcome> Scan(Action<ScanOptions>? change = null)
    {
        var options = new ScanOptions { Target = CleanRepo(), Sources = [Src] };
        change?.Invoke(options);
        var outcome = await ScanPipeline.ExecuteAsync(options, new ScanDependencies { Clock = () => new DateTimeOffset(2027, 1, 2, 3, 4, 5, TimeSpan.Zero) }, _ => { }, TestContext.Current.CancellationToken);
        Assert.Null(outcome.FatalError);
        return outcome;
    }

    private static string? Text(JsonElement e, string name) => e.TryGetProperty(name, out var v) ? v.GetString() : null;
    private static List<JsonElement> List(JsonElement e, string name) => [.. e.GetProperty(name).EnumerateArray()];

    private static void KevWasChecked(AssessmentReport report) =>
        report.Metadata.EffectiveOptions = new EffectiveOptions { Ecosystem = "all", Format = "openvex", FailOn = "none", Enrichments = ["kev"] };

    public static TheoryData<string> Vectors()
    {
        using var doc = JsonDocument.Parse(Fixture("vex-mapping.json"));
        return [.. doc.RootElement.EnumerateArray().Select(v => v.GetRawText())];
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public async Task Every_row_of_the_mapping_table_gives_its_state_in_both_formats(string vector)
    {
        var v = JsonElement.Parse(vector);
        var outcome = await Scan();
        var report = outcome.Report;
        KevWasChecked(report);
        var finding = report.Findings[0];
        finding.Reachability = Text(v, "reachability") is { } status ? new ReachabilityInfo { Status = status } : null;
        finding.ThreatIntel = new ThreatIntel { KnownExploited = v.GetProperty("kev").GetBoolean() };
        report.Findings = [];
        if (Text(v, "suppression") is { } kind)
        {
            report.SuppressedFindings = [new SuppressedFinding { Finding = finding, RuleId = "r", Kind = kind, Reason = "checked by hand", Author = "sec", Expires = "2027-06-01" }];
        }
        else
        {
            report.Findings = [finding];
        }

        var entry = Assert.Single(List(Valid(CycloneDx, CycloneDxVexRenderer.Render(report, outcome.Occurrences, null)), "vulnerabilities"));
        var analysis = entry.GetProperty("analysis");
        Assert.Equal(Text(v, "state"), Text(analysis, "state"));
        Assert.Equal(Text(v, "cdxJustification"), Text(analysis, "justification"));
        Assert.Equal(v.TryGetProperty("response", out var r) ? r.GetRawText() : null,
            analysis.TryGetProperty("response", out var actual) ? JsonSerializer.Serialize(actual) : null);

        var statement = Assert.Single(List(Valid(OpenVex, OpenVexRenderer.Render(report, outcome.Occurrences, null, null)), "statements"));
        Assert.Equal(Text(v, "status"), Text(statement, "status"));
        Assert.Equal(Text(v, "openVexJustification"), Text(statement, "justification"));
        Assert.Equal(Text(v, "status") == "affected", statement.TryGetProperty("action_statement", out _));
        if (Text(v, "suppression") is not null)
        {
            var detail = Text(analysis, "detail")!;
            Assert.Contains("checked by hand", detail, StringComparison.Ordinal);
            Assert.Contains("2027-06-01", detail, StringComparison.Ordinal);
            Assert.Equal(detail, Text(statement, "impact_statement") ?? Text(statement, "status_notes"));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Without_the_KEV_catalog_nothing_is_called_not_affected(bool failed)
    {
        var outcome = await Scan();
        var report = outcome.Report;
        if (failed)
        {
            KevWasChecked(report);
            report.OperationalErrors.Add(new OperationalError { Code = "KEV_ENRICH_ERROR", Scope = "kev", Message = "offline" });
        }

        report.Findings[0].Reachability = new ReachabilityInfo { Status = "unreachable" };
        report.Findings = [report.Findings[0]];
        var statement = Assert.Single(List(Valid(OpenVex, OpenVexRenderer.Render(report, outcome.Occurrences, null, null)), "statements"));
        Assert.Equal("under_investigation", Text(statement, "status"));
        Assert.Contains("KEV catalog was not checked", Text(statement, "status_notes"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 2)]
    public async Task The_KEV_catalog_is_not_taken_from_a_cache_inside_the_repository(bool inside, int downloads)
    {
        var target = CleanRepo();
        var options = new ScanOptions { Target = target, Enrichments = ["kev"], CacheDir = inside ? Path.Combine(target, "cache") : TestSupport.NewTempDir() };
        var cache = new Tromba.Cache.DiskCache(options.CacheDir, TimeSpan.FromHours(1));
        var handler = new MockHttpHandler(_ => MockHttpHandler.Json("""{"vulnerabilities":[{"cveID":"CVE-2000-0001"}]}"""));
        var scan = await Scan();
        scan.Report.Findings[0].Advisory.Aliases.Add("CVE-2000-0002");
        for (var run = 0; run < 2; run++)
        {
            var enricher = Assert.Single(ScanPipeline.BuildEnrichers(options, new ScanDependencies(), new HttpClient(handler), _ => { }, cache));
            Assert.Empty(await enricher.EnrichAsync(scan.Report.Findings, TestContext.Current.CancellationToken));
        }

        Assert.Equal(downloads, handler.Requests.Count);
    }

    [Fact]
    public async Task A_document_says_what_it_leaves_out()
    {
        var outcome = await Scan(o => o.ExcludeAdvisories.Add("GHSA-test-0001"));
        outcome.Report.AssessmentStatus = AssessmentStatuses.Partial;
        outcome.Report.Coverage.ExcludedAdvisories = ["GHSA-test-0001"];
        outcome.Report.Coverage.Unassessed = 1;
        outcome.Report.Coverage.Failed = 1;
        outcome.Report.Coverage.Excluded = 3;
        const string gaps = "the assessment is partial; 2 dependency file(s) not assessed; 3 dependency file(s) excluded; excluded advisories: GHSA-test-0001";
        Assert.EndsWith($"(incomplete: {gaps})", Text(Valid(OpenVex, OpenVexRenderer.Render(outcome.Report, outcome.Occurrences, null, null)), "tooling"), StringComparison.Ordinal);
        var property = Assert.Single(List(Valid(CycloneDx, CycloneDxVexRenderer.Render(outcome.Report, outcome.Occurrences, null)).GetProperty("metadata"), "properties"));
        Assert.Equal(gaps, Text(property, "value"));
    }

    [Theory]
    [InlineData(true, "--format", "openvex", "--reachability")]
    [InlineData(true, "--emit", "cdx-vex=x.json", "--reachability")]
    [InlineData(false, "--format", "openvex", "--reachability", "--enrich", "none")]
    [InlineData(false, "--format", "openvex")]
    [InlineData(false, "--format", "cyclonedx-json", "--reachability")]
    public void A_vex_with_reachability_loads_KEV_unless_the_user_chose_the_enrichments(bool kev, params string[] args) =>
        Assert.Equal(kev, Tromba.Cli.ArgParser.Parse(["scan", ".", .. args]).Options.Enrichments.Contains("kev"));

    [Fact]
    public async Task CycloneDx_16_is_valid_with_and_without_vulnerabilities()
    {
        var outcome = await Scan();
        var full = Valid(CycloneDx, CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences));
        Assert.NotEmpty(List(full, "vulnerabilities"));

        var json = CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences, clean: true);
        var clean = Valid(CycloneDx, json);
        Assert.Equal("1.6", Text(clean, "specVersion"));
        Assert.False(clean.TryGetProperty("vulnerabilities", out _));
        Assert.Equal(List(full, "components").Count, List(clean, "components").Count);
        Assert.Equal(json, CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences, clean: true));

        // A new advisory must not change a clean SBOM.
        outcome.Report.Findings = [];
        outcome.Report.Metadata.ReportView = outcome.Report.Metadata.ReportView! with { Total = 0, Visible = 0 };
        Assert.Equal(json, CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences, clean: true));
    }

    [Theory]
    [InlineData("zlib", "{\"license\":{\"id\":\"Zlib\",\"acknowledgement\":\"concluded\"}}")]
    [InlineData("MIT OR Apache-2.0", "{\"expression\":\"MIT OR Apache-2.0\",\"acknowledgement\":\"concluded\"}")]
    [InlineData("Acme License, v2", "{\"license\":{\"name\":\"Acme License, v2\",\"acknowledgement\":\"concluded\"}}")]
    public async Task Licenses_are_valid_in_every_sbom_format(string license, string cycloneDx)
    {
        var outcome = await Scan();
        foreach (var o in outcome.Occurrences) (o.License, o.RawLicense) = (license, null);

        var component = List(Valid(CycloneDx, CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences)), "components")[0];
        Assert.Equal(cycloneDx, JsonSerializer.Serialize(Assert.Single(List(component, "licenses"))));

        var spdx = Valid(Spdx, SpdxRenderer.Render(outcome.Report, outcome.Occurrences));
        var spdx3 = ValidSpdx3(Spdx3Renderer.Render(outcome.Report, outcome.Occurrences));
        var expected = license.StartsWith("Acme", StringComparison.Ordinal) ? "LicenseRef-Acme-License--v2" : license == "zlib" ? "Zlib" : license;
        Assert.Equal(expected, Text(List(spdx, "packages")[1], "licenseConcluded"));
        Assert.Contains(List(spdx3, "@graph"), e => Text(e, "simplelicensing_licenseExpression") == expected);
        Assert.Equal(expected.StartsWith("LicenseRef", StringComparison.Ordinal), spdx.TryGetProperty("hasExtractedLicensingInfos", out _));
    }

    [Fact]
    public async Task Spdx_formats_list_the_same_packages_and_edges_and_no_vulnerabilities()
    {
        var outcome = await Scan();
        outcome.Occurrences[0].Hashes = [new("SHA-512", new string('a', 128)), new("SHA-1", new string('b', 40))];
        var bom = Valid(CycloneDx, CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences));
        var purls = List(bom, "components").Select(c => Text(c, "purl")!).ToList();
        var edges = List(bom, "dependencies").SelectMany(d => List(d, "dependsOn").Select(t => $"{Text(d, "ref")}>{t.GetString()}")).Order(StringComparer.Ordinal).ToList();
        Assert.Contains(edges, e => !e.StartsWith("root>", StringComparison.Ordinal));
        Assert.Contains(purls, p => p.StartsWith("pkg:npm/", StringComparison.Ordinal));
        Assert.Contains(purls, p => p.StartsWith("pkg:nuget/", StringComparison.Ordinal));

        var json = SpdxRenderer.Render(outcome.Report, outcome.Occurrences);
        Assert.Equal(json, SpdxRenderer.Render(outcome.Report, outcome.Occurrences));
        var spdx = Valid(Spdx, json);
        var byId = List(spdx, "packages").ToDictionary(p => Text(p, "SPDXID")!,
            p => p.TryGetProperty("externalRefs", out var refs) ? Text(refs[0], "referenceLocator")! : "root");
        Assert.Equal(purls, byId.Values.Where(x => x != "root"));
        Assert.Equal(edges, List(spdx, "relationships").Where(x => Text(x, "relationshipType") == "DEPENDS_ON" && Text(x, "relatedSpdxElement") != "NOASSERTION")
            .Select(x => $"{byId[Text(x, "spdxElementId")!]}>{byId[Text(x, "relatedSpdxElement")!]}").Order(StringComparer.Ordinal));
        Assert.Contains(List(spdx, "packages"), p => p.TryGetProperty("checksums", out var c) && c.GetArrayLength() == 2);

        var json3 = Spdx3Renderer.Render(outcome.Report, outcome.Occurrences);
        Assert.Equal(json3, Spdx3Renderer.Render(outcome.Report, outcome.Occurrences));
        var graph = List(ValidSpdx3(json3), "@graph");
        var byId3 = graph.Where(e => Text(e, "type") == "software_Package").ToDictionary(e => Text(e, "spdxId")!, e => Text(e, "software_packageUrl") ?? "root");
        Assert.Equal(edges, graph.Where(e => Text(e, "relationshipType") == "dependsOn")
            .SelectMany(e => List(e, "to").Select(t => t.GetString()!).Where(byId3.ContainsKey).Select(t => $"{byId3[Text(e, "from")!]}>{byId3[t]}")).Order(StringComparer.Ordinal));
        Assert.Contains(graph, e => e.TryGetProperty("verifiedUsing", out var c) && c.GetArrayLength() == 2);

        foreach (var id in outcome.Report.Findings.Select(f => f.Advisory.Id))
        {
            Assert.DoesNotContain(id, json, StringComparison.Ordinal);
            Assert.DoesNotContain(id, json3, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Completeness_is_claimed_only_for_a_complete_unfiltered_assessment()
    {
        var outcome = await Scan();
        var report = outcome.Report;
        report.AssessmentStatus = AssessmentStatuses.Complete;
        report.Metadata.ReportView = new ReportView("full", 1, 1, []);
        Assert.Equal("complete", new SbomGraph(report, outcome.Occurrences).Completeness);
        report.Metadata.ReportView = new ReportView("filtered", 2, 1, []);
        Assert.Equal("noAssertion", new SbomGraph(report, outcome.Occurrences).Completeness);
        report.AssessmentStatus = AssessmentStatuses.Partial;
        Assert.Equal("incomplete", new SbomGraph(report, outcome.Occurrences).Completeness);
        Assert.Equal("incomplete", new SbomGraph((await Scan(o => o.Ecosystem = "npm")).Report, []).Completeness);
    }

    [Fact]
    public async Task One_scan_writes_a_clean_sbom_and_vex_documents_that_point_to_it()
    {
        var dir = TestSupport.NewTempDir();
        string Out(string name) => Path.Combine(dir, name);
        var r = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--enrich", "none", "--reachability", "--sbom-clean", "--severity", "critical",
            "--vex-author", "Example GmbH", "--emit", "cyclonedx-json=" + Out("sbom"), "--emit", "spdx3-json=" + Out("spdx3"), "--emit", "spdx=" + Out("spdx"),
            "--emit", "cdx-vex=" + Out("cdx"), "--emit", "openvex=" + Out("vex"), "--format", "json");
        Assert.Equal(1, r.ExitCode);

        var sbom = Valid(CycloneDx, File.ReadAllText(Out("sbom")));
        Assert.False(sbom.TryGetProperty("vulnerabilities", out _));
        Valid(Spdx, File.ReadAllText(Out("spdx")));
        ValidSpdx3(File.ReadAllText(Out("spdx3")));
        var vex = Valid(CycloneDx, File.ReadAllText(Out("cdx")));
        var openVex = Valid(OpenVex, File.ReadAllText(Out("vex")));
        Assert.False(vex.TryGetProperty("components", out _));
        Assert.Equal("Example GmbH", Text(openVex, "author"));

        var link = "urn:cdx:" + Text(sbom, "serialNumber")!["urn:uuid:".Length..] + "/1#";
        var refs = List(sbom, "components").Select(c => link + Text(c, "bom-ref")).ToHashSet();
        Assert.All(List(vex, "vulnerabilities").SelectMany(v => List(v, "affects")), a => Assert.Contains(Text(a, "ref")!, refs));
        Assert.All(List(openVex, "statements"), s => Assert.Equal(link + "root", Text(s.GetProperty("products")[0], "@id")));

        // --severity only changes what is shown. Every vulnerability still gets its statement.
        var severities = List(vex, "vulnerabilities").Select(v => Text(v.GetProperty("ratings")[0], "severity")).ToHashSet();
        Assert.True(severities.Count > 1);
    }

    [Fact]
    public async Task Without_vulnerabilities_both_documents_have_an_empty_list()
    {
        var outcome = await Scan();
        outcome.Report.Findings = [];
        Assert.Empty(List(Valid(CycloneDx, CycloneDxVexRenderer.Render(outcome.Report, outcome.Occurrences, null)), "vulnerabilities"));

        // The OpenVEX schema asks for at least one statement. An empty list is the only true thing to say, and no other rule is broken.
        var json = OpenVexRenderer.Render(outcome.Report, outcome.Occurrences, null, null);
        var errors = OpenVex.Evaluate(JsonNode.Parse(json), WithReferencedSchemas(OutputFormat.List)).Details.Where(d => d.HasErrors).SelectMany(d => d.Errors!.Keys);
        Assert.Equal(["minItems"], errors);
    }

    [Theory]
    [InlineData("--sbom-clean")]
    [InlineData("--vex-author", "x")]
    [InlineData("--format", "cdx-vex", "--vex-sbom-serial", "3e671687-395b-41f5-a30f-a58921a69b79")]
    [InlineData("--format", "openvex", "--split-by", "service", "--output-dir", "x")]
    [InlineData("--format", "spdx3", "--split-by", "service", "--output-dir", "x")]
    public async Task Options_that_have_no_effect_are_usage_errors(params string[] args) =>
        Assert.Equal(2, (await TestSupport.RunCli(["scan", ".", "--no-tui", .. args])).ExitCode);

    [Fact]
    public async Task A_given_serial_number_is_used_for_the_link()
    {
        var r = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--enrich", "none", "--format", "cdx-vex",
            "--vex-sbom-serial", "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79");
        var vex = Valid(CycloneDx, r.Stdout);
        Assert.All(List(vex, "vulnerabilities").SelectMany(v => List(v, "affects")),
            a => Assert.StartsWith("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#pkg:", Text(a, "ref"), StringComparison.Ordinal));
    }
}
