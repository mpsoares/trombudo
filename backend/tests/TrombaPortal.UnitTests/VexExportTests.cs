using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Vex;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, sections 3.2 and 3.3. The CLI reads a copy of the same <c>vex-mapping.json</c>.</summary>
public sealed class VexExportTests
{
    private const string Serial = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
    private static readonly DateTimeOffset Now = new(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static readonly EvaluationOptions Options = CycloneDxSchemas();
    private static readonly JsonSchema CycloneDx = Read("cyclonedx", "bom-1.6.schema.json");
    private static readonly JsonSchema OpenVex = Read("vex", "openvex-0.2.0.schema.json");

    private static string Fixture(params string[] path) => File.ReadAllText(Path.Combine([AppContext.BaseDirectory, "Fixtures", .. path]));
    private static JsonSchema Read(string folder, string name) => JsonSchema.FromText(Fixture(folder, name));

    private static EvaluationOptions CycloneDxSchemas()
    {
        var options = new EvaluationOptions();
        options.SchemaRegistry.Register(Read("cyclonedx", "spdx.schema.json"));
        options.SchemaRegistry.Register(Read("cyclonedx", "jsf-0.82.schema.json"));
        return options;
    }

    private static JsonNode Valid(JsonSchema schema, string json)
    {
        var node = JsonNode.Parse(json)!;
        Assert.True(schema.Evaluate(node, Options).IsValid, json);
        return node;
    }

    private static Suppression Approval(SuppressionReasonType reason, string justification = "Checked by hand") => new()
    {
        ReasonType = reason, Justification = justification, ExpiresAt = Now.AddDays(30),
        RequestedBy = "jane.doe@example.com", ReviewedBy = "john.roe@example.com", ReviewComment = "internal remark"
    };

    private static VexDocument Document(string? serial, string? gaps, params (VexVerdict Verdict, string Detail)[] results) =>
        new("Shop", "0123abc", "Example GmbH", Now, gaps, [.. results.Select((r, i) => new VexStatement(
            VexProduct.ForProject("shop", "0123abc", serial), $"CVE-2026-{i}", ["GHSA-aaaa-bbbb-cccc"], "pkg:npm/%40scope/a@1.0.0", FindingSeverity.High, 7.5m, null, r.Verdict, r.Detail))]);

    public static TheoryData<string> Cases()
    {
        var names = new TheoryData<string>();
        foreach (var row in JsonNode.Parse(Fixture("vex", "vex-mapping.json"))!.AsArray()) names.Add((string)row!["name"]!);
        return names;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void EveryRowOfTheMapping_IsTheSameInBothFormats_AndValid(string name)
    {
        var row = JsonNode.Parse(Fixture("vex", "vex-mapping.json"))!.AsArray().Single(r => (string)r!["name"]! == name)!;
        var approval = (string?)row["suppression"] switch
        {
            null => null,
            "false-positive" => Approval(SuppressionReasonType.FalsePositive),
            "not-affected" => Approval(SuppressionReasonType.NotExploitable),
            "mitigated" => Approval(SuppressionReasonType.Mitigated),
            _ => Approval(SuppressionReasonType.Temporary)
        };
        ReachabilityStatus? reachability = (string?)row["reachability"] is { } text ? Enum.Parse<ReachabilityStatus>(text.Replace("-", ""), ignoreCase: true) : null;
        var document = Document(Serial, null, VexMapper.Analyze(approval, reachability, null, (bool)row["kev"]!, kevChecked: true));

        var analysis = Valid(CycloneDx, document.ToCycloneDx())["vulnerabilities"]![0]!["analysis"]!;
        Assert.Equal((string?)row["state"], (string?)analysis["state"]);
        Assert.Equal((string?)row["cdxJustification"], (string?)analysis["justification"]);
        Assert.Equal(row["response"]?.ToJsonString(), analysis["response"]?.ToJsonString());

        var statement = Valid(OpenVex, document.ToOpenVex())["statements"]![0]!;
        Assert.Equal((string?)row["status"], (string?)statement["status"]);
        Assert.Equal((string?)row["openVexJustification"], (string?)statement["justification"]);
    }

    [Fact]
    public void AnUnreachableFinding_ThatWasNotComparedWithKev_IsNotCalledSafe()
    {
        Assert.Equal("in_triage", VexMapper.Analyze(null, ReachabilityStatus.Unreachable, null, isKev: false, kevChecked: false).Verdict.State);
        Assert.Equal("not_affected", VexMapper.Analyze(null, ReachabilityStatus.Unreachable, null, isKev: false, kevChecked: true).Verdict.State);
    }

    [Fact]
    public void NamesAddressesAndRemarks_StayInside()
    {
        var approval = Approval(SuppressionReasonType.Mitigated, "Blocked by the proxy, see https://wiki.example.com/x?y=1 or ask jane.doe@example.com.");
        var document = Document(null, null, VexMapper.Analyze(approval, null, null, false, true));
        foreach (var json in new[] { document.ToCycloneDx(), document.ToOpenVex() })
        {
            Assert.Contains("Suppressed (mitigated) until 2027-02-01: Blocked by the proxy, see [removed] or ask [removed]", json, StringComparison.Ordinal);
            foreach (var secret in new[] { "wiki.example", "jane", "john", "internal remark" }) Assert.DoesNotContain(secret, json, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("See wiki.corp.example/display/SEC-12 for it", "See [removed] for it")]
    [InlineData(@"Report on \\files01\security\report.docx now", "Report on [removed] now")]
    [InlineData("Behind 10.1.2.3 and 203.0.113.7:8443/admin only", "Behind [removed] and [removed] only")]
    [InlineData("Ask admin@intranet, or x_https://a.corp/b", "Ask [removed], or x_[removed]")]
    [InlineData("Ask <jane@example.com>", "Ask <[removed]>")]
    [InlineData("Ask a/jane@corp.example, bob@3m.com or eva@bücher.example.", "Ask a/[removed], [removed] or [removed].")]
    [InlineData("Runs on db01.corp and vault.prod.internal:8200 only", "Runs on [removed] and [removed] only")]
    [InlineData("src/index.js:12 calls lodash@4.17.21 and @scope/pkg.name/lib", "src/index.js:12 calls lodash@4.17.21 and @scope/pkg.name/lib")]
    [InlineData("Shop.Api.Program.Main -> Newtonsoft.Json 13.0.1.2, or 10.1.2", "Shop.Api.Program.Main -> Newtonsoft.Json 13.0.1.2, or 10.1.2")]
    public void InternalPlaces_AreRemoved_AndCodeStays(string text, string expected) => Assert.Equal(expected, VexMapper.ForOutside(text));

    [Theory]
    [InlineData(Serial, "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#project:shop", "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#pkg:npm/%40scope/a@1.0.0")]
    [InlineData(null, "pkg:generic/shop@0123abc", "pkg:npm/%40scope/a@1.0.0")]
    public void AStatement_NamesThePackageInTheSbom(string? serial, string product, string component)
    {
        var document = Document(serial, null, VexMapper.Analyze(null, null, null, false, true));
        Assert.Equal(component, (string?)Valid(CycloneDx, document.ToCycloneDx())["vulnerabilities"]![0]!["affects"]![0]!["ref"]);
        var statement = Valid(OpenVex, document.ToOpenVex())["statements"]![0]!;
        Assert.Equal(product, (string?)statement["products"]![0]!["@id"]);
        Assert.Equal("pkg:npm/%40scope/a@1.0.0", (string?)statement["products"]![0]!["subcomponents"]![0]!["@id"]);
    }

    [Fact]
    public void ADocument_SaysWhatIsMissing_AndKeepsItsIdForTheSameContent()
    {
        var document = Document(null, "the last scan did not cover everything", VexMapper.Fixed);
        var openVex = Valid(OpenVex, document.ToOpenVex());
        Assert.Equal("Tromba Portal (incomplete: the last scan did not cover everything)", (string?)openVex["tooling"]);
        Assert.Equal("fixed", (string?)openVex["statements"]![0]!["status"]);
        Assert.Equal((string?)openVex["@id"], (string?)JsonNode.Parse(document.ToOpenVex())!["@id"]);
        var property = Valid(CycloneDx, document.ToCycloneDx())["metadata"]!["properties"]![0]!;
        Assert.Equal(("tromba:vex-incomplete", "the last scan did not cover everything"), ((string?)property["name"], (string?)property["value"]));
    }

    [Theory]
    [InlineData(Serial, Serial)]
    [InlineData(" URN:UUID:3E671687-395B-41F5-A30F-A58921A69B79 ", Serial)]
    [InlineData("3e671687-395b-41f5-a30f-a58921a69b79", null)]
    [InlineData("urn:uuid:x/1#y", null)]
    [InlineData(null, null)]
    public void OnlyASerialNumberOfCycloneDx_IsRead(string? text, string? expected) => Assert.Equal(expected, VexProduct.ReadSerialNumber(text));
}
