using Tromba.Config;

namespace Tromba.Tests.Unit;

public sealed class YamlTests
{
    [Fact]
    public void Parses_block_maps_sequences_flow_and_quoted_scalars()
    {
        var root = (YamlMapping)YamlParser.Parse("""
            # header
            ecosystem: nuget   # trailing
            sources:
              - osv
              - "local:./adv # not a comment"
            enrich: [kev, 'epss']
            filters:
              min_severity: high
              prod_only: true
            suppressions:
            - id: GHSA-1
              reason: "tab\tand \"quote\""
            empty:
            """)!;

        Assert.Equal("nuget", ((YamlScalar)root["ecosystem"]!).Value);
        var sources = (YamlSequence)root["sources"]!;
        Assert.Equal(["osv", "local:./adv # not a comment"], sources.Items.Cast<YamlScalar>().Select(s => s.Value));
        var enrich = (YamlSequence)root["enrich"]!;
        Assert.True(enrich.Flow);
        Assert.Equal(["kev", "epss"], enrich.Items.Cast<YamlScalar>().Select(s => s.Value));
        Assert.Equal("true", ((YamlScalar)((YamlMapping)root["filters"]!)["prod_only"]!).Value);
        var sup = (YamlMapping)((YamlSequence)root["suppressions"]!).Items[0];
        Assert.Equal("tab\tand \"quote\"", ((YamlScalar)sup["reason"]!).Value);
        Assert.Null(((YamlScalar)root["empty"]!).Value);
    }

    [Theory]
    [InlineData("a: 1\na: 2", "duplicate key")]
    [InlineData("a:\n\t- x", "tab")]
    [InlineData("a: &x 1", "anchor")]
    [InlineData("a: *x", "alias")]
    [InlineData("a: !!str 1", "tag")]
    [InlineData("a: |\n  text", "block scalar")]
    [InlineData("a: 1\n---\nb: 2", "document")]
    [InlineData("a: \"unterminated", "quote")]
    public void Rejects_unsupported_or_malformed_yaml_with_line_numbers(string text, string expected)
    {
        var ex = Assert.Throws<YamlException>(() => YamlParser.Parse(text));
        Assert.Contains(expected, ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(ex.Line >= 1);
    }

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("true", "\"true\"")]
    [InlineData("12", "\"12\"")]
    [InlineData("a: b", "\"a: b\"")]
    [InlineData("x # y", "\"x # y\"")]
    [InlineData("", "\"\"")]
    public void FormatScalar_quotes_only_when_ambiguous(string value, string expected) =>
        Assert.Equal(expected, YamlParser.FormatScalar(value));

    private const string Commented = """
        # tromba config
        ecosystem: all  # keep me

        filters:
          # severity floor
          min_severity: low
        policy:
          fail_on: high # gate
        """;

    private const string Rules = """
        # tromba config
        suppressions:
          - id: GHSA-old
            reason: legacy
            expires: 2030-01-01
        """;

    [Fact]
    public void Editor_set_replaces_values_and_preserves_comments_and_layout()
    {
        var text = YamlEditor.FromText(Commented)
            .Set(["policy", "fail_on"], "critical")
            .Set(["filters", "prod_only"], true)
            .Set(["licenses", "fail_on"], new[] { "strong-copyleft", "unknown" })
            .Set(["timeout"], 45)
            .ToString();

        Assert.Contains("# tromba config", text, StringComparison.Ordinal);
        Assert.Contains("ecosystem: all  # keep me", text, StringComparison.Ordinal);
        Assert.Contains("  # severity floor", text, StringComparison.Ordinal);
        Assert.Contains("fail_on: critical # gate", text, StringComparison.Ordinal);
        var cfg = RepoConfig.Parse(text);
        cfg.Validate();
        Assert.Equal("critical", cfg.Policy.FailOn);
        Assert.True(cfg.Filters.ProdOnly);
        Assert.Equal("low", cfg.Filters.MinSeverity);
        Assert.Equal(["strong-copyleft", "unknown"], cfg.Licenses.FailOn);
        Assert.Equal(45, cfg.Timeout);
    }

    [Fact]
    public void Editor_appends_suppression_after_existing_rules()
    {
        var text = YamlEditor.FromText(Rules)
            .AppendSuppression(new SuppressionRule { Id = "GHSA-new", Package = "npm:lodash", Reason = "no fix: tracked", Author = "sec", Expires = "2031-02-03" })
            .ToString();

        Assert.Contains("# tromba config", text, StringComparison.Ordinal);
        var cfg = RepoConfig.ParseSuppressions(text);
        Assert.Equal(["GHSA-old", "GHSA-new"], cfg.Suppressions.Select(s => s.Id));
        var added = cfg.Suppressions[1];
        Assert.Equal("npm:lodash", added.Package);
        Assert.Equal("no fix: tracked", added.Reason);
        Assert.Equal("2031-02-03", added.Expires);
    }

    [Fact]
    public void Editor_creates_suppressions_section_and_saves_atomically_after_validation()
    {
        var dir = TestSupport.NewTempDir();
        var path = TestSupport.ProjectFile(dir, "suppressions.yaml");
        var ed = YamlEditor.LoadCompanion(path, "suppressions");
        ed.AppendSuppression(new SuppressionRule { Id = "CVE-2024-1", Reason = "r", Expires = "2030-01-01" });
        var cfg = ed.SaveSuppressions(path);
        Assert.Single(cfg.Suppressions);
        Assert.Single(RepoConfig.Locate(dir, null).Load().Suppressions);

        // An invalid edit is refused and the file on disk is untouched.
        var before = File.ReadAllText(path);
        Assert.ThrowsAny<Exception>(() => YamlEditor.LoadCompanion(path, "suppressions").Set(["policy", "fail_on"], "bogus").SaveSuppressions(path));
        Assert.Equal(before, File.ReadAllText(path));
    }
}
