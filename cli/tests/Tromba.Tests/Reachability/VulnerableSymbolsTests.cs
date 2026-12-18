using System.Text.Json;
using Tromba.Reachability;

namespace Tromba.Tests.Reachability;

public sealed class VulnerableSymbolsTests
{
    private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

    [Fact]
    public void Osv_shapes_are_all_accepted_and_normalized()
    {
        var es = J("""{"affected_functions":["b.F"," a.G "],"imports":[{"path":"pkg/sub","symbols":["S1"]},{"path":"pkg/only-path"}]}""");
        var db = J("""{"vulnerable_functions":["a.G","",123]}""");
        Assert.Equal(["S1", "a.G", "b.F", "pkg/only-path"], VulnerableSymbols.FromOsvAffected(es, db));
        Assert.Empty(VulnerableSymbols.FromOsvAffected(default, J("{}")));
    }

    [Theory]
    [InlineData("Newtonsoft.Json.JsonConvert::DeserializeObject(System.String)", "Newtonsoft.Json.JsonConvert.DeserializeObject")]
    [InlineData("System.Collections.Generic.List`1.Add", "System.Collections.Generic.List.Add")]
    [InlineData("Ns.Outer+Inner#M<T>", "Ns.Outer.Inner.M")]
    [InlineData("Ns.Outer/Inner.Prop", "Ns.Outer.Inner.Prop")]
    public void DotNet_canonical_form(string raw, string expected) => Assert.Equal(expected, VulnerableSymbols.CanonicalDotNet(raw));

    [Theory]
    [InlineData("Ns.Type.Method", "Ns.Type.Method", true)]
    [InlineData("Ns.Type.Method", "Type.Method", true)]
    [InlineData("Ns.Type.Method", "Method", true)]
    [InlineData("Ns.Type.Method", "pe.Method", false)]
    [InlineData("Ns.Type.Method", "Ns.Type", true)]
    [InlineData("Ns.Type.get_Value", "Ns.Type.Value", true)]
    [InlineData("Ns.Type..ctor", "Ns.Type", true)]
    [InlineData("Ns.Type.Method", "Ns.Other", false)]
    [InlineData("Ns.TypeX.Method", "Ns.Type", false)]
    public void DotNet_matching(string member, string symbol, bool expected) => Assert.Equal(expected, VulnerableSymbols.MatchesDotNet(member, symbol));

    [Theory]
    [InlineData("lodash.template", "lodash", null, "template")]
    [InlineData("_.merge", "lodash", null, "merge")]
    [InlineData("template", "lodash", null, "template")]
    [InlineData("lodash/template", "lodash", "template", null)]
    [InlineData("lodash/template.js:compile", "lodash", "template", "compile")]
    [InlineData("module.exports.parse", "qs", null, "parse")]
    [InlineData("Router.prototype.handle", "express", null, "Router")]
    [InlineData("@scope/pkg.fn()", "@scope/pkg", null, "fn")]
    public void Npm_canonical_form(string raw, string pkg, string? sub, string? member) =>
        Assert.Equal((sub, member), VulnerableSymbols.CanonicalNpm(raw, pkg));

    [Fact]
    public void User_symbol_file_accepts_both_shapes()
    {
        var path = Path.Combine(TestSupport.NewTempDir(), "s.json");
        File.WriteAllText(path, """{"GHSA-1": ["A.B.C", "A.B.C"], "CVE-2": {"package": "lodash", "symbols": ["template"]}}""");
        var entries = VulnerableSymbols.LoadUserFile(path);
        Assert.Equal(2, entries.Count);
        Assert.Equal(new UserSymbolEntry("GHSA-1", null, ["A.B.C"]).Symbols, entries[0].Symbols);
        Assert.Equal("lodash", entries[1].Package);
    }

    [Theory]
    [InlineData("[]", "expected a JSON object")]
    [InlineData("{\"X\": 1}", "must be an array")]
    [InlineData("{\"X\": {\"symbols\": \"a\"}}", "symbols must be an array")]
    [InlineData("{\"X\": [1]}", "symbols must be strings")]
    [InlineData("{\"X\": {\"package\": 1, \"symbols\": []}}", "package must be a string")]
    [InlineData("{", "malformed")]
    public void User_symbol_file_errors(string content, string expected)
    {
        var path = Path.Combine(TestSupport.NewTempDir(), "s.json");
        File.WriteAllText(path, content);
        var ex = Assert.Throws<ReachabilitySymbolsException>(() => VulnerableSymbols.LoadUserFile(path));
        Assert.Contains(expected, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_user_symbol_file_is_an_error() =>
        Assert.Throws<ReachabilitySymbolsException>(() => VulnerableSymbols.LoadUserFile(Path.Combine(TestSupport.NewTempDir(), "missing.json")));

    [Fact]
    public void Built_in_map_loads_and_every_entry_carries_provenance()
    {
        var (version, entries) = VulnerableSymbols.BuiltInDotNet;
        Assert.Matches(@"^\d{4}\.\d{2}\.\d{2}$", version);
        Assert.True(entries.Count >= 40);
        Assert.All(entries, e =>
        {
            Assert.StartsWith("GHSA-", e.AdvisoryId, StringComparison.Ordinal);
            Assert.NotEmpty(e.Symbols);
        });

        using var raw = JsonDocument.Parse(typeof(VulnerableSymbols).Assembly.GetManifestResourceStream("Tromba.Reachability.dotnet-vulnerable-symbols.json")!);
        foreach (var p in raw.RootElement.EnumerateObject().Where(p => !p.Name.StartsWith('$')))
        {
            Assert.Equal("https://github.com/advisories/" + p.Name, p.Value.GetProperty("source").GetString());
            Assert.False(string.IsNullOrWhiteSpace(p.Value.GetProperty("basis").GetString()), p.Name);
        }
    }
}
