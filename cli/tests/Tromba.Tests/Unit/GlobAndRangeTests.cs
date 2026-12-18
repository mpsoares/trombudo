using Tromba.Advisory;
using Tromba.Text;

namespace Tromba.Tests.Unit;

public class GlobAndRangeTests
{
    [Theory]
    [InlineData("legacy", "legacy/app.csproj", true)]
    [InlineData("legacy", "src/legacy/app.csproj", false)]
    [InlineData("**/legacy", "src/legacy/app.csproj", true)]
    [InlineData("src\\*\\obj", "src/Api/obj/x.json", true)]
    [InlineData("**/*.Tests.csproj", "tests/Api.Tests/Api.Tests.csproj", true)]
    [InlineData("./web/**", "web/packages/ui/package.json", true)]
    [InlineData("web/*/package.json", "web/packages/ui/package.json", false)]
    [InlineData("w?b", "web/package.json", true)]
    public void Exclude_path_matches_file_or_ancestor_with_normalized_separators(string pattern, string path, bool expected) =>
        Assert.Equal(expected, Glob.MatchPathOrAncestor([pattern], path) is not null);

    [Theory]
    [InlineData("Microsoft.*", "microsoft.extensions.logging", true, true)]
    [InlineData("Microsoft.*", "microsoft.extensions.logging", false, false)]
    [InlineData("@types/*", "@types/node", false, true)]
    [InlineData("lodash", "lodash.merge", false, false)]
    public void Package_patterns_respect_ecosystem_case_rules(string pattern, string name, bool caseInsensitive, bool expected) =>
        Assert.Equal(expected, Glob.MatchPackage(pattern, name, caseInsensitive));

    private static RawRange Range(params (string? i, string? f, string? l)[] events) =>
        new("ECOSYSTEM", events.Select(e => new RawRangeEvent(e.i, e.f, e.l, null)).ToList());

    [Theory]
    [InlineData("1.5.0", false)]
    [InlineData("0.1.0", true)]
    [InlineData("1.2.0", false)]
    [InlineData("2.0.0", true)]
    [InlineData("2.0.5", true)]
    [InlineData("2.1.0", false)]
    [InlineData("not-a-version", false)]
    public void Osv_events_are_evaluated_sequentially(string version, bool expected)
    {
        var r = Range(("0", null, null), (null, "1.2.0", null), ("2.0.0", null, null), (null, "2.1.0", null));
        Assert.Equal(expected, OsvRanges.Contains(r, version));
    }

    [Theory]
    [InlineData("3.0.0", true)]
    [InlineData("3.0.0-beta", true)]
    [InlineData("3.0.1", false)]
    [InlineData("2.9.9", false)]
    public void Last_affected_is_inclusive(string version, bool expected) =>
        Assert.Equal(expected, OsvRanges.Contains(Range(("3.0.0-alpha", null, null), (null, null, "3.0.0")), version));
}
