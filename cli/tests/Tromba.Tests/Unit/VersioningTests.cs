using Tromba.Versioning;

namespace Tromba.Tests.Unit;

public class VersioningTests
{
    // SemVer 2.0.0 §11 precedence example, in ascending order.
    private static readonly string[] SemVerOrder =
    [
        "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
        "1.0.1", "1.1.0", "1.9.0", "1.10.0", "2.0.0",
    ];

    [Fact]
    public void SemVer_spec_precedence_vectors_are_strictly_ascending()
    {
        for (var i = 0; i < SemVerOrder.Length; i++)
        {
            for (var j = 0; j < SemVerOrder.Length; j++)
            {
                Assert.Equal(Math.Sign(i.CompareTo(j)), SemVer.Compare(SemVerOrder[i], SemVerOrder[j]));
            }
        }
    }

    [Theory]
    [InlineData("1.2.3", "1.2.3+build.5", 0)]
    [InlineData("1.2.3.4", "1.2.3", 1)]
    [InlineData("1.2.3.0", "1.2.3", 0)]
    [InlineData("1.2.3.10", "1.2.3.9", 1)]
    [InlineData("v2.0.0", "2.0.0", 0)]
    [InlineData("0", "0.0.1", -1)]
    [InlineData("1.0.0-01", "1.0.0-1", 0)]
    public void Compare_handles_nuget_four_part_build_metadata_and_prefixes(string a, string b, int expected) =>
        Assert.Equal(expected, SemVer.Compare(a, b));

    [Theory]
    [InlineData("")]
    [InlineData("1.2.3.4.5")]
    [InlineData("1.x.0")]
    [InlineData("-1.0.0")]
    [InlineData("99999999999.0.0")]
    public void Parse_rejects_invalid(string v) => Assert.False(SemVer.Parse(v).Valid);

    [Fact]
    public void Compare_falls_back_to_ordinal_for_unparseable() => Assert.True(SemVer.Compare("abc", "abd") < 0);

    [Theory]
    [InlineData("1.2.3.0", "1.2.3")]
    [InlineData("1.2.3.0-beta.1", "1.2.3-beta.1")]
    [InlineData("1.2.3.4", "1.2.3.4")]
    [InlineData("1.2.3+sha.abc", "1.2.3")]
    [InlineData("1.2.3.0+build", "1.2.3")]
    [InlineData("2.0.0-rc.1+meta", "2.0.0-rc.1")]
    [InlineData("1.0.0", "1.0.0")]
    [InlineData("1.0", "1.0")]
    [InlineData("1.2.x.0", "1.2.x.0")]
    [InlineData("  4.5.0 ", "4.5.0")]
    [InlineData("", "")]
    public void NuGet_normalization(string raw, string expected) => Assert.Equal(expected, NuGetVersion.Normalize(raw));

    [Theory]
    [InlineData("1.2.3", "1.2.4", "patch")]
    [InlineData("1.2.3", "1.3.0", "minor")]
    [InlineData("1.2.3", "2.0.0", "major")]
    [InlineData("1.2.3", "1.2.3", null)]
    [InlineData("1.2.3", "1.2.2", null)]
    [InlineData("1.2.3", null, null)]
    [InlineData("1.2.3-beta", "1.2.3", "patch")]
    public void Upgrade_classification(string installed, string? target, string? expected) => Assert.Equal(expected, SemVer.ClassifyUpgrade(installed, target));

    [Theory]
    [InlineData("1.2.0", new[] { "1.2.5", "1.3.0", "2.0.0" }, "1.2.5")]
    [InlineData("1.2.0", new[] { "0.9.0", "2.0.0", "3.0.0" }, "2.0.0")]
    [InlineData("1.2.0", new[] { "2.0.0-rc.1" }, "2.0.0-rc.1")]
    [InlineData("1.2.0", new[] { "1.3.0-beta", "1.4.0" }, "1.4.0")]
    [InlineData("1.2.0", new[] { "1.0.0" }, null)]
    [InlineData("weird", new[] { "1.0.0" }, "1.0.0")]
    public void Recommended_fix_prefers_same_major_stable_then_higher_major_then_prerelease(string installed, string[] fixes, string? expected) =>
        Assert.Equal(expected, SemVer.ChooseRecommendedFix(installed, fixes));
}
