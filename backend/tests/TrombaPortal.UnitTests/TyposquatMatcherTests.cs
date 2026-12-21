using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class TyposquatMatcherTests
{
    private readonly TyposquatMatcher _matcher = new();

    [Fact]
    public void Match_FlagsAdjacentSwapAndOneEdit()
    {
        Assert.Equal("lodash", _matcher.Match("npm", "lodahs"));
        Assert.Equal("Newtonsoft.Json", _matcher.Match("nuget", "Newtonsoft.Jsno"));
    }

    [Fact]
    public void Match_FlagsSeparatorAndCaseVariants()
    {
        Assert.Equal("Newtonsoft.Json", _matcher.Match("nuget", "Newtonsoft_Json"));
        Assert.Equal("react-dom", _matcher.Match("npm", "react_dom"));
    }

    [Fact]
    public void Match_DoesNotFlagExactPopularNamesTrailingDigitsShortNamesOrScopeImitation()
    {
        Assert.Null(_matcher.Match("npm", "lodash"));
        Assert.Null(_matcher.Match("npm", "react-dom"));
        Assert.Null(_matcher.Match("nuget", "newtonsoft.json"));
        Assert.Null(_matcher.Match("npm", "lodash4"));
        Assert.Null(_matcher.Match("npm", "jset")); // 4-char name (< 5)
        Assert.Null(_matcher.Match("npm", "@x/react"));
        Assert.Null(_matcher.Match("pypi", "lodahs"));
    }
}
