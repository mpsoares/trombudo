using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class LicenseObligationsTests
{
    [Theory]
    [InlineData("MIT", "attribution")]
    [InlineData(" mit ", "attribution")]
    [InlineData("Apache-2.0", "attribution,include-notice")]
    [InlineData("MPL-2.0", "attribution,disclose-source")]
    [InlineData("LGPL-2.1", "attribution,disclose-source,dynamic-linking")]
    [InlineData("GPL-2.0+", "attribution,disclose-source")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "attribution,disclose-source")]
    [InlineData("AGPL-3.0-only", "attribution,disclose-source,network-copyleft")]
    [InlineData("SSPL-1.0", "attribution,disclose-source,network-copyleft,commercial-review")]
    [InlineData("MS-NET-LIBRARY", "attribution,commercial-review")]
    [InlineData("0BSD", "")]
    [InlineData("Unlicense", "")]
    // A named vendor license is known, it only needs a legal look.
    [InlineData("LicenseRef-DevExpress", "commercial-review")]
    [InlineData("UNLICENSED", "commercial-review,manual-review")]
    [InlineData("SEE LICENSE IN EULA.md", "commercial-review,manual-review")]
    [InlineData("Some-Unknown-License", "manual-review")]
    [InlineData("UNKNOWN", "manual-review")]
    [InlineData("NOASSERTION", "manual-review")]
    [InlineData("", "manual-review")]
    [InlineData(null, "manual-review")]
    // OR takes the lightest branch, AND adds the branches up.
    [InlineData("(MIT OR GPL-3.0-only)", "attribution")]
    [InlineData("MIT OR CC0-1.0", "")]
    [InlineData("GPL-3.0-only OR UNKNOWN", "attribution,disclose-source")]
    [InlineData("MIT AND Apache-2.0", "attribution,include-notice")]
    [InlineData("MIT AND (Apache-2.0 OR LGPL-3.0-only)", "attribution,include-notice")]
    public void For_DerivesTheObligationsInCanonicalOrder(string? license, string expected) =>
        Assert.Equal(expected, string.Join(",", LicenseObligations.For(license)));

    [Fact]
    public void For_TreatsAnAbsurdlyNestedExpressionAsUnknown() =>
        Assert.Equal(["manual-review"], LicenseObligations.For(new string('(', 500) + "MIT" + new string(')', 500)));
}
