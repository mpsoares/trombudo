using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class SuppressionTaxonomyTests
{
    /// <summary>
    /// The table the Tromba CLI must agree with (<c>PortalClient.MapReasonToKind</c> and <c>MapKindToReason</c> in the tromba
    /// repo). If you change a row here, change the CLI in the same release, or policy sync will silently re-label rules.
    /// </summary>
    [Theory]
    [InlineData(SuppressionReasonType.FalsePositive, "false-positive")]
    [InlineData(SuppressionReasonType.NotExploitable, "not-affected")]
    [InlineData(SuppressionReasonType.Mitigated, "mitigated")]
    [InlineData(SuppressionReasonType.Temporary, "risk-accepted")]
    public void ReasonAndKind_MapBothWaysAndRoundTrip(SuppressionReasonType reason, string kind)
    {
        Assert.Equal(kind, SuppressionTaxonomy.ToVexKind(reason));
        Assert.True(SuppressionTaxonomy.TryParseVexKind(kind, out var parsed));
        Assert.Equal(reason, parsed);
    }

    [Fact]
    public void EveryReasonHasExactlyOneKind_AndTheTableListsThemAll()
    {
        var reasons = Enum.GetValues<SuppressionReasonType>();
        Assert.Equal(reasons.Order(), SuppressionTaxonomy.Mappings.Select(m => m.Reason).Order());
        Assert.Equal(reasons.Length, SuppressionTaxonomy.Mappings.Select(m => m.VexKind).Distinct().Count());
        Assert.All(SuppressionTaxonomy.Mappings, m => Assert.False(string.IsNullOrWhiteSpace(m.Meaning)));
    }

    [Theory]
    [InlineData(" Not-Affected ", SuppressionReasonType.NotExploitable)]
    [InlineData("NOT_AFFECTED", SuppressionReasonType.NotExploitable)]
    [InlineData("false_positive", SuppressionReasonType.FalsePositive)]
    [InlineData("RISK-ACCEPTED", SuppressionReasonType.Temporary)]
    public void Parsing_ToleratesCaseSpaceAndUnderscores(string text, SuppressionReasonType expected)
    {
        Assert.True(SuppressionTaxonomy.TryParseVexKind(text, out var reason));
        Assert.Equal(expected, reason);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("wontfix")]
    [InlineData("affected")]
    [InlineData("exploitable")]
    [InlineData("NotExploitable")] // the portal's own spelling is a reason, not a kind
    public void Parsing_IsStrictAboutUnknownKinds(string? text) => Assert.False(SuppressionTaxonomy.TryParseVexKind(text, out _));

    [Theory]
    [InlineData("FalsePositive", SuppressionReasonType.FalsePositive)]
    [InlineData(" notexploitable ", SuppressionReasonType.NotExploitable)]
    [InlineData("MITIGATED", SuppressionReasonType.Mitigated)]
    [InlineData("Temporary", SuppressionReasonType.Temporary)]
    public void ReasonNames_ParseIgnoringCase(string text, SuppressionReasonType expected)
    {
        Assert.True(SuppressionTaxonomy.TryParseReasonType(text, out var reason));
        Assert.Equal(expected, reason);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("99")]
    [InlineData("-1")]
    [InlineData("Mitigated,FalsePositive")]
    [InlineData("not-affected")] // a kind, not a reason
    [InlineData("Bogus")]
    public void ReasonNames_RejectNumbersListsAndUnknownNames(string? text) =>
        Assert.False(SuppressionTaxonomy.TryParseReasonType(text, out _));

    [Fact]
    public void AnUndefinedReason_MapsToTheWeakestClaim_NeverToNotAffected() =>
        Assert.Equal("risk-accepted", SuppressionTaxonomy.ToVexKind((SuppressionReasonType)99));

    [Theory]
    [InlineData("lodash", null, "lodash", null)]
    [InlineData("lodash@4.17.20", null, "lodash", "4.17.20")]
    [InlineData("npm:lodash", "npm", "lodash", null)]
    [InlineData("NuGet:Newtonsoft.Json@13.0.1", "NuGet", "Newtonsoft.Json", "13.0.1")]
    [InlineData("@angular/core", null, "@angular/core", null)]
    [InlineData("npm:@angular/core@17.0.0", "npm", "@angular/core", "17.0.0")]
    [InlineData("  lodash@  ", null, "lodash", null)]
    public void PackageTargets_ParseEcosystemNameAndVersion(string text, string? ecosystem, string name, string? version)
    {
        var parsed = SuppressionRuleEvaluator.ParsePackageTarget(text);
        Assert.Equal((ecosystem, name, version), parsed);
    }

    [Theory]
    [InlineData(FindingSeverity.Critical, false, true)]
    [InlineData(FindingSeverity.High, false, true)]
    [InlineData(FindingSeverity.Medium, false, false)]
    [InlineData(FindingSeverity.Low, false, false)]
    [InlineData(FindingSeverity.Unknown, false, false)]
    [InlineData(FindingSeverity.Low, true, true)]
    [InlineData(FindingSeverity.Unknown, true, true)]
    public void GateFindings_AreCriticalHighOrKev(FindingSeverity severity, bool kev, bool expected) =>
        Assert.Equal(expected, SuppressionRuleEvaluator.IsGateFinding(severity, kev));
}
