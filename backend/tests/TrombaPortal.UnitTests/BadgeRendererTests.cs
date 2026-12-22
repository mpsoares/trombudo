using System.Globalization;
using System.Xml.Linq;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class BadgeRendererTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);

    private static PostureCalculator.ProjectHealthSnapshot Health(params (FindingSeverity Severity, bool Kev, FindingType Type)[] open) =>
        PostureCalculator.Summarize(open);

    [Fact]
    public void Summarize_UsesTheDashboardFormulaAndCountsEveryOpenFinding()
    {
        var snapshot = Health(
            (FindingSeverity.Critical, true, FindingType.Vulnerability),
            (FindingSeverity.Critical, false, FindingType.Vulnerability),
            (FindingSeverity.High, false, FindingType.Vulnerability),
            (FindingSeverity.High, false, FindingType.Vulnerability),
            (FindingSeverity.Medium, false, FindingType.License),
            (FindingSeverity.Low, false, FindingType.Vulnerability));

        Assert.Equal((2, 2, 1, 1, 1, 1), (snapshot.Critical, snapshot.High, snapshot.Medium, snapshot.Low, snapshot.Kev, snapshot.LicenseViolations));
        // 100 - 20 (one KEV) - 12 (one other Critical) - 8 (two High) - 1 (Medium) - 0.25 (Low) - 6 (license)
        Assert.Equal(PostureCalculator.ComputeProjectHealthScore(1, 1, 2, 1, 1, 1), snapshot.Score);
        Assert.Equal(53, snapshot.Score);
        Assert.Equal("F", snapshot.Grade);
        Assert.Equal((100, "A"), (Health().Score, Health().Grade));
    }

    [Theory]
    [InlineData(null, BadgeKind.Health, true)]
    [InlineData("", BadgeKind.Health, true)]
    [InlineData(" Health ", BadgeKind.Health, true)]
    [InlineData("findings", BadgeKind.Findings, true)]
    [InlineData("LICENSES", BadgeKind.Licenses, true)]
    [InlineData("license", BadgeKind.Licenses, true)]
    [InlineData("nope", BadgeKind.Health, false)]
    public void ParsesBadgeNames(string? text, BadgeKind kind, bool valid)
    {
        Assert.Equal(valid, BadgeRenderer.TryParseKind(text, out var parsed));
        Assert.Equal(kind, parsed);
    }

    [Fact]
    public void DescribesHealthFindingsAndLicenses()
    {
        var scanned = Now.AddDays(-1);
        var clean = Health();
        var risky = Health((FindingSeverity.Critical, false, FindingType.Vulnerability), (FindingSeverity.High, false, FindingType.Vulnerability),
            (FindingSeverity.Low, false, FindingType.License));

        Assert.Equal(new BadgeContent("security health", "A · 100", BadgeRenderer.Green), BadgeRenderer.Describe(BadgeKind.Health, clean, scanned, Now, 14));
        Assert.Equal(new BadgeContent("security health", "C · 78", BadgeRenderer.Yellow), BadgeRenderer.Describe(BadgeKind.Health, risky, scanned, Now, 14));
        Assert.Equal(new BadgeContent("critical / high", "0 / 0", BadgeRenderer.Green), BadgeRenderer.Describe(BadgeKind.Findings, clean, scanned, Now, 14));
        Assert.Equal(new BadgeContent("critical / high", "1 / 1", BadgeRenderer.Red), BadgeRenderer.Describe(BadgeKind.Findings, risky, scanned, Now, 14));
        Assert.Equal(new BadgeContent("licenses", "compliant", BadgeRenderer.Green), BadgeRenderer.Describe(BadgeKind.Licenses, clean, scanned, Now, 14));
        Assert.Equal(new BadgeContent("licenses", "1 violation", BadgeRenderer.Red), BadgeRenderer.Describe(BadgeKind.Licenses, risky, scanned, Now, 14));
        var highOnly = Health((FindingSeverity.High, false, FindingType.Vulnerability), (FindingSeverity.High, false, FindingType.License));
        Assert.Equal(BadgeRenderer.Orange, BadgeRenderer.Describe(BadgeKind.Findings, highOnly, scanned, Now, 14).Color);
        Assert.Equal("0 / 2", BadgeRenderer.Describe(BadgeKind.Findings, highOnly, scanned, Now, 14).Message);
        Assert.Equal("1 violation", BadgeRenderer.Describe(BadgeKind.Licenses, highOnly, scanned, Now, 14).Message);
    }

    [Fact]
    public void NeverShowsAGradeForAnUnscannedOrStaleProject()
    {
        var clean = Health();
        Assert.Equal(new BadgeContent("security health", "not scanned", BadgeRenderer.Grey), BadgeRenderer.Describe(BadgeKind.Health, clean, null, Now, 14));
        Assert.Equal(new BadgeContent("licenses", "not scanned", BadgeRenderer.Grey), BadgeRenderer.Describe(BadgeKind.Licenses, clean, null, Now, 14));

        Assert.Equal(BadgeRenderer.Green, BadgeRenderer.Describe(BadgeKind.Health, clean, Now.AddDays(-14), Now, 14).Color);
        var stale = BadgeRenderer.Describe(BadgeKind.Health, clean, Now.AddDays(-15), Now, 14);
        Assert.Equal(("A · 100 · stale", BadgeRenderer.Grey), (stale.Message, stale.Color));
    }

    [Fact]
    public void NeverCallsMissingDataHealthy()
    {
        var clean = Health();
        foreach (var kind in Enum.GetValues<BadgeKind>())
        {
            var empty = BadgeRenderer.Describe(kind, clean, Now, Now, 14, hasData: false);
            Assert.Equal(("no data", BadgeRenderer.Grey), (empty.Message, empty.Color));
        }

        var unknown = BadgeRenderer.Describe(BadgeKind.Licenses, clean, Now, Now, 14, unknownLicenses: 63);
        Assert.Equal(("63 unknown", BadgeRenderer.Yellow), (unknown.Message, unknown.Color));
        // A real violation matters more than an unknown license.
        var violation = Health((FindingSeverity.High, false, FindingType.License));
        Assert.Equal("1 violation", BadgeRenderer.Describe(BadgeKind.Licenses, violation, Now, Now, 14, unknownLicenses: 63).Message);
        Assert.Equal("A · 100", BadgeRenderer.Describe(BadgeKind.Health, clean, Now, Now, 14, unknownLicenses: 63).Message);
    }

    [Theory]
    [InlineData("A", BadgeRenderer.Green)]
    [InlineData("B", BadgeRenderer.YellowGreen)]
    [InlineData("C", BadgeRenderer.Yellow)]
    [InlineData("D", BadgeRenderer.Orange)]
    [InlineData("F", BadgeRenderer.Red)]
    public void GradesHaveDistinctColors(string grade, string color) => Assert.Equal(color, BadgeRenderer.GradeColor(grade));

    [Fact]
    public void RendersWellFormedSvgWithAccessibleTextAndEscapedContent()
    {
        var svg = BadgeRenderer.Render(new BadgeContent("a<b>", "x & \"y\"", BadgeRenderer.Red));
        var document = XDocument.Parse(svg);
        var root = document.Root!;

        Assert.Equal("svg", root.Name.LocalName);
        Assert.Equal("img", (string?)root.Attribute("role"));
        Assert.Equal("a<b>: x & \"y\"", (string?)root.Attribute("aria-label"));
        Assert.Equal("a<b>: x & \"y\"", root.Descendants().First(e => e.Name.LocalName == "title").Value);
        Assert.Contains(BadgeRenderer.Red, svg);
        Assert.DoesNotContain("<b>", svg);
        Assert.True(double.Parse((string)root.Attribute("width")!, CultureInfo.InvariantCulture) > 40);
    }

    [Fact]
    public void RenderingIgnoresTheServerCulture()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            var svg = BadgeRenderer.Render(BadgeRenderer.Describe(BadgeKind.Health, Health(), Now, Now, 14));
            var root = XDocument.Parse(svg).Root!;
            foreach (var rect in root.Descendants().Where(e => e.Name.LocalName == "rect"))
                foreach (var name in new[] { "width", "x" })
                    if (rect.Attribute(name) is { } attribute)
                        Assert.DoesNotContain(',', attribute.Value);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void LongerTextGivesAWiderBadge()
    {
        double Width(string message) => double.Parse((string)XDocument.Parse(BadgeRenderer.Render(new BadgeContent("health", message, BadgeRenderer.Green)))
            .Root!.Attribute("width")!, CultureInfo.InvariantCulture);

        Assert.True(Width("A · 100 · stale") > Width("A · 100"));
        Assert.Contains("unavailable", BadgeRenderer.Unavailable());
    }
}
