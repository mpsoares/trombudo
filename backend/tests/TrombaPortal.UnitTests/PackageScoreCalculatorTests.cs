using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.PackageScoring;
using Xunit;
using static TrombaPortal.Infrastructure.PackageScoring.PackageScoreCalculator;

namespace TrombaPortal.UnitTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.5.</summary>
public sealed class PackageScoreCalculatorTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static KnownVulnerability[] Vulnerabilities(string list) => [.. list.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(v => v switch
    {
        "kev" => new KnownVulnerability(FindingSeverity.Critical, true, false),
        "malware" => new KnownVulnerability(FindingSeverity.Unknown, false, true),
        _ => new KnownVulnerability(Enum.Parse<FindingSeverity>(v), false, false)
    })];

    [Theory]
    [InlineData("", null, 100)]
    [InlineData("kev", null, 60)]
    [InlineData("kev kev kev", null, 20)]
    [InlineData("Critical High Medium Low", null, 48)]
    [InlineData("Critical Critical Critical", null, 40)]
    [InlineData("High High High High", null, 55)]
    [InlineData("Medium Medium Medium Medium Medium", null, 80)]
    [InlineData("Low Low Low Low Low Low", null, 90)]
    [InlineData("Unknown", null, 100)]
    [InlineData("kev kev Critical Critical High", null, 0)]
    [InlineData("malware", null, 0)]
    [InlineData("malware", 100, 0)]
    [InlineData("", 50, 85)]
    [InlineData("Critical", 100, 79)]
    public void SecurityScore(string vulnerabilities, int? scorecard, int expected)
    {
        var (score, factors) = Security(Vulnerabilities(vulnerabilities), scorecard);
        Assert.Equal(expected, score);
        Assert.NotEmpty(factors);
    }

    [Theory]
    [InlineData(10, 0, null, 100)]
    [InlineData(120, 0, null, 85)]
    [InlineData(120, 2, null, 95)]
    [InlineData(300, 1, null, 70)]
    [InlineData(700, 0, null, 45)]
    [InlineData(800, 0, null, 15)]
    [InlineData(800, 0, 10, 20)]
    [InlineData(10, 5, 0, 60)]
    [InlineData(null, 0, 7, 70)]
    [InlineData(null, 0, null, null)]
    public void ActivityScore(int? daysAgo, int releases, int? maintained, int? expected)
    {
        var facts = new PublicPackageFacts
        {
            LatestPublishedAt = daysAgo is { } days ? Now.AddDays(-days) : null, ReleasesInTwoYears = releases,
            Checks = maintained is { } check ? new Dictionary<string, int> { ["Maintained"] = check } : []
        };
        Assert.Equal(expected, Activity(facts, 730, Now).Score);
    }

    [Theory]
    [InlineData(1_000L, null, null, 50)]
    [InlineData(100_000L, null, null, 83)]
    [InlineData(50_000_000L, null, null, 100)]
    [InlineData(0L, null, null, 0)]
    [InlineData(null, 100, 0, 44)]
    [InlineData(null, 800, 100, 67)]
    [InlineData(1_000L, 100, 0, 48)]
    [InlineData(null, null, null, null)]
    public void PopularityScore(long? downloads, int? stars, int? forks, int? expected) =>
        Assert.Equal(expected, Popularity(new PublicPackageFacts { MonthlyDownloads = downloads, Stars = stars, Forks = forks }).Score);

    [Fact]
    public void QualityScore()
    {
        var good = new PublicPackageFacts { IsPublic = true, HasLicense = true, HasSourceRepo = true };
        Assert.Equal(80, Quality(good).Score);
        Assert.Equal(65, Quality(good with { HasLicense = false }).Score);
        Assert.Equal(70, Quality(good with { HasSourceRepo = false }).Score);
        // Not knowing is not the same as not having.
        Assert.Equal(80, Quality(good with { HasSourceRepo = null }).Score);
        Assert.Equal(45, Quality(good with { IsDeprecated = true }).Score);
        Assert.Equal(50, Quality(good with { IsUnlisted = true }).Score);
        Assert.Equal(30, Quality(good with { TyposquatOf = "lodash" }).Score);
        Assert.Equal(0, Quality(good with { TyposquatOf = "lodash", IsDeprecated = true }).Score);
        Assert.Equal(60, Quality(good with { Checks = new Dictionary<string, int> { ["Code-Review"] = 8, ["CI-Tests"] = 0, ["Maintained"] = 10 } }).Score);
        Assert.Null(Quality(new PublicPackageFacts { HasLicense = true }).Score);
    }

    [Fact]
    public void OverallScore_IsTheAverageOfWhatIsKnown()
    {
        Assert.Equal(74, Overall(100, 50, 40, 70));
        Assert.Equal(60, Overall(60, null, null, null));
        Assert.Equal(88, Overall(100, null, null, 70));
        Assert.Null(Overall(null, null, null, null));
    }
}
