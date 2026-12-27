using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Scanning.Services;
using TrombaPortal.Modules.Scanning.Services.Watchlist;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class WatchlistUnitTests
{
    [Theory]
    [InlineData("cve-2026-1234", "CVE-2026-1234")]
    [InlineData("ghsa-ABCD-1234-wxyz", "GHSA-abcd-1234-wxyz")]
    [InlineData("euvd-2026-99999", "EUVD-2026-99999")]
    [InlineData("invalid-id", null)]
    public void SystemAdvisoryIds_NormalizesCveGhsaAndEuvd(string raw, string? expected)
    {
        Assert.Equal(expected, SystemAdvisoryIds.Normalize(raw));
    }

    [Fact]
    public void SystemAdvisoryIds_CanonicalOrder_PrefersCveThenGhsaThenEuvd()
    {
        Assert.Equal("CVE-2026-0001", SystemAdvisoryIds.ChooseCanonical(["EUVD-2026-0001", "GHSA-aaaa-bbbb-cccc", "CVE-2026-0001"]));
        Assert.Equal("GHSA-aaaa-bbbb-cccc", SystemAdvisoryIds.ChooseCanonical(["EUVD-2026-0001", "GHSA-aaaa-bbbb-cccc"]));
        Assert.Equal("EUVD-2026-0001", SystemAdvisoryIds.ChooseCanonical(["EUVD-2026-0001"]));
    }

    [Theory]
    [InlineData(9.0, "3.1", FindingSeverity.Critical)]
    [InlineData(7.0, "3.1", FindingSeverity.High)]
    [InlineData(4.0, "3.1", FindingSeverity.Medium)]
    [InlineData(0.1, "3.1", FindingSeverity.Low)]
    [InlineData(0.0, null, FindingSeverity.Unknown)]
    [InlineData(0.0, "", FindingSeverity.Unknown)]
    [InlineData(null, null, FindingSeverity.Unknown)]
    public void EuvdClient_MapsBaseScoreCorrectly(double? score, string? version, FindingSeverity expected)
    {
        Assert.Equal(expected, EuvdClient.SeverityFromScore(score.HasValue ? (decimal)score.Value : null, version));
    }

    [Fact]
    public void EuvdClient_ParsesEnisaUsAndIsoDates()
    {
        var us = EuvdClient.ParseDate("Dec 26, 2026, 2:04:50 AM");
        Assert.NotNull(us);
        Assert.Equal(new DateTimeOffset(2026, 12, 26, 2, 4, 50, TimeSpan.Zero), us.Value);

        var iso = EuvdClient.ParseDate("2026-12-25");
        Assert.Equal(new DateTimeOffset(2026, 12, 25, 0, 0, 0, TimeSpan.Zero), iso);
    }

    [Fact]
    public void WatchlistMatcher_EnforcesWholeWordSeverityAndAgeWindow()
    {
        var startedAt = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var rule = new WatchlistRule
        {
            Id = Guid.NewGuid(),
            Keyword = "microsoft iis",
            MinSeverity = FindingSeverity.High,
            IsEnabled = true,
            StartedAt = startedAt,
            CreatedAt = startedAt
        };

        var matching = new AdvisoryCandidate(
            "CVE-2026-1000", [], "Microsoft IIS RCE", null, "Microsoft", "IIS",
            FindingSeverity.High, 8.0m, false, startedAt.AddDays(-29), null, ["Nvd"]);
        var unrated = matching with { Severity = FindingSeverity.Unknown, CvssScore = null };
        var tooOld = matching with { PublishedAt = startedAt.AddDays(-31) };
        var oldButExploited = tooOld with { IsKev = true, ExploitedSince = startedAt.AddDays(-1) };
        var missingWord = matching with { Title = "Microsoft Exchange RCE", Product = "Exchange" };

        Assert.True(WatchlistMatcher.Matches(rule, matching));
        Assert.False(WatchlistMatcher.Matches(rule, unrated));
        Assert.False(WatchlistMatcher.Matches(rule, tooOld));
        Assert.True(WatchlistMatcher.Matches(rule, oldButExploited));
        Assert.False(WatchlistMatcher.Matches(rule, missingWord));
    }

    [Fact]
    public void NvdRatings_SplitWindows_NeverExceeds120Days()
    {
        var end = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var start = end.AddDays(-200);
        var windows = NvdRatings.SplitWindows(start, end, TimeSpan.FromDays(120));

        Assert.Equal(2, windows.Count);
        Assert.Equal(TimeSpan.FromDays(120), windows[0].End - windows[0].Start);
        Assert.Equal(TimeSpan.FromDays(80), windows[1].End - windows[1].Start);
    }
}
