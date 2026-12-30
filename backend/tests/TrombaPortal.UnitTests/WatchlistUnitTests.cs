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

    // WL-01 AC #1
    [Theory]
    [InlineData("16.x", "16.x")]
    [InlineData("16.4.x", "16.4.x")]
    [InlineData("16.*", "16.x")]
    [InlineData("v16.4.2", "16.4.2")]
    [InlineData("16.4", "16.4")]
    [InlineData(">=16.0, <17.0", ">=16.0, <17.0")]
    [InlineData("  >= 16.0 , < 17.0  ", ">=16.0, <17.0")]
    public void VersionScope_ValidForms_ParseAndNormalize(string raw, string expectedNormalized)
    {
        Assert.True(WatchlistVersionScope.TryParse(raw, out var scope, out var error));
        Assert.Null(error);
        Assert.NotNull(scope);
        Assert.Equal(expectedNormalized, scope!.Normalized);
    }

    // WL-01 AC #1
    [Theory]
    [InlineData("16")]
    [InlineData("v16")]
    [InlineData(">=17.0, <16.0")]
    [InlineData("around version sixteen")]
    [InlineData(">=16.0, >=17.0")]
    public void VersionScope_InvalidForms_AreRejected(string raw)
    {
        Assert.False(WatchlistVersionScope.TryParse(raw, out var scope, out var error));
        Assert.Null(scope);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    // WL-01 AC #2
    [Fact]
    public void VersionInterval_Intersection_AndTrailingZeroEquivalence_WorkCorrectly()
    {
        Assert.True(WatchlistVersionScope.TryParse("16.4.2", out var exact1642, out _));
        Assert.True(WatchlistVersionScope.TryParse("16.5.0", out var exact1650, out _));
        Assert.True(WatchlistVersionScope.TryParse("16.4", out var exact164, out _));
        Assert.True(WatchlistVersionScope.TryParse("16.4.0", out var exact1640, out _));
        Assert.True(WatchlistVersionScope.TryParse("16.x", out var branch16, out _));

        var range160To165 = new VersionInterval(
            new NumericVersion([16, 0]), true,
            new NumericVersion([16, 5]), false);
        var before158 = new VersionInterval(null, false, new NumericVersion([15, 8]), false);
        var range150To162 = new VersionInterval(
            new NumericVersion([15, 0]), true,
            new NumericVersion([16, 2]), false);

        Assert.True(exact1642!.Interval.Intersects(range160To165));
        Assert.False(exact1650!.Interval.Intersects(range160To165));
        Assert.False(branch16!.Interval.Intersects(before158));
        Assert.True(branch16.Interval.Intersects(range150To162));
        Assert.True(exact164!.Interval.Intersects(exact1640!.Interval));
    }

    // WL-01 AC #3
    [Theory]
    [InlineData("16.4.2", "16.4.2")]
    [InlineData("16.x", ">= 16, < 17")]
    [InlineData("16.*", ">= 16, < 17")]
    [InlineData("< 16.4", "< 16.4")]
    [InlineData("<= 16.4", "<= 16.4")]
    [InlineData("> 15.0", "> 15.0")]
    [InlineData(">= 15.0", ">= 15.0")]
    [InlineData("before 16.4", "< 16.4")]
    [InlineData("prior to 16.4", "< 16.4")]
    [InlineData("through 16.4", "<= 16.4")]
    [InlineData("15.0 - 15.7", ">= 15.0, <= 15.7")]
    [InlineData("15.0 < 16.4", ">= 15.0, < 16.4")]
    public void EuvdProductVersion_ParsesDeterministicForms(string raw, string expectedDisplay)
    {
        var entry = WatchlistMetadata.ParseEuvdProductVersion("PostgreSQL", "PostgreSQL", raw);
        Assert.NotNull(entry.Range);
        Assert.False(entry.IsUnparseableNonPlaceholder);
        Assert.Equal(expectedDisplay, entry.Range!.FormatDisplay());
    }

    // WL-01 AC #3
    [Fact]
    public void EuvdProductVersion_TreatsPlaceholdersAndProseAsUnknownVersion()
    {
        foreach (var placeholder in new[] { "n/a", "unspecified", "0", "unknown", "", "*" })
        {
            var entry = WatchlistMetadata.ParseEuvdProductVersion("PostgreSQL", "PostgreSQL", placeholder);
            Assert.Null(entry.Range);
            Assert.False(entry.IsUnparseableNonPlaceholder);
        }

        var prose = WatchlistMetadata.ParseEuvdProductVersion("PostgreSQL", "PostgreSQL", "custom build before summer");
        Assert.Null(prose.Range);
        Assert.True(prose.IsUnparseableNonPlaceholder);
    }

    [Theory]
    [InlineData("4294967296.x")]
    [InlineData("16.4294967296.*")]
    [InlineData("16.0.4294967296.x")]
    public void OversizedFeedWildcard_IsUnknownInsteadOfStoppingTheFeed(string raw)
    {
        var entry = WatchlistMetadata.ParseEuvdProductVersion(null, null, raw);
        Assert.Null(entry.Range);
        Assert.True(entry.IsUnparseableNonPlaceholder);
    }

    [Theory]
    [InlineData("2147483647.x", "2147483647.1")]
    [InlineData("16.2147483647.x", "16.2147483647.1")]
    public void WildcardAtLargestNumericSegment_IncludesItsOwnBranch(string scope, string version)
    {
        Assert.True(WatchlistVersionScope.TryParse(scope, out var parsed, out _));
        var exact = WatchlistMetadata.ParseEuvdProductVersion(null, null, version);
        Assert.True(parsed!.Interval.IsValid);
        Assert.True(parsed.Interval.Intersects(exact.Range!));
        Assert.False(parsed.Interval.Intersects(VersionInterval.Branch(17)));
    }

    [Theory]
    [InlineData("16.3", true)]
    [InlineData("15.3", false)]
    public void UnparseableNvdOnly_FallsBackToEuvdForVerdictAndDisplay(string version, bool matches)
    {
        var nvd = WatchlistMetadata.ParseNvdCpeMatch("cpe:2.3:a:vendor:db:custom:*:*:*:*:*:*:*", null, null, null, null)!;
        var euvd = WatchlistMetadata.ParseEuvdProductVersion("vendor", "db", version);
        var candidate = MergeEntries(nvd, euvd);
        var rule = new WatchlistRule { VersionScope = "16.x" };
        Assert.Equal(matches, WatchlistMatcher.EvaluateVersionScope(rule, candidate, out var verdict));
        if (matches) Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, verdict);
        Assert.Equal(version, candidate.AffectedVersions);
    }

    [Fact]
    public void NvdWildcard_IsAllVersionsWhileEuvdStarIsOnlyAPlaceholder()
    {
        var rule = new WatchlistRule { VersionScope = "16.x" };
        var euvd = WatchlistMetadata.ParseEuvdProductVersion("vendor", "db", "*");
        Assert.True(WatchlistMatcher.EvaluateVersionScope(rule, MergeEntries(euvd), out var unknown));
        Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, unknown);

        var nvd = WatchlistMetadata.ParseNvdCpeMatch("cpe:2.3:a:vendor:db:*:*:*:*:*:*:*:*", null, null, null, null)!;
        Assert.True(WatchlistMatcher.EvaluateVersionScope(rule, MergeEntries(euvd, nvd), out var confirmed));
        Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, confirmed);
        var outside = WatchlistMetadata.ParseNvdCpeMatch("cpe:2.3:a:vendor:db:15.0:*:*:*:*:*:*:*", null, null, null, null)!;
        var inScope = WatchlistMetadata.ParseEuvdProductVersion("vendor", "db", "16.2");
        Assert.False(WatchlistMatcher.EvaluateVersionScope(rule, MergeEntries(inScope, outside), out _));
    }

    [Fact]
    public void MixedVersionEvidence_ForTheSameProduct_RemainsUnconfirmed()
    {
        var candidate = MergeEntries(
            WatchlistMetadata.ParseEuvdProductVersion("vendor", "db", "16.2"),
            WatchlistMetadata.ParseEuvdProductVersion("vendor", "db", "custom build"));
        var rule = new WatchlistRule { Product = "db", VersionScope = "16.x" };
        Assert.True(WatchlistMatcher.EvaluateVersionScope(rule, candidate, out var verdict));
        Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, verdict);
    }

    private static AdvisoryCandidate MergeEntries(params AffectedVersionEntry[] entries)
    {
        var records = entries.Select(entry => new WatchlistRawRecord(
            entry.Source, "CVE-2026-5001", [], "Database advisory", null, "vendor", "db",
            FindingSeverity.High, 8m, false, null, null, [entry]));
        return Assert.Single(WatchlistMerger.Merge(records,
            new Dictionary<string, DateTimeOffset?>(), new Dictionary<string, DateTimeOffset?>())).Candidate;
    }

    // WL-01 AC #4 & #5
    [Fact]
    public void WatchlistMatcher_RefinementsAndKevAndVersionScope_BehaveAsSpecified()
    {
        var startedAt = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var rule = new WatchlistRule
        {
            Id = Guid.NewGuid(),
            Keyword = "postgresql",
            Vendor = "postgresql",
            Product = "postgresql",
            VersionScope = "16.x",
            MinSeverity = FindingSeverity.High,
            IsEnabled = true,
            StartedAt = startedAt,
            CreatedAt = startedAt
        };

        // Structured product mismatch (WordPress plugin mentioning PostgreSQL) -> rejected.
        var plugin = new AdvisoryCandidate(
            "CVE-2026-5001", [], "WP Postgres Backup SQLi", "Backs up postgresql databases",
            "PluginAuthor", "WP Postgres Backup", FindingSeverity.High, 8.0m, false,
            startedAt.AddDays(-1), null, ["Euvd"]);
        Assert.False(WatchlistMatcher.Evaluate(rule, plugin, out _));

        // Missing or placeholder vendor/product + no version data -> fails open as Unconfirmed.
        var unanalyzed = new AdvisoryCandidate(
            "CVE-2026-5002", [], "PostgreSQL flaw", "Memory corruption in PostgreSQL server",
            null, "n/a", FindingSeverity.High, 8.0m, false,
            startedAt.AddDays(-1), null, ["Nvd"]);
        Assert.True(WatchlistMatcher.Evaluate(rule, unanalyzed, out var unanalyzedMatch));
        Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, unanalyzedMatch);

        // Exploited KEV with Low severity and no version data -> bypasses MinSeverity, fails open as Unconfirmed.
        var kevNoVersion = new AdvisoryCandidate(
            "CVE-2026-5003", [], "PostgreSQL exploited flaw", "Active exploitation of PostgreSQL",
            "PostgreSQL", "PostgreSQL", FindingSeverity.Low, 3.1m, true,
            startedAt.AddDays(-1), startedAt.AddDays(-1), ["CisaKev"]);
        Assert.True(WatchlistMatcher.Evaluate(rule, kevNoVersion, out var kevMatch));
        Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, kevMatch);

        // Exploited KEV whose NVD CPE proves only < 15.8 is affected -> dropped because VersionScope is defined.
        var kevOutOfScope = kevNoVersion with
        {
            AffectedEntries =
            [
                WatchlistMetadata.ParseNvdCpeMatch("cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", null, null, null, "15.8")!
            ]
        };
        Assert.False(WatchlistMatcher.Evaluate(rule, kevOutOfScope, out _));

        // In-scope NVD CPE -> Confirmed.
        var inScope = kevNoVersion with
        {
            IsKev = false,
            Severity = FindingSeverity.High,
            CvssScore = 8.1m,
            AffectedEntries =
            [
                WatchlistMetadata.ParseNvdCpeMatch("cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*", "16.0", null, null, "16.4")!
            ]
        };
        Assert.True(WatchlistMatcher.Evaluate(rule, inScope, out var inScopeMatch));
        Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, inScopeMatch);
    }
}
