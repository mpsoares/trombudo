using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Health;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class PackageHealthRulesTests
{
    [Fact]
    public void IsAbandoned_EvaluatesReadTimeThreshold()
    {
        var now = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var published = now.AddDays(-800);

        Assert.True(PackageHealthRules.IsAbandoned(published, now, 730));
        Assert.False(PackageHealthRules.IsAbandoned(published, now, 900));
        Assert.False(PackageHealthRules.IsAbandoned((DateTimeOffset?)null, now, 730));
    }

    [Fact]
    public void Signals_FollowSpecOrder_AndSuppressRegistrySignalsWhenNotOk()
    {
        var now = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var row = new PackageHealth
        {
            PackageId = Guid.NewGuid(),
            RegistryStatus = PackageRegistryStatus.Ok,
            IsDeprecated = true,
            IsUnlisted = true,
            LatestPublishedAt = now.AddDays(-800),
            TyposquatOf = "lodash",
            CheckedAt = now
        };

        var signals = PackageHealthRules.Signals(row, now, 730);
        Assert.Equal(
            [
                PackageHealthSignal.Deprecated,
                PackageHealthSignal.Unlisted,
                PackageHealthSignal.Abandoned,
                PackageHealthSignal.Typosquat
            ],
            signals);

        // Non-Ok status drops registry signals but keeps Typosquat (§3.1 rule 6).
        row.RegistryStatus = PackageRegistryStatus.NotFound;
        Assert.Equal([PackageHealthSignal.Typosquat], PackageHealthRules.Signals(row, now, 730));

        row.RegistryStatus = PackageRegistryStatus.Error;
        Assert.Equal([PackageHealthSignal.Typosquat], PackageHealthRules.Signals(row, now, 730));
    }

    [Theory]
    [InlineData(null, false, 0)]
    [InlineData("", false, 0)]
    [InlineData("any", true, 0)]
    [InlineData("ANY", true, 0)]
    [InlineData("deprecated,typosquat", false, 2)]
    [InlineData("Deprecated, Unlisted, Abandoned, Typosquat", false, 4)]
    public void TryParseFilter_AcceptsValidValues(string? input, bool expectedAny, int expectedCount)
    {
        Assert.True(PackageHealthRules.TryParseFilter(input, out var signals, out var any, out var error));
        Assert.Null(error);
        Assert.Equal(expectedAny, any);
        Assert.Equal(expectedCount, signals?.Count ?? 0);
    }

    [Theory]
    [InlineData("bogus")]
    [InlineData("deprecated,bogus")]
    [InlineData("any,deprecated")]
    public void TryParseFilter_RejectsInvalidValues(string input)
    {
        Assert.False(PackageHealthRules.TryParseFilter(input, out _, out _, out var error));
        Assert.NotNull(error);
    }
}
