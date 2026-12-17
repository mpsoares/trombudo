using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class ReachabilityRollupTests
{
    [Theory]
    [InlineData("reachable", ReachabilityStatus.Reachable)]
    [InlineData("package-reachable", ReachabilityStatus.PackageReachable)]
    [InlineData("PackageReachable", ReachabilityStatus.PackageReachable)]
    [InlineData(" Unreachable ", ReachabilityStatus.Unreachable)]
    [InlineData("UNKNOWN", ReachabilityStatus.Unknown)]
    public void ParsesTheCliAndPortalSpellings(string text, ReachabilityStatus expected)
    {
        Assert.True(ReachabilityRollup.TryParseStatus(text, out var status));
        Assert.Equal(expected, status);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("maybe")]
    [InlineData("not-reachable")]
    public void RejectsAnythingElseAsAStatus(string? text) => Assert.False(ReachabilityRollup.TryParseStatus(text, out _));

    [Fact]
    public void ValidatesOnlyTheExactFields()
    {
        Assert.Empty(ReachabilityRollup.Validate(null));
        Assert.Empty(ReachabilityRollup.Validate(new ReachabilityInput("reachable", "symbol", ["a"], ["b"], "c")));
        Assert.Empty(ReachabilityRollup.Validate(new ReachabilityInput("unknown", "  ")));
        Assert.Equal(["Status"], ReachabilityRollup.Validate(new ReachabilityInput("maybe")).Select(e => e.Field));
        Assert.Equal(["Level"], ReachabilityRollup.Validate(new ReachabilityInput("reachable", "deep")).Select(e => e.Field));
        Assert.Equal(["Status", "Level"], ReachabilityRollup.Validate(new ReachabilityInput("", "deep")).Select(e => e.Field));
    }

    [Fact]
    public void BoundsFreeTextInsteadOfRejectingIt()
    {
        var evidence = Enumerable.Range(0, 30).Select(i => $"{i}:" + new string('x', 2000)).ToList();
        var symbols = Enumerable.Range(0, 60).Select(i => $"Sym{i}").Append("Sym1").Append("  ").ToList();
        var verdict = ReachabilityRollup.Normalize(new ReachabilityInput("reachable", "symbol", symbols, evidence, new string('r', 900)))!;

        Assert.Equal(ReachabilityRollup.MaxEvidence, verdict.Evidence.Length);
        Assert.All(verdict.Evidence, e => Assert.Equal(ReachabilityRollup.MaxEvidenceLength, e.Length));
        Assert.EndsWith("…", verdict.Evidence[0]);
        Assert.Equal(ReachabilityRollup.MaxSymbols, verdict.Symbols.Length);
        Assert.Equal(verdict.Symbols.Length, verdict.Symbols.Distinct().Count());
        Assert.Equal(ReachabilityRollup.MaxReasonLength, verdict.Reason!.Length);
        Assert.Equal(ReachabilityLevel.Symbol, verdict.Level);
    }

    [Fact]
    public void EmptyOptionalPartsBecomeNothing()
    {
        var verdict = ReachabilityRollup.Normalize(new ReachabilityInput("unknown", null, [], ["  "], " "))!;
        Assert.Equal((ReachabilityStatus.Unknown, null, 0, 0, null), (verdict.Status, verdict.Level, verdict.Symbols.Length, verdict.Evidence.Length, verdict.Reason));
        Assert.Null(ReachabilityRollup.Normalize(null));
    }

    private static NormalizedReachability V(ReachabilityStatus status, ReachabilityLevel? level = null, string[]? symbols = null, string[]? evidence = null, string? reason = null) =>
        new(status, level, symbols ?? [], evidence ?? [], reason);

    [Theory]
    [InlineData(ReachabilityStatus.Unreachable, ReachabilityStatus.Reachable, ReachabilityStatus.Reachable)]
    [InlineData(ReachabilityStatus.Reachable, ReachabilityStatus.Unreachable, ReachabilityStatus.Reachable)]
    [InlineData(ReachabilityStatus.Unreachable, ReachabilityStatus.Unknown, ReachabilityStatus.Unknown)]
    [InlineData(ReachabilityStatus.Unknown, ReachabilityStatus.PackageReachable, ReachabilityStatus.PackageReachable)]
    [InlineData(ReachabilityStatus.PackageReachable, ReachabilityStatus.Reachable, ReachabilityStatus.Reachable)]
    [InlineData(ReachabilityStatus.Unreachable, ReachabilityStatus.Unreachable, ReachabilityStatus.Unreachable)]
    public void MergesByRollupRankMostReachableWins(ReachabilityStatus a, ReachabilityStatus b, ReachabilityStatus expected) =>
        Assert.Equal(expected, ReachabilityRollup.Merge(V(a), V(b))!.Status);

    [Fact]
    public void MergeKeepsDetailsFromBothAndTheWinnersLevelAndReason()
    {
        var merged = ReachabilityRollup.Merge(
            V(ReachabilityStatus.Unreachable, ReachabilityLevel.Package, ["A"], ["e1"], "none reached"),
            V(ReachabilityStatus.Reachable, ReachabilityLevel.Symbol, ["B", "A"], ["e2"], "hit"))!;

        Assert.Equal((ReachabilityStatus.Reachable, ReachabilityLevel.Symbol, "hit"), (merged.Status, merged.Level, merged.Reason));
        Assert.Equal(["A", "B"], merged.Symbols);
        Assert.Equal(["e1", "e2"], merged.Evidence);
    }

    [Fact]
    public void ASideThatWasNeverAnalysedCanNeverMakeAFindingLookSafer()
    {
        Assert.Null(ReachabilityRollup.Merge(null, null));
        Assert.Equal(ReachabilityStatus.Unknown, ReachabilityRollup.Merge(V(ReachabilityStatus.Unreachable), null)!.Status);
        Assert.Equal(ReachabilityStatus.Unknown, ReachabilityRollup.Merge(null, V(ReachabilityStatus.Unreachable))!.Status);
        Assert.Equal(ReachabilityStatus.Reachable, ReachabilityRollup.Merge(null, V(ReachabilityStatus.Reachable))!.Status);
    }

    [Fact]
    public void ContractIsNullWhenNeverAnalysed()
    {
        Assert.Null(ReachabilityRollup.ToContract(null, null, null, null, null));
        var contract = ReachabilityRollup.ToContract(ReachabilityStatus.Unknown, null, null, ["x"], null)!;
        Assert.Equal((ReachabilityStatus.Unknown, 0), (contract.Status, contract.Symbols.Count));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData(" , ")]
    public void NoFilterWhenTheValueIsEmpty(string? text)
    {
        Assert.True(ReachabilityFilter.TryParse(text, out var filter, out var error));
        Assert.Null(filter);
        Assert.Null(error);
    }

    [Fact]
    public void ParsesListsAndNotAnalysed()
    {
        Assert.True(ReachabilityFilter.TryParse("Reachable, package-reachable,reachable", out var filter, out _));
        Assert.Equal([ReachabilityStatus.Reachable, ReachabilityStatus.PackageReachable], filter!.Statuses);
        Assert.False(filter.IncludeNotAnalysed);

        Assert.True(ReachabilityFilter.TryParse("unknown,not-analysed", out filter, out _));
        Assert.Equal([ReachabilityStatus.Unknown], filter!.Statuses);
        Assert.True(filter.IncludeNotAnalysed);

        Assert.True(ReachabilityFilter.TryParse("NotAnalyzed", out filter, out _));
        Assert.Empty(filter!.Statuses);
        Assert.True(filter.IncludeNotAnalysed);
    }

    [Theory]
    [InlineData("bogus", "bogus")]
    [InlineData("reachable,bogus", "bogus")]
    [InlineData("none", "none")]
    public void AnUnknownValueIsAnErrorNeverASilentShowEverything(string text, string offender)
    {
        Assert.False(ReachabilityFilter.TryParse(text, out var filter, out var error));
        Assert.Null(filter);
        Assert.Contains($"'{offender}'", error);
    }

    [Fact]
    public void FilterAppliesAsExpectedAgainstRows()
    {
        var rows = new[]
        {
            Row("a", ReachabilityStatus.Reachable), Row("b", ReachabilityStatus.PackageReachable), Row("c", ReachabilityStatus.Unknown),
            Row("d", ReachabilityStatus.Unreachable), Row("e", null)
        }.AsQueryable();

        string[] Run(string text)
        {
            Assert.True(ReachabilityFilter.TryParse(text, out var filter, out _));
            return filter!.Apply(rows).Select(f => f.ExternalId).OrderBy(x => x).ToArray();
        }

        Assert.Equal(["a"], Run("reachable"));
        Assert.Equal(["d"], Run("unreachable"));
        Assert.Equal(["e"], Run("not-analysed"));
        Assert.Equal(["a", "b", "c", "e"], Run("reachable,package-reachable,unknown,not-analysed"));
        Assert.Equal(["c", "e"], Run("unknown,not-analysed"));
    }

    private static Finding Row(string id, ReachabilityStatus? status) => new() { ExternalId = id, Reachability = status };
}
