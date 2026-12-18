using System.Text;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class IngestIntegrityTests
{
    private static Task<ScanReadResult> Read(string json) =>
        ScanRequestReader.ReadAsync(new MemoryStream(Encoding.UTF8.GetBytes(json)), CancellationToken.None);

    private const string Sha = "0123456789abcdef0123456789abcdef01234567";

    [Fact]
    public async Task KnownValuesPassThroughUntouched_WithNoWarnings()
    {
        var read = await Read("""
            {"projectSlug":"a","branch":"main","commitSha":"x","source":"ActiveScan",
             "findings":[{"ecosystem":"npm","packageName":"p","packageVersion":"1","type":"license","externalId":"MIT","severity":"critical"},
                         {"ecosystem":"npm","packageName":"p","packageVersion":"1","type":1,"externalId":"X","severity":2}],
             "localSuppressions":[{"targetType":"Package","targetValue":"p","justification":"j"}]}
            """);

        Assert.Null(read.Error);
        Assert.Empty(read.Notes.Warnings);
        Assert.Equal(ScanSource.ActiveScan, read.Request!.Source);
        Assert.Equal([FindingType.License, FindingType.License], read.Request.Findings!.Select(f => f.Type));
        Assert.Equal([FindingSeverity.Critical, FindingSeverity.Medium], read.Request.Findings!.Select(f => f.Severity));
        Assert.Equal(SuppressionTargetType.Package, read.Request.LocalSuppressions!.Single().TargetType);
    }

    [Fact]
    public async Task UnknownValuesGetTheSafestReading_OrAreMarkedForLeavingOut_AndAreCountedPerValue()
    {
        // Property names are matched in any case, like the rest of the body.
        var read = await Read("""
            {"ProjectSlug":"a","Branch":"main","CommitSha":"x","Source":"Nightly",
             "Findings":[
               {"Ecosystem":"npm","PackageName":"p","PackageVersion":"1","Type":"Vulnerability","ExternalId":"A","Severity":"Blocker"},
               {"Ecosystem":"npm","PackageName":"p","PackageVersion":"1","Type":"Vulnerability","ExternalId":"B","Severity":"Blocker"},
               {"Ecosystem":"npm","PackageName":"p","PackageVersion":"1","Type":"Vulnerability","ExternalId":"C","Severity":99},
               {"Ecosystem":"npm","PackageName":"p","PackageVersion":"1","Type":"Secret","ExternalId":"D","Severity":"High"}],
             "LocalSuppressions":[{"TargetType":"Namespace","TargetValue":"p","Justification":"j"}]}
            """);

        Assert.Null(read.Error);
        var request = read.Request!;
        Assert.Equal(ScanSource.CI, request.Source);
        Assert.Equal([FindingSeverity.Unknown, FindingSeverity.Unknown, FindingSeverity.Unknown, FindingSeverity.High],
            request.Findings!.Select(f => f.Severity));
        Assert.False(Enum.IsDefined(request.Findings![3].Type));
        Assert.True(request.Findings.Take(3).All(f => f.Type == FindingType.Vulnerability));
        Assert.False(Enum.IsDefined(request.LocalSuppressions!.Single().TargetType));

        Assert.Equal(
        [
            "findings[].severity: '99' is not a value this portal knows (1x); read as Unknown.",
            "findings[].severity: 'Blocker' is not a value this portal knows (2x); read as Unknown.",
            "findings[].type: 'Secret' is not a value this portal knows (1x); left out.",
            "localSuppressions[].targetType: 'Namespace' is not a value this portal knows (1x); left out.",
            "source: 'Nightly' is not a value this portal knows (1x); read as CI."
        ], read.Notes.Warnings);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("""{"projectSlug":"a","findings":"nope"}""")]
    [InlineData("""{"projectSlug":["a"]}""")]
    public async Task AnythingElseWrongIsStillAnError(string json)
    {
        var read = await Read(json);
        Assert.Null(read.Request);
        Assert.False(string.IsNullOrWhiteSpace(read.Error));
    }

    [Theory]
    [InlineData(Sha, Sha, true)]
    [InlineData(Sha, "0123456789ABCDEF0123456789ABCDEF01234567", true)]
    [InlineData(Sha, "0123456789ab", true)]
    [InlineData("0123456789ab", Sha, true)]
    [InlineData(Sha, "0123456", true)]
    [InlineData(Sha, "012345", false)]
    [InlineData(Sha, "fedcba9876ab", false)]
    [InlineData(Sha, "", false)]
    [InlineData(Sha, null, false)]
    [InlineData(null, null, false)]
    public void RevisionsMatchWhenEqualOrAnAbbreviationOfEachOther(string? first, string? second, bool expected) =>
        Assert.Equal(expected, ReachabilityRollup.SameRevision(first, second));

    [Fact]
    public void AScanWithoutAVerdictKeepsOneFromTheSameCommitAndClearsAnyOther()
    {
        Finding Verdict(string? revision) => new()
        {
            Reachability = ReachabilityStatus.Reachable, ReachabilityEvidence = ["a -> b"], ReachabilitySourceRevision = revision,
            ReachabilityAnalyzedAt = DateTimeOffset.UtcNow
        };

        var same = Verdict(Sha[..12]);
        ReachabilityRollup.KeepOrClear(same, Sha);
        Assert.Equal(ReachabilityStatus.Reachable, same.Reachability);

        foreach (var stale in new[] { Verdict("ffffffffffff"), Verdict(null) })
        {
            ReachabilityRollup.KeepOrClear(stale, Sha);
            Assert.Null(stale.Reachability);
            Assert.Null(stale.ReachabilityEvidence);
            Assert.Null(stale.ReachabilitySourceRevision);
            Assert.Null(stale.ReachabilityAnalyzedAt);
        }
    }

    [Fact]
    public void ProtectedBranchesAlwaysStartWithTheDefaultBranch_AndAreTrimmedAndDistinct()
    {
        Assert.Equal(["main"], ProtectedBranches.Normalize("main", null));
        Assert.Equal(["main", "develop", "Develop"], ProtectedBranches.Normalize(" main ", ["develop", " main", "Develop", "develop", " "]));

        var project = new Project { DefaultBranch = "main", ProtectedBranches = ["develop"] };
        Assert.Equal(["main", "develop"], project.EffectiveProtectedBranches());
        Assert.True(project.IsProtectedBranch("main"));
        Assert.True(project.IsProtectedBranch("develop"));
        Assert.False(project.IsProtectedBranch("Develop"));
        Assert.False(project.IsProtectedBranch("feature/x"));
        // A project written before the column existed protects its default branch only.
        Assert.Equal(["trunk"], new Project { DefaultBranch = "trunk" }.EffectiveProtectedBranches());

        Assert.Null(ProtectedBranches.Validate(null));
        Assert.Null(ProtectedBranches.Validate(["main", "release/1.0"]));
        Assert.NotNull(ProtectedBranches.Validate(["main", " "]));
        Assert.NotNull(ProtectedBranches.Validate([new string('x', 201)]));
        Assert.NotNull(ProtectedBranches.Validate(Enumerable.Range(0, 21).Select(i => $"b{i}").ToList()));
    }
}
