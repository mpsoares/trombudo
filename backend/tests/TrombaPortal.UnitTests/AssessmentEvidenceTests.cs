using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>P4-08: what a CLI assessment says about itself, dependency scope and lockfile integrity digests.</summary>
public sealed class AssessmentEvidenceTests
{
    private static readonly string Sha512 = new('a', 128);
    private static readonly string Sha384 = new('b', 96);
    private static readonly string Sha256 = new('c', 64);
    private static readonly string Sha1 = new('d', 40);

    [Theory]
    [InlineData("complete", AssessmentStatus.Complete)]
    [InlineData(" Partial ", AssessmentStatus.Partial)]
    [InlineData("FAILED", AssessmentStatus.Failed)]
    public void Status_IsParsedFromTheCliNames(string text, AssessmentStatus expected)
    {
        Assert.True(AssessmentRules.TryParseStatus(text, out var status));
        Assert.Equal(expected, status);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("ok")]
    [InlineData("incomplete")]
    public void AnUnknownStatus_IsNotGuessed(string? text) =>
        Assert.False(AssessmentRules.TryParseStatus(text, out _));

    [Theory]
    [InlineData("full", "full")]
    [InlineData(" Filtered ", "filtered")]
    [InlineData("SPLIT", "split")]
    public void ViewKind_IsAClosedVocabulary(string text, string expected)
    {
        Assert.True(AssessmentRules.TryParseViewKind(text, out var kind));
        Assert.Equal(expected, kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("summary")]
    [InlineData(null)]
    public void AnUnknownViewKind_IsRejected(string? text) =>
        Assert.False(AssessmentRules.TryParseViewKind(text, out _));

    [Theory]
    [InlineData(null, null, false)]
    [InlineData(AssessmentStatus.Complete, "full", false)]
    [InlineData(AssessmentStatus.Complete, null, false)]
    [InlineData(null, "full", false)]
    [InlineData(AssessmentStatus.Partial, "full", true)]
    [InlineData(AssessmentStatus.Failed, null, true)]
    [InlineData(AssessmentStatus.Complete, "filtered", true)]
    [InlineData(null, "split", true)]
    public void AnAssessmentIsIncomplete_WhenPartialFailedOrALeftOutView(AssessmentStatus? status, string? view, bool expected) =>
        Assert.Equal(expected, AssessmentRules.IsIncomplete(status, view));

    [Theory]
    [InlineData(null, false, DependencyScope.Production)]
    [InlineData(false, false, DependencyScope.Production)]
    [InlineData(true, false, DependencyScope.Dev)]
    [InlineData(null, true, DependencyScope.Test)]
    [InlineData(true, true, DependencyScope.Test)]
    [InlineData(false, true, DependencyScope.Test)]
    public void Scope_TreatsAnUnknownAsProduction_AndTestAsTheStrongestClaim(bool? isDev, bool isTest, DependencyScope expected) =>
        Assert.Equal(expected, AssessmentRules.Classify(isDev, isTest));

    [Theory]
    [InlineData("SHA-512", 128, "SHA-512")]
    [InlineData("sha512", 128, "SHA-512")]
    [InlineData("SHA-384", 96, "SHA-384")]
    [InlineData("sha256", 64, "SHA-256")]
    [InlineData("SHA-1", 40, "SHA-1")]
    [InlineData("sha1", 40, "SHA-1")]
    public void Hashes_AcceptTheCycloneDxAndLockfileSpellings(string algorithm, int length, string canonicalName)
    {
        var digest = new string('A', length);
        Assert.True(AssessmentRules.TryNormalizeHash(algorithm, digest, out var canonical));
        // The stored form is canonical and lowercase, so the same digest never appears twice in different spellings.
        Assert.Equal($"{canonicalName}:{new string('a', length)}", canonical);
    }

    [Theory]
    [InlineData("SHA-512", 64)] // right algorithm, SHA-256-length digest
    [InlineData("SHA-256", 128)]
    [InlineData("SHA-1", 39)]
    [InlineData("MD5", 32)]
    [InlineData("", 64)]
    [InlineData(null, 64)]
    public void AHashWithTheWrongAlgorithmOrLength_IsRejected(string? algorithm, int length) =>
        Assert.False(AssessmentRules.TryNormalizeHash(algorithm, new string('a', length), out _));

    [Fact]
    public void ADigestThatIsNotHex_IsRejected() =>
        Assert.False(AssessmentRules.TryNormalizeHash("SHA-256", new string('z', 64), out _));

    [Fact]
    public void SplitHash_ReturnsTheAlgorithmAndTheDigest()
    {
        var (algorithm, content) = AssessmentRules.SplitHash($"SHA-256:{Sha256}");
        Assert.Equal("SHA-256", algorithm);
        Assert.Equal(Sha256, content);
    }

    // ---- request validation

    [Fact]
    public void ValidateRejectsEachBadAssessmentFieldByName()
    {
        var problems = AssessmentEvidence.Validate(new AssessmentInput(
                Status: "done",
                SourceRevision: "abc123",
                ReportView: new ReportViewInput("weird", Total: -1, Visible: -2)))
            .Select(p => p.Field)
            .Order()
            .ToArray();

        Assert.Equal(
            new[] { "Assessment.ReportView.Kind", "Assessment.ReportView.Total", "Assessment.ReportView.Visible", "Assessment.SourceRevision", "Assessment.Status" },
            problems);
    }

    [Fact]
    public void ValidateAcceptsAnAbsentOrWellFormedAssessment()
    {
        Assert.Empty(AssessmentEvidence.Validate(null));
        Assert.Empty(AssessmentEvidence.Validate(new AssessmentInput()));
        Assert.Empty(AssessmentEvidence.Validate(new AssessmentInput(
            "run-1", new string('a', 40), "partial", new ReportViewInput("filtered", 10, 4, ["severity>=high"]))));
        Assert.Empty(AssessmentEvidence.Validate(new AssessmentInput(SourceRevision: new string('F', 64))));
    }

    [Fact]
    public void ValidatePackageNamesTheBadDigestByIndex()
    {
        var package = new ScanPackageInput("npm", "lib", "1.0.0", Hashes:
        [
            new PackageHashInput("SHA-256", Sha256),
            new PackageHashInput("SHA-256", "short"),
            new PackageHashInput("MD5", new string('a', 32)),
        ]);

        Assert.Equal(new[] { "Hashes[1]", "Hashes[2]" }, AssessmentEvidence.ValidatePackage(package).Select(p => p.Field));
    }

    [Fact]
    public void ValidatePackageCapsHowManyDigestsOnePackageCanSend()
    {
        var many = Enumerable.Range(0, AssessmentEvidence.MaxHashesPerPackage * 2 + 1)
            .Select(i => new PackageHashInput("SHA-256", i.ToString("x").PadLeft(64, '0')))
            .ToList();

        var problem = Assert.Single(AssessmentEvidence.ValidatePackage(new ScanPackageInput("npm", "lib", "1.0.0", Hashes: many)));
        Assert.Equal("Hashes", problem.Field);
    }

    // ---- normalisation

    [Fact]
    public void Normalize_ReturnsNothingForAScanThatSaidNothingAboutItsAssessment()
    {
        Assert.Null(AssessmentEvidence.Normalize(null));
        Assert.Null(AssessmentEvidence.Normalize(new AssessmentInput()));
        Assert.Null(AssessmentEvidence.Normalize(new AssessmentInput(Id: "   ")));
    }

    [Fact]
    public void Normalize_BoundsFreeTextAndLowercasesTheRevision()
    {
        var normalized = AssessmentEvidence.Normalize(new AssessmentInput(
            Id: new string('x', 500),
            SourceRevision: new string('A', 40),
            Status: "Partial",
            ReportView: new ReportViewInput("Filtered", 100, 7, Enumerable.Range(0, 50).Select(i => $"f{i}").ToList(), "team-a")))!;

        Assert.Equal(200, normalized.Id!.Length);
        Assert.Equal(new string('a', 40), normalized.SourceRevision);
        Assert.Equal(AssessmentStatus.Partial, normalized.Status);
        Assert.Equal("filtered", normalized.ViewKind);
        Assert.Equal(100, normalized.ViewTotal);
        Assert.Equal(7, normalized.ViewVisible);
        Assert.Equal(AssessmentEvidence.MaxFilters, normalized.ViewFilters!.Length);
        Assert.Equal("team-a", normalized.ViewSplitKey);
        Assert.True(normalized.Incomplete);
        Assert.False(normalized.KeepsInventory);
    }

    [Fact]
    public void OnlyAFailedAssessment_KeepsThePreviousInventory()
    {
        var failed = AssessmentEvidence.Normalize(new AssessmentInput(Status: "failed"))!;
        var partial = AssessmentEvidence.Normalize(new AssessmentInput(Status: "partial"))!;
        var filtered = AssessmentEvidence.Normalize(new AssessmentInput(ReportView: new ReportViewInput("filtered")))!;

        Assert.True(failed.KeepsInventory);
        Assert.True(failed.Incomplete);
        Assert.False(partial.KeepsInventory);
        Assert.True(partial.Incomplete);
        Assert.False(filtered.KeepsInventory);
        Assert.True(filtered.Incomplete);
    }

    [Fact]
    public void NormalizeScope_StoresDistinctSortedCanonicalDigests_AndNothingWhenThereIsNothing()
    {
        Assert.Null(AssessmentEvidence.NormalizeScope(new ScanPackageInput("npm", "lib", "1.0.0")));

        var scope = AssessmentEvidence.NormalizeScope(new ScanPackageInput("npm", "lib", "1.0.0",
            IsDev: true, Excluded: true, ExcludedBy: "  npm:lib*  ",
            Hashes:
            [
                new PackageHashInput("sha512", Sha512.ToUpperInvariant()),
                new PackageHashInput("SHA-512", Sha512),
                new PackageHashInput("sha1", Sha1),
            ]))!;

        Assert.True(scope.IsDev);
        Assert.True(scope.Excluded);
        Assert.Equal("npm:lib*", scope.ExcludedBy);
        Assert.Equal(new[] { $"SHA-1:{Sha1}", $"SHA-512:{Sha512}" }, scope.Hashes);
    }

    [Fact]
    public void AnExclusionPattern_IsOnlyKeptForAnExcludedPackage()
    {
        var scope = AssessmentEvidence.NormalizeScope(new ScanPackageInput("npm", "lib", "1.0.0", IsDev: false, ExcludedBy: "npm:lib*"))!;

        Assert.False(scope.Excluded);
        Assert.Null(scope.ExcludedBy);
    }

    [Fact]
    public void DigestsOfEveryAlgorithm_AreKept()
    {
        var scope = AssessmentEvidence.NormalizeScope(new ScanPackageInput("npm", "lib", "1.0.0", Hashes:
        [
            new PackageHashInput("SHA-384", Sha384),
            new PackageHashInput("SHA-256", Sha256),
        ]))!;

        Assert.Equal(2, scope.Hashes!.Length);
        Assert.Contains(scope.Hashes, h => h.StartsWith("SHA-384:", StringComparison.Ordinal));
        Assert.Contains(scope.Hashes, h => h.StartsWith("SHA-256:", StringComparison.Ordinal));
    }

    // ---- merging a package listed twice

    private static NormalizedPackageScope Scope(bool? isDev = null, bool test = false, bool excluded = false, params string[] hashes) =>
        new(isDev, test, excluded, excluded ? "npm:x" : null, hashes.Length == 0 ? null : hashes);

    [Fact]
    public void ADuplicateCannotMakeAProductionPackageLookLikeDev()
    {
        var merged = AssessmentEvidence.Merge(Scope(isDev: true), Scope(isDev: false))!;
        Assert.False(merged.IsDev);
        Assert.Equal(DependencyScope.Production, AssessmentRules.Classify(merged.IsDev, merged.IsTestProject));
    }

    [Fact]
    public void ADuplicateThatSaysNothing_MakesTheOtherOnesDevClaimUnknown()
    {
        var merged = AssessmentEvidence.Merge(Scope(isDev: true), null);
        // Unknown counts as production, so a dev claim needs every entry to agree. Nothing left to store means production.
        Assert.Equal(DependencyScope.Production, AssessmentRules.Classify(merged?.IsDev, merged?.IsTestProject ?? false));
    }

    [Fact]
    public void TwoDevEntries_StayDev()
    {
        var merged = AssessmentEvidence.Merge(Scope(isDev: true), Scope(isDev: true))!;
        Assert.True(merged.IsDev);
    }

    [Fact]
    public void ATestClaimNeedsEveryEntryToAgree()
    {
        Assert.True(AssessmentEvidence.Merge(Scope(test: true), Scope(test: true))!.IsTestProject);
        var mixed = AssessmentEvidence.Merge(Scope(test: true), Scope(isDev: true));
        Assert.Equal(DependencyScope.Production, AssessmentRules.Classify(mixed?.IsDev, mixed?.IsTestProject ?? false));
    }

    [Fact]
    public void ExcludedNeedsEveryEntryToAgree_SoADuplicateCannotQuietlyExemptAPackage()
    {
        Assert.True(AssessmentEvidence.Merge(Scope(excluded: true), Scope(excluded: true))!.Excluded);
        Assert.False(AssessmentEvidence.Merge(Scope(excluded: true), Scope(isDev: false))!.Excluded);
        Assert.False(AssessmentEvidence.Merge(Scope(excluded: true), null)?.Excluded ?? false);
    }

    [Fact]
    public void MergedDigests_AreUnionedAndCapped()
    {
        var a = Scope(hashes: Enumerable.Range(0, 6).Select(i => $"SHA-1:{i.ToString("x").PadLeft(40, '0')}").ToArray());
        var b = Scope(hashes: Enumerable.Range(4, 6).Select(i => $"SHA-1:{i.ToString("x").PadLeft(40, '0')}").ToArray());

        var merged = AssessmentEvidence.Merge(a, b)!;

        Assert.Equal(AssessmentEvidence.MaxHashesPerPackage, merged.Hashes!.Length);
        Assert.Equal(merged.Hashes.Order(StringComparer.Ordinal), merged.Hashes);
    }
}
