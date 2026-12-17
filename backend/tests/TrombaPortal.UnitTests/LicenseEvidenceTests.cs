using System.Security.Cryptography;
using System.Text;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class LicenseEvidenceTests
{
    private static ScanPackageInput Pkg(
        IReadOnlyList<string>? obligations = null,
        LicenseCurationInput? curation = null,
        string? licenseText = null,
        string? noticeText = null,
        string? source = null) =>
        new("npm", "lib", "1.0.0", License: "MIT", LicenseSource: source, Obligations: obligations, Curation: curation,
            LicenseText: licenseText, NoticeText: noticeText);

    [Fact]
    public void TheObligationSet_IsTheSevenTheCliDefines_InCanonicalOrder() =>
        Assert.Equal(
            ["attribution", "include-notice", "disclose-source", "dynamic-linking", "network-copyleft", "commercial-review", "manual-review"],
            LicenseObligations.All.Select(o => o.Id));

    [Theory]
    [InlineData("attribution", "attribution")]
    [InlineData(" Include-Notice ", "include-notice")]
    [InlineData("DISCLOSE_SOURCE", "disclose-source")]
    public void Obligations_ParseIgnoringCaseSpaceAndUnderscores(string text, string expected)
    {
        Assert.True(LicenseObligations.TryParse(text, out var id));
        Assert.Equal(expected, id);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("copyleft")]
    [InlineData("attribution,include-notice")]
    public void Obligations_RejectAnythingElse(string? text) => Assert.False(LicenseObligations.TryParse(text, out _));

    [Fact]
    public void Validation_NamesTheExactEntryThatIsWrong()
    {
        var errors = LicenseEvidence.Validate(Pkg(obligations: ["attribution", "bogus", "manual-review", "nope"])).ToList();
        Assert.Equal(["Obligations[1]", "Obligations[3]"], errors.Select(e => e.Field));
    }

    [Fact]
    public void Validation_RejectsBadStatusDatesAndWhen()
    {
        var curation = new LicenseCurationInput("approved", ReviewBy: "17/12/2026", Expires: "2026-13-40", When: "sometimes");
        var fields = LicenseEvidence.Validate(Pkg(curation: curation)).Select(e => e.Field).ToList();
        Assert.Equal(["Curation.Status", "Curation.ReviewBy", "Curation.Expires", "Curation.When"], fields);
    }

    [Fact]
    public void Validation_AcceptsWhatTheCliSends()
    {
        var curation = new LicenseCurationInput("Curated", "UNKNOWN", "lockfile", "nuget:DevExpress.*", "24.1.*", ".tromba/licenses.yaml",
            "LicenseRef-DevExpress-Commercial", "unknown-only", "Reviewed the EULA", "reviewer@example.com", "SEC-123", "2027-06-30", "2028-01-01");
        Assert.Empty(LicenseEvidence.Validate(Pkg(obligations: ["commercial-review"], curation: curation)));
        Assert.Empty(LicenseEvidence.Validate(Pkg()));
    }

    [Fact]
    public void Validation_CapsHowManyObligationsOnePackageCanSend() =>
        Assert.Contains(LicenseEvidence.Validate(Pkg(obligations: Enumerable.Repeat("attribution", 33).ToList())),
            e => e.Field == "Obligations");

    [Fact]
    public void Normalize_ReturnsNull_WhenTheUploadCarriedNoEvidence() => Assert.Null(LicenseEvidence.Normalize(Pkg()));

    [Fact]
    public void Normalize_OrdersAndDeduplicatesObligations_AndParsesTheCurationDates()
    {
        var evidence = LicenseEvidence.Normalize(Pkg(
            obligations: ["manual-review", "Attribution", "attribution", "disclose-source"],
            curation: new LicenseCurationInput("overdue", Reason: "  because  ", ReviewBy: "2026-01-31", Expires: "2027-02-03", When: "ALWAYS"),
            source: " lockfile ")) ?? throw new Xunit.Sdk.XunitException("expected evidence");

        Assert.Equal(["attribution", "disclose-source", "manual-review"], evidence.Obligations!);
        Assert.Equal("lockfile", evidence.LicenseSource);
        Assert.Equal(LicenseCurationStatus.Overdue, evidence.Curation!.Status);
        Assert.Equal("because", evidence.Curation.Reason);
        Assert.Equal(new DateOnly(2026, 1, 31), evidence.Curation.ReviewBy);
        Assert.Equal(new DateOnly(2027, 2, 3), evidence.Curation.Expires);
        Assert.Equal("always", evidence.Curation.When);
    }

    [Fact]
    public void Normalize_BoundsFreeText_InsteadOfRejectingTheUpload()
    {
        var long1500 = new string('x', 1500);
        var evidence = LicenseEvidence.Normalize(Pkg(curation: new LicenseCurationInput("curated", Reason: long1500, Author: long1500, Package: long1500)))!;
        Assert.Equal(1000, evidence.Curation!.Reason!.Length);
        Assert.Equal(200, evidence.Curation.Author!.Length);
        Assert.Equal(500, evidence.Curation.Rule!.Length);
    }

    [Fact]
    public void Text_HashesTheSameWhateverTheLineEndingsOrTrailingWhitespace()
    {
        var unix = LicenseEvidence.NormalizeText("MIT License\n\nPermission is hereby granted\n", out _);
        var windows = LicenseEvidence.NormalizeText("MIT License\r\n\r\nPermission is hereby granted\r\n\r\n  ", out _);
        var oldMac = LicenseEvidence.NormalizeText("﻿MIT License\r\rPermission is hereby granted", out _);

        Assert.Equal(unix!.Sha256, windows!.Sha256);
        Assert.Equal(unix.Sha256, oldMac!.Sha256);
        Assert.Equal("MIT License\n\nPermission is hereby granted", unix.Content);
    }

    [Fact]
    public void Text_HashIsThePlainSha256OfTheNormalizedUtf8()
    {
        var text = LicenseEvidence.NormalizeText("abc\r\n", out _)!;
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", text.Sha256);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("abc"))).ToLowerInvariant(), text.Sha256);
        Assert.Equal(3, text.SizeBytes);
    }

    [Fact]
    public void Text_RemovesNulCharacters_ThatPostgresCannotStore()
    {
        var text = LicenseEvidence.NormalizeText("Lic\0ense\0 text", out var tooLarge)!;
        Assert.False(tooLarge);
        Assert.Equal("License text", text.Content);
    }

    [Fact]
    public void Text_ReplacesInvalidUtf16_SoTheDatabaseDoesNotRejectIt()
    {
        var text = LicenseEvidence.NormalizeText("bad \uD800 surrogate", out _)!;
        Assert.DoesNotContain('\uD800', text.Content);
        Assert.Equal(Encoding.UTF8.GetByteCount(text.Content), text.SizeBytes);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \r\n  ")]
    [InlineData("\0\0")]
    public void Text_BlankIsNoText(string? blank)
    {
        Assert.Null(LicenseEvidence.NormalizeText(blank, out var tooLarge));
        Assert.False(tooLarge);
    }

    [Fact]
    public void Text_OverTheCap_IsNotStoredAndIsFlagged_NeverCutInHalf()
    {
        var atCap = new string('a', LicenseEvidence.MaxTextBytes);
        Assert.NotNull(LicenseEvidence.NormalizeText(atCap, out var atCapTooLarge));
        Assert.False(atCapTooLarge);

        Assert.Null(LicenseEvidence.NormalizeText(atCap + "a", out var tooLarge));
        Assert.True(tooLarge);

        // The cap is on bytes, not characters.
        Assert.Null(LicenseEvidence.NormalizeText(new string('é', LicenseEvidence.MaxTextBytes / 2 + 1), out var multiByte));
        Assert.True(multiByte);
    }

    [Fact]
    public void OversizedTexts_AreCountedSoTheUploadIsToldAboutThem()
    {
        var big = new string('a', LicenseEvidence.MaxTextBytes + 1);
        var evidence = LicenseEvidence.Normalize(Pkg(licenseText: big, noticeText: big))!;
        Assert.Equal(2, evidence.OversizedTexts);
        Assert.Null(evidence.LicenseText);
        Assert.Null(evidence.NoticeText);
    }

    [Fact]
    public void Merge_KeepsTheCurationThatNeedsMostAttention_AndUnionsObligations()
    {
        var curated = LicenseEvidence.Normalize(Pkg(["attribution"], new LicenseCurationInput("curated"), source: "lockfile"));
        var conflict = LicenseEvidence.Normalize(Pkg(["disclose-source"], new LicenseCurationInput("conflict")));
        var preserved = LicenseEvidence.Normalize(Pkg(null, new LicenseCurationInput("preserved")));
        var none = LicenseEvidence.Normalize(Pkg(["manual-review"]));

        var merged = LicenseEvidence.Merge(LicenseEvidence.Merge(curated, conflict), preserved)!;
        Assert.Equal(LicenseCurationStatus.Conflict, merged.Curation!.Status);
        Assert.Equal(["attribution", "disclose-source"], merged.Obligations!);
        Assert.Equal("lockfile", merged.LicenseSource);

        // Order must not matter: combining never makes a package look better than either entry did.
        Assert.Equal(LicenseCurationStatus.Conflict, LicenseEvidence.Merge(conflict, curated)!.Curation!.Status);
        Assert.Equal(LicenseCurationStatus.Expired, LicenseEvidence.Merge(
            LicenseEvidence.Normalize(Pkg(curation: new LicenseCurationInput("overdue"))),
            LicenseEvidence.Normalize(Pkg(curation: new LicenseCurationInput("expired"))))!.Curation!.Status);
        Assert.Equal(["attribution", "manual-review"], LicenseEvidence.Merge(curated, none)!.Obligations!);
        Assert.Same(curated, LicenseEvidence.Merge(curated, null));
        Assert.Same(curated, LicenseEvidence.Merge(null, curated));
    }
}
