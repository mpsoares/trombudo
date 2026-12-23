using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class PackagePermissionTests
{
    private static readonly Guid Project = Guid.NewGuid();

    private static PackageDecision Rule(PackageDecisionKind kind, string name, string? version = null, Guid? project = null,
        params string[] licenses) => new()
        {
            Id = Guid.NewGuid(), Ecosystem = "nuget", NamePattern = name, VersionPattern = version, ProjectId = project,
            Decision = kind, LicensesAtReview = licenses, ReviewedBy = "auditor"
        };

    private static LicenseRuleSet Licenses(params (string Id, LicenseDecision Decision)[] rules) => LicenseRuleSet.Build(
        rules.Select(r => new LicensePolicy { SpdxId = r.Id, Decision = r.Decision }), Project);

    private static PackagePermissionResult Decide(string? license, LicenseRuleSet rules, params PackageDecision[] decisions) =>
        PackagePermission.Decide("nuget", "Acme.Grid", "2.1.0", license, Project, decisions, rules);

    [Theory]
    [InlineData("nuget", "DevExpress.*", null, "nuget", "devexpress.Xpo", "26.1.3", true)]
    [InlineData("nuget", "DevExpress.*", null, "nuget", "DevExpressExtra", "1.0", false)]
    [InlineData("nuget", "DevExpress.*", null, "npm", "DevExpress.Xpo", "1.0", false)]
    [InlineData("npm", "@Acme/*", null, "npm", "@acme/ui", "1.0", false)]
    [InlineData("npm", "@acme/*", null, "npm", "@acme/ui", "1.0", true)]
    [InlineData("nuget", "Acme.?rid", null, "nuget", "Acme.Grid", "1.0", true)]
    [InlineData("nuget", "Acme.Grid", "24.1.*", "nuget", "Acme.Grid", "24.1.7", true)]
    [InlineData("nuget", "Acme.Grid", "24.1.*", "nuget", "Acme.Grid", "24.10.7", false)]
    [InlineData("nuget", "Acme.Grid", "2.0.0", "nuget", "Acme.Grid", "2.0.0", true)]
    [InlineData("nuget", "Acme.Grid", "2.0.0", "nuget", "Acme.Grid", "2.0.0.1", false)]
    public void Selector_MatchesLikeTheCli(string ruleEco, string pattern, string? versions, string eco, string name, string version, bool expected) =>
        Assert.Equal(expected, new PackageSelector(ruleEco, pattern, versions).Matches(eco, name, version));

    [Theory]
    [InlineData("nuget", "DevExpress.*", null, true)]
    [InlineData("npm", "@acme/*", "2.*", true)]
    [InlineData("nuget", "*", null, false)]
    [InlineData("nuget", ".*", null, false)]
    [InlineData("nuget", "Dev Express", null, false)]
    [InlineData("pypi", "django", null, false)]
    [InlineData("nuget", "Acme", "*", false)]
    [InlineData("nuget", "Acme", "1.x.*", false)]
    [InlineData("nuget", "Acme", "1.?", false)]
    [InlineData("nuget", "", null, false)]
    public void Selector_NeedsALiteralPrefixAndAPlainVersion(string eco, string pattern, string? version, bool valid) =>
        Assert.Equal(valid, new PackageSelector(eco, pattern, version).Validate().Count == 0);

    [Theory]
    [InlineData(null, null, "X", "X")]
    [InlineData("UNKNOWN", "unknown", "X", "X")]
    [InlineData("NOASSERTION", null, "X", "X")]
    [InlineData("UNKNOWN", "MIT", "X", "X")]
    [InlineData("UNKNOWN", "MIT", null, "MIT")]
    [InlineData("ISC", "MIT", "X", "ISC")]
    [InlineData("UNLICENSED", null, "X", "UNLICENSED")]
    [InlineData("SEE LICENSE IN LICENSE.md", null, "X", "SEE LICENSE IN LICENSE.md")]
    [InlineData("UNKNOWN", null, null, "UNKNOWN")]
    [InlineData(" ", null, null, null)]
    public void EffectiveLicense_FillsOnlyAMissingLicense(string? dependency, string? package, string? identified, string? expected) =>
        Assert.Equal(expected, EffectiveLicense.Resolve(dependency, package, identified));

    [Fact]
    public void Identification_PrefersTheMoreSpecificRule()
    {
        LicenseIdentificationRule R(string name, string? version, string license) =>
            new() { Ecosystem = "nuget", NamePattern = name, VersionPattern = version, LicenseId = license };
        LicenseIdentificationRule[] rules =
            [R("Acme.*", null, "A"), R("Acme.Gr*", null, "B"), R("Acme.*", "2.*", "C"), R("Acme.Grid", null, "D"), R("Acme.Grid", "2.1.0", "E")];
        Assert.Equal("E", EffectiveLicense.Identify(rules, "nuget", "Acme.Grid", "2.1.0")?.LicenseId);
        Assert.Equal("D", EffectiveLicense.Identify(rules, "nuget", "acme.grid", "3.0")?.LicenseId);
        Assert.Equal("C", EffectiveLicense.Identify(rules, "nuget", "Acme.Green", "2.0")?.LicenseId);
        Assert.Equal("B", EffectiveLicense.Identify(rules, "nuget", "Acme.Green", "3.0")?.LicenseId);
        Assert.Null(EffectiveLicense.Identify(rules, "npm", "Acme.Grid", "2.1.0"));
    }

    [Fact]
    public void ANewPackageWithAnApprovedLicense_IsPermitted_ButStillNeedsReview()
    {
        var result = Decide("MIT", Licenses(("MIT", LicenseDecision.Approved)));
        Assert.Equal(PackagePermissionDecision.Approved, result.Decision);
        Assert.Equal(PackagePermissionSource.License, result.DecidedBy);
        Assert.Equal(PackageAuditStatus.Pending, result.AuditStatus);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("UNKNOWN")]
    [InlineData("UNLICENSED")]
    [InlineData("Zlib")]
    [InlineData("MIT AND Zlib")]
    [InlineData("MPL-2.0")]
    public void AnythingNotDecided_IsPending(string? license)
    {
        var result = Decide(license, Licenses(("MIT", LicenseDecision.Approved), ("MPL-2.0", LicenseDecision.ReviewRequired)));
        Assert.Equal(PackagePermissionDecision.Pending, result.Decision);
        Assert.Equal(PackageAuditStatus.Pending, result.AuditStatus);
    }

    [Theory]
    [InlineData("MIT OR GPL-3.0-only", PackagePermissionDecision.Approved)]
    [InlineData("MIT AND GPL-3.0-only", PackagePermissionDecision.Denied)]
    [InlineData("(MIT AND ISC)", PackagePermissionDecision.Approved)]
    [InlineData("GPL-3.0", PackagePermissionDecision.Denied)]
    public void LicenseExpressions_FollowTheSpdxRules(string license, PackagePermissionDecision expected) =>
        Assert.Equal(expected, Decide(license, Licenses(("MIT", LicenseDecision.Approved), ("ISC", LicenseDecision.Approved),
            ("GPL-3.0", LicenseDecision.Denied))).Decision);

    [Fact]
    public void APackageDecision_BeatsTheLicenseRule()
    {
        var rules = Licenses(("MIT", LicenseDecision.Approved), ("GPL-3.0-only", LicenseDecision.Denied));
        Assert.Equal(PackagePermissionDecision.Denied, Decide("MIT", rules, Rule(PackageDecisionKind.Denied, "Acme.*")).Decision);
        var approved = Decide("GPL-3.0-only", rules, Rule(PackageDecisionKind.Approved, "Acme.Grid", licenses: "GPL-3.0-only"));
        Assert.Equal(PackagePermissionDecision.Approved, approved.Decision);
        Assert.Equal(PackagePermissionSource.Package, approved.DecidedBy);
        Assert.Equal(PackageAuditStatus.Approved, approved.AuditStatus);
    }

    [Fact]
    public void DeniedWinsWithinAScope_AndTheProjectWinsOverAll()
    {
        var none = Licenses();
        var globalDeny = Rule(PackageDecisionKind.Denied, "Acme.*");
        var globalApprove = Rule(PackageDecisionKind.Approved, "Acme.Grid", licenses: "MIT");
        var projectApprove = Rule(PackageDecisionKind.Approved, "Acme.Grid", project: Project, licenses: "MIT");
        var otherProject = Rule(PackageDecisionKind.Approved, "Acme.Grid", project: Guid.NewGuid(), licenses: "MIT");
        Assert.Equal(PackagePermissionDecision.Denied, Decide("MIT", none, globalApprove, globalDeny).Decision);
        Assert.Equal(PackagePermissionDecision.Denied, Decide("MIT", none, globalDeny, otherProject).Decision);
        Assert.Equal(PackagePermissionDecision.Approved, Decide("MIT", none, globalDeny, projectApprove).Decision);
    }

    [Fact]
    public void AnApproval_StopsApplyingWhenTheLicenseChanges_ButADenialDoesNot()
    {
        var rules = Licenses(("GPL-3.0-only", LicenseDecision.Denied));
        var approval = Rule(PackageDecisionKind.Approved, "Acme.*", licenses: ["MIT", "UNKNOWN"]);
        Assert.Equal(PackageAuditStatus.Approved, Decide("mit", rules, approval).AuditStatus);
        Assert.Equal(PackageAuditStatus.Approved, Decide(null, rules, approval).AuditStatus);
        var changed = Decide("GPL-3.0-only", rules, approval);
        Assert.Equal(PackagePermissionDecision.Denied, changed.Decision);
        Assert.Equal(PackageAuditStatus.Pending, changed.AuditStatus);
        Assert.Equal(PackageAuditStatus.Denied, Decide("ISC", rules, Rule(PackageDecisionKind.Denied, "Acme.*", licenses: "MIT")).AuditStatus);
    }

    [Fact]
    public void ARevokedDecision_HasNoEffect()
    {
        var revoked = Rule(PackageDecisionKind.Denied, "Acme.*");
        revoked.RevokedAt = DateTimeOffset.UtcNow;
        Assert.Equal(PackagePermissionDecision.Pending, Decide("MIT", Licenses(), revoked).Decision);
    }

    [Fact]
    public void AProjectLicenseRule_BeatsTheGlobalOne()
    {
        var rules = LicenseRuleSet.Build(
            [new LicensePolicy { SpdxId = "MIT", Decision = LicenseDecision.Denied },
             new LicensePolicy { SpdxId = "mit", ProjectId = Project, Decision = LicenseDecision.Approved },
             new LicensePolicy { SpdxId = "MIT", ProjectId = Guid.NewGuid(), Decision = LicenseDecision.ReviewRequired }], Project);
        Assert.Equal(PackagePermissionDecision.Approved, Decide("MIT", rules).Decision);
    }
}
