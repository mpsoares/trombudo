using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class ComplianceReferenceTests
{
    [Theory]
    [InlineData("CVE-2021-23337", "https://nvd.nist.gov/vuln/detail/CVE-2021-23337")]
    [InlineData("GHSA-35jh-r3h4-6jhm", "https://github.com/advisories/GHSA-35jh-r3h4-6jhm")]
    [InlineData("PYSEC-2024-12", null)]
    [InlineData("RUSTSEC-2023-0123", null)]
    [InlineData("MAL-2025-1234", null)]
    [InlineData("OSV-2024-123", null)]
    public void PrintableRegisterLinksPublicAdvisories(string id, string? primary)
    {
        var html = Register(id, SuppressionTargetType.Cve);
        Assert.Contains($"href=\"https://osv.dev/vulnerability/{id}\"", html);
        if (primary is not null) Assert.Contains($"href=\"{primary}\"", html);
        Assert.Contains("rel=\"noopener noreferrer\"", html);
    }

    [Fact]
    public void NonPublicAndMalformedValuesStayText()
    {
        Assert.DoesNotContain("href=", Register("CVE-2021-23337", SuppressionTargetType.Package));
        Assert.DoesNotContain("href=", Register("LicenseRef-Internal", SuppressionTargetType.License));
        Assert.DoesNotContain("href=", Register("MIT OR ISC", SuppressionTargetType.License));
        var html = Register("CVE-2021-23337\"><img>", SuppressionTargetType.Cve);
        Assert.DoesNotContain("href=", html);
        Assert.Contains("&lt;img&gt;", html);
    }

    [Fact]
    public void NoticesLinkSingleSpdxIdsInBothFormats()
    {
        var project = new Project { Slug = "test", Name = "Test" };
        SbomExportRow[] packages = [new("npm", "sample", "1.0", "Apache-2.0", false)];
        var policies = new Dictionary<string, LicenseDecision>();
        var time = DateTimeOffset.UnixEpoch;
        const string url = "https://spdx.org/licenses/Apache-2.0.html";
        Assert.Contains($"href=\"{url}\"", ComplianceReportBuilder.BuildThirdPartyNoticesHtml(project, packages, policies, time));
        Assert.Contains($"[`Apache-2.0`]({url})", ComplianceReportBuilder.BuildThirdPartyNoticesMarkdown(project, packages, policies, time));
    }

    private static string Register(string id, SuppressionTargetType type) =>
        ComplianceReportBuilder.BuildSuppressionsRegisterHtml(
            [new(Guid.Empty, "test", type, id, SuppressionReasonType.Temporary, "reason", SuppressionStatus.Pending,
                "user", null, null, null, DateTimeOffset.UnixEpoch)], DateTimeOffset.UnixEpoch);
}
