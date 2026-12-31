using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>The recommended version has to fix every finding of the package, so it is the highest of the fixed versions.</summary>
public sealed class RemediationTargetVersionTests
{
    [Theory]
    [InlineData("4.8.1.2", "4.8.1.1", "4.8.1.2")] // NuGet has a fourth number.
    [InlineData("2.0.0-beta.10", "2.0.0-beta.2", "2.0.0-beta.10")]
    [InlineData("2.0.0-rc.1", "2.0.0-beta.9", "2.0.0-rc.1")]
    [InlineData("2.0.0", "2.0.0-rc.1", "2.0.0")]
    [InlineData("v1.10.0", "v1.9.0", "v1.10.0")]
    [InlineData("1.10.0", "v1.9.0", "1.10.0")]
    [InlineData("1.2.0", "unknown", "1.2.0")]
    public void Plan_RecommendsTheHighestFixedVersion(string expected, params string[] fixedVersions)
    {
        foreach (var order in new[] { fixedVersions, [.. fixedVersions.Reverse()] })
        {
            var plan = RemediationPlanBuilder.Build([.. order.Select(Finding)]);
            Assert.Equal(expected, Assert.Single(plan.Items).TargetFix);
        }
    }

    private static ReportTechnicalFinding Finding(string fixedVersion) => new(
        Guid.NewGuid(), Guid.NewGuid(), "demo", "Demo", "nuget", "Lib", "1.0.0", null, "Vulnerability", "CVE-" + fixedVersion, "High", "Open", fixedVersion,
        null, false, "unknown", null, false, false, false, "Production", null, null, null, null, null, null, DateTimeOffset.UtcNow);
}
