using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class CsvExportTests
{
    [Fact]
    public void SbomCsv_NeutralizesFormulas()
    {
        var csv = ComplianceReportBuilder.BuildSbomCsv([new SbomExportRow("nuget", "=1+1", "1.0.0", "@SUM(A1,A2)", false)]);

        Assert.Contains("nuget,'=1+1,1.0.0,Direct,\"'@SUM(A1,A2)\",", csv, StringComparison.Ordinal);
    }

    [Fact]
    public void SuppressionRegisterCsv_NeutralizesFormulasInUserText()
    {
        var csv = ComplianceReportBuilder.BuildSuppressionsRegisterCsv([new SuppressionRegisterRow(
            Guid.NewGuid(), "Global", SuppressionTargetType.Cve, "CVE-1", SuppressionReasonType.NotExploitable,
            "-cmd|' /C calc'!A0", SuppressionStatus.Pending, "+dev@test.example", null, null, null, DateTimeOffset.UnixEpoch)]);

        Assert.Contains(",'-cmd|' /C calc'!A0,'+dev@test.example,", csv, StringComparison.Ordinal);
    }
}
