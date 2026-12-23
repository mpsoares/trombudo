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

    [Theory]
    [InlineData("x;=1+1;y", "x;'=1+1;y")]
    [InlineData("a\t@SUM(A1)", "a\t'@SUM(A1)")]
    [InlineData("line\n-cmd", "\"line\n'-cmd\"")]
    [InlineData("x;\"=1+1;y", "\"x;'\"\"=1+1;y\"")]
    [InlineData("x;\"\"=1+1", "\"x;'\"\"\"\"=1+1\"")]
    [InlineData("x\t\"=1+1", "\"x\t'\"\"=1+1\"")]
    [InlineData("x\n \"=1+1", "\"x\n' \"\"=1+1\"")]
    [InlineData(" =1+1", "' =1+1")]
    [InlineData("say \"a-b\"; done", "\"say \"\"a-b\"\"; done\"")]
    [InlineData("a;b-c", "a;b-c")]
    public void FormulasAfterAnotherSeparator_AreNeutralized(string version, string expected)
    {
        // Excel splits on ';' in many regions, and then ignores quotes that do not start a field.
        var csv = ComplianceReportBuilder.BuildSbomCsv([new SbomExportRow("nuget", "Pkg", version, "MIT", false)]);

        Assert.Contains($"nuget,Pkg,{expected},Direct,", csv, StringComparison.Ordinal);
    }
}
