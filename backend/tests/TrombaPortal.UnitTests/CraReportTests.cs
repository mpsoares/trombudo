using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>The required fields are those of the ENISA glossary 1.8 of 2026-12-21.</summary>
public sealed class CraReportTests
{
    private static CraCase Case(CraCaseKind kind = CraCaseKind.ExploitedVulnerability) => new()
    {
        Kind = kind, Title = "Attack on Product X", AdvisoryId = "CVE-2026-1", Decision = CraDecision.Reportable,
        AwareAt = new(2026, 12, 1, 11, 30, 0, TimeSpan.FromHours(1)),
        Product = new() { Name = "Product X", Manufacturer = "Example GmbH", MemberStates = ["DE", "PT"] },
        Fields = { ["Summary"] = "What happened" }
    };

    private static CraField[] Required(CraCaseKind kind, CraStep step) =>
        [.. CraReport.Fields(Case(kind), step, []).Where(f => f.IsRequired).Select(f => f.Field)];

    [Fact]
    public void EachReport_NamesItsRequiredFields()
    {
        CraField[] warning = [CraField.NotificationType, CraField.Title, CraField.Summary, CraField.Manufacturer, CraField.MemberStates,
            CraField.ProductName, CraField.ProductVersion, CraField.AwareAt];
        Assert.Equal(warning, Required(CraCaseKind.ExploitedVulnerability, CraStep.EarlyWarning));
        Assert.Equal([.. warning, CraField.MaliciousActs], Required(CraCaseKind.SevereIncident, CraStep.EarlyWarning));
        Assert.Equal([CraField.GeneralInformation], Required(CraCaseKind.ExploitedVulnerability, CraStep.Notification));
        Assert.Equal([CraField.GeneralInformation, CraField.InitialAssessment], Required(CraCaseKind.SevereIncident, CraStep.Notification));
        Assert.Equal([CraField.MeasuresTaken, CraField.UserMeasures, CraField.MeasureAvailableAt, CraField.UpdateDetails, CraField.Severity, CraField.Impact],
            Required(CraCaseKind.ExploitedVulnerability, CraStep.FinalReport));
        Assert.Equal([CraField.MeasuresTaken, CraField.UserMeasures, CraField.OngoingMitigation, CraField.Severity, CraField.Impact, CraField.RootCause],
            Required(CraCaseKind.SevereIncident, CraStep.FinalReport));
    }

    [Fact]
    public void WhatThePortalKnows_IsFilledIn_AndTheRestIsNamedAsMissing()
    {
        var fields = CraReport.Fields(Case(), CraStep.EarlyWarning, ["lib 1.0.0", "other 2.0.0"]).ToDictionary(f => f.Field);
        Assert.Equal("CVE-2026-1", fields[CraField.CveId].Value);
        Assert.Equal("lib 1.0.0, other 2.0.0", fields[CraField.ComponentName].Value);
        Assert.Equal("DE, PT", fields[CraField.MemberStates].Value);
        Assert.Equal("2026-12-01 10:30 UTC", fields[CraField.AwareAt].Value);
        Assert.Equal("What happened", fields[CraField.Summary].Value);
        Assert.Equal([CraField.ProductVersion], fields.Values.Where(f => f.IsMissing).Select(f => f.Field));

        var text = CraReport.Text(fields.Values);
        Assert.Contains("Product name: Product X\n", text);
        Assert.Contains("Product version: [missing]", text);
        // An optional field without a value is not worth a line.
        Assert.DoesNotContain("sensitive", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AnIdThatIsNoCve_IsNotOfferedAsOne()
    {
        var item = Case();
        item.AdvisoryId = "GHSA-aaaa-bbbb-cccc";
        Assert.Null(CraReport.Fields(item, CraStep.EarlyWarning, []).Single(f => f.Field == CraField.CveId).Value);
    }

    [Fact]
    public void TypedText_StaysForLaterReports()
    {
        var item = Case();
        item.Fields[nameof(CraField.UserMeasures)] = "Update to 2.0";
        foreach (var step in new[] { CraStep.EarlyWarning, CraStep.Notification, CraStep.FinalReport })
            Assert.Equal("Update to 2.0", CraReport.Fields(item, step, []).Single(f => f.Field == CraField.UserMeasures).Value);
    }

    [Fact]
    public void OnlySomeFields_CanBeTyped_AndEachOfThemHasALimit()
    {
        Assert.False(CraReport.IsTyped(CraField.AwareAt));
        Assert.True(CraReport.IsTyped(CraField.Summary));
        Assert.All(Enum.GetValues<CraField>().Where(CraReport.IsTyped), f => Assert.NotNull(CraReport.MaxLength(f)));
        Assert.False(CraReport.Applies(CraField.RootCause, CraCaseKind.ExploitedVulnerability));
        Assert.False(CraReport.Applies(CraField.UpdateDetails, CraCaseKind.SevereIncident));
    }
}
