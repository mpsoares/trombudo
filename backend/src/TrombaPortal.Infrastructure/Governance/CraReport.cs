using System.Globalization;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Fields of the reports to the authorities. The names are stored with each case, so never rename one.</summary>
public enum CraField
{
    NotificationType, Title, Summary, Manufacturer, MemberStates, ProductName, ProductVersion, ComponentName, CveId, AwareAt, MaliciousActs,
    GeneralInformation, InitialAssessment, Sensitivity, MeasuresTaken, UserMeasures, MeasureAvailableAt, UpdateDetails, OngoingMitigation,
    Severity, Impact, RootCause, MaliciousActor
}

/// <param name="IsTyped">A person has to type it, because the portal does not know it.</param>
/// <param name="IsMissing">Required for this report and empty.</param>
public sealed record CraReportField(CraField Field, string Label, bool IsTyped, bool IsRequired, int? MaxLength, string? Value, bool IsMissing);

/// <summary>Prepares what a person copies into the reporting platform of ENISA. It never fills in a guess.</summary>
public static class CraReport
{
    /// <summary>The list that <see cref="Definitions"/> follows. Its other fields are all optional and are not offered here.</summary>
    public const string Source = "ENISA glossary 1.8 of 2026-12-21";

    private enum Need { Absent, Optional, Required }

    /// <summary>The needs are those of the early warning, the notification and the final report. A null kind means both.</summary>
    private sealed record Definition(CraField Field, string Label, CraCaseKind? Kind, bool IsTyped, int? MaxLength, params Need[] Needs);

    private const Need A = Need.Absent, O = Need.Optional, R = Need.Required;
    private const CraCaseKind Vulnerability = CraCaseKind.ExploitedVulnerability, Incident = CraCaseKind.SevereIncident;

    private static readonly Definition[] Definitions =
    [
        new(CraField.NotificationType, "Notification type", null, false, null, R, A, A),
        new(CraField.Title, "Title", null, false, 255, R, A, A),
        new(CraField.Summary, "Summary", null, true, 4000, R, A, A),
        new(CraField.Manufacturer, "Manufacturer", null, false, null, R, A, A),
        new(CraField.MemberStates, "Member States where the product is available", null, false, null, R, A, A),
        new(CraField.ProductName, "Product name", null, false, 255, R, A, A),
        new(CraField.ProductVersion, "Product version", null, true, 255, R, A, A),
        new(CraField.ComponentName, "Component", null, false, 255, O, A, A),
        new(CraField.CveId, "CVE ID", Vulnerability, false, 255, O, A, A),
        new(CraField.AwareAt, "Aware since", null, false, null, R, A, A),
        new(CraField.MaliciousActs, "Suspected to be caused by unlawful or malicious acts", Incident, true, 255, R, A, A),
        new(CraField.GeneralInformation, "General information", null, true, 4000, O, R, A),
        new(CraField.InitialAssessment, "Initial assessment", Incident, true, 4000, O, R, A),
        new(CraField.Sensitivity, "How sensitive this information is", null, true, 255, O, O, A),
        new(CraField.MeasuresTaken, "Measures taken", null, true, 2000, O, O, R),
        new(CraField.UserMeasures, "Measures that users can take", null, true, 4000, O, O, R),
        new(CraField.MeasureAvailableAt, "Fix or mitigation available since", Vulnerability, false, null, O, O, R),
        new(CraField.UpdateDetails, "Details of the security update or measure", Vulnerability, true, 2000, O, O, R),
        new(CraField.OngoingMitigation, "Applied and ongoing mitigation", Incident, true, 4000, O, O, R),
        new(CraField.Severity, "Severity", null, true, 4000, O, O, R),
        new(CraField.Impact, "Impact", null, true, 4000, O, O, R),
        new(CraField.RootCause, "Type of threat or root cause", Incident, true, 255, O, O, R),
        new(CraField.MaliciousActor, "Attacker, if known", Vulnerability, true, 100, O, O, O)
    ];

    public static bool IsTyped(CraField field) => Find(field).IsTyped;
    public static string Label(CraField field) => Find(field).Label;
    public static int? MaxLength(CraField field) => Find(field).MaxLength;
    public static bool Applies(CraField field, CraCaseKind kind) => (Find(field).Kind ?? kind) == kind;

    /// <param name="components">The affected packages, with version.</param>
    public static IReadOnlyList<CraReportField> Fields(CraCase item, CraStep step, IEnumerable<string> components)
    {
        var values = new Dictionary<CraField, string?>
        {
            [CraField.NotificationType] = item.Kind == Vulnerability ? "Vulnerability" : "Incident",
            [CraField.Title] = item.Title,
            [CraField.Manufacturer] = item.Product.Manufacturer,
            [CraField.MemberStates] = string.Join(", ", item.Product.MemberStates),
            [CraField.ProductName] = item.Product.Name,
            [CraField.ComponentName] = string.Join(", ", components),
            [CraField.CveId] = item.AdvisoryId is { } id && AdvisoryFindings.IsCve(id) ? id : null,
            [CraField.AwareAt] = Time(item.AwareAt),
            [CraField.MeasureAvailableAt] = Time(item.MeasureAvailableAt)
        };
        return
        [
            .. from d in Definitions
               let need = d.Needs[(int)step]
               where need != Need.Absent && (d.Kind ?? item.Kind) == item.Kind
               let text = d.IsTyped ? item.Fields.GetValueOrDefault(d.Field.ToString()) : values[d.Field]
               let value = string.IsNullOrWhiteSpace(text) ? null : text
               select new CraReportField(d.Field, d.Label, d.IsTyped, need == Need.Required, d.MaxLength, value, need == Need.Required && value is null)
        ];
    }

    public static string Text(IEnumerable<CraReportField> fields) =>
        string.Join('\n', fields.Where(f => f.Value is not null || f.IsMissing).Select(f => $"{f.Label}: {f.Value ?? "[missing]"}"));

    private static string? Time(DateTimeOffset? at) => at?.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    private static Definition Find(CraField field) => Array.Find(Definitions, d => d.Field == field)!;
}
