namespace TrombaPortal.Infrastructure.Entities;

/// <summary>The lowest severity that raises an alert. <c>KevOnly</c> leaves the severity out of it.</summary>
public enum AdvisoryAlertThreshold { KevOnly, Critical, High, Medium, Low }

/// <summary>When a new vulnerability in a stored inventory raises an alert. At most one row; without one the defaults count.</summary>
public sealed class AdvisoryAlertSettings
{
    public Guid Id { get; set; }
    public AdvisoryAlertThreshold MinAlertSeverity { get; set; } = AdvisoryAlertThreshold.Critical;
    public bool AlertOnKev { get; set; } = true;
    public bool EmailEnabled { get; set; }
    public bool NotifyProjectOwnerEmail { get; set; } = true;
    public bool IncludeThirdPartyProjects { get; set; } = true;
    public string? UpdatedBy { get; set; }
    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public bool Includes(Project project) => project.Origin == ProjectOrigin.FirstParty || IncludeThirdPartyProjects;

    public bool Meets(FindingSeverity severity) => MinAlertSeverity switch
    {
        AdvisoryAlertThreshold.Critical => severity == FindingSeverity.Critical,
        AdvisoryAlertThreshold.High => severity >= FindingSeverity.High,
        AdvisoryAlertThreshold.Medium => severity >= FindingSeverity.Medium,
        AdvisoryAlertThreshold.Low => severity >= FindingSeverity.Low,
        _ => false
    };

    public bool Meets(FindingSeverity severity, bool isKev) =>
        Meets(severity) || isKev && (AlertOnKev || MinAlertSeverity == AdvisoryAlertThreshold.KevOnly);
}

/// <summary>What one alert e-mail is about. The text is made from the findings when the e-mail is sent.</summary>
public sealed class AdvisoryAlertBatch
{
    public Guid Id { get; set; }
    /// <summary>The time of the newest alert in it. Later alerts belong to the next e-mail.</summary>
    public DateTimeOffset CreatedAt { get; set; }
    /// <summary>The owner of the projects, or null for the e-mail contacts.</summary>
    public string? RecipientEmail { get; set; }
    public Guid[] FindingIds { get; set; } = [];
}
