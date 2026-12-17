using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// The one place that maps the portal's suppression <see cref="SuppressionReasonType"/> to the Tromba CLI's VEX
/// <c>kind</c>. Policy sync, the suppression APIs, the register export and CLI import all go through it, so the two
/// vocabularies cannot drift apart. The CLI keeps its own copy (<c>PortalClient.MapReasonToKind/MapKindToReason</c>);
/// <c>SuppressionTaxonomyTests</c> pins the table that both sides must agree on.
/// </summary>
public static class SuppressionTaxonomy
{
    public const string FalsePositive = "false-positive";
    public const string NotAffected = "not-affected";
    public const string Mitigated = "mitigated";
    public const string RiskAccepted = "risk-accepted";

    public static IReadOnlyList<(SuppressionReasonType Reason, string VexKind, string Meaning)> Mappings { get; } =
    [
        (SuppressionReasonType.FalsePositive, FalsePositive, "The advisory does not apply to this package."),
        (SuppressionReasonType.NotExploitable, NotAffected, "The package is affected on paper, but the vulnerable code cannot be exploited here."),
        (SuppressionReasonType.Mitigated, Mitigated, "A compensating control protects against exploitation."),
        (SuppressionReasonType.Temporary, RiskAccepted, "The risk is knowingly accepted for a limited time."),
    ];

    /// <summary>
    /// An undefined value (for example a numeric enum smuggled in through the API) maps to <c>risk-accepted</c>, the weakest
    /// claim, rather than to a statement that the finding is not a problem.
    /// </summary>
    public static string ToVexKind(SuppressionReasonType reason) => reason switch
    {
        SuppressionReasonType.FalsePositive => FalsePositive,
        SuppressionReasonType.NotExploitable => NotAffected,
        SuppressionReasonType.Mitigated => Mitigated,
        _ => RiskAccepted,
    };

    /// <summary>
    /// Strict parse of the portal's own reason names (FalsePositive, NotExploitable, Mitigated, Temporary), ignoring case. Numbers,
    /// flag lists and unknown names are rejected, so a client cannot pick a reason by smuggling in an enum value.
    /// </summary>
    public static bool TryParseReasonType(string? text, out SuppressionReasonType reason)
    {
        var name = Enum.GetNames<SuppressionReasonType>()
            .FirstOrDefault(n => n.Equals(text?.Trim(), StringComparison.OrdinalIgnoreCase));
        if (name is null)
        {
            reason = default;
            return false;
        }

        reason = Enum.Parse<SuppressionReasonType>(name);
        return true;
    }

    /// <summary>Strict: only the four known kinds parse. Case, surrounding space and <c>_</c> for <c>-</c> are tolerated.</summary>
    public static bool TryParseVexKind(string? kind, out SuppressionReasonType reason)
    {
        switch (kind?.Trim().ToLowerInvariant().Replace('_', '-'))
        {
            case FalsePositive: reason = SuppressionReasonType.FalsePositive; return true;
            case NotAffected: reason = SuppressionReasonType.NotExploitable; return true;
            case Mitigated: reason = SuppressionReasonType.Mitigated; return true;
            case RiskAccepted: reason = SuppressionReasonType.Temporary; return true;
            default: reason = default; return false;
        }
    }
}
