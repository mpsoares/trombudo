using System.Globalization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Infrastructure.Vex;

/// <summary>What a VEX document says about one finding, in CycloneDX and in OpenVEX words.</summary>
public sealed record VexVerdict(string State, string? Justification, string? Response, string Status, string? OpenVexJustification);

/// <summary>
/// The mapping table of <c>plan/specs/sbom-vex-generation.md</c>, section 3.2. The CLI has the same table. Both are tested with
/// copies of the same <c>vex-mapping.json</c>.
/// </summary>
public static partial class VexMapper
{
    private static readonly VexVerdict FalsePositive = new("false_positive", null, null, "not_affected", "vulnerable_code_not_present");
    private static readonly VexVerdict Mitigated = new("not_affected", "protected_by_mitigating_control", "workaround_available", "not_affected", "inline_mitigations_already_exist");
    private static readonly VexVerdict NotReachable = new("not_affected", "code_not_reachable", null, "not_affected", "vulnerable_code_not_in_execute_path");
    private static readonly VexVerdict RiskAccepted = new("in_triage", null, "will_not_fix", "under_investigation", null);
    private static readonly VexVerdict Exploitable = new("exploitable", null, null, "affected", null);
    private static readonly VexVerdict InTriage = new("in_triage", null, null, "under_investigation", null);
    private static readonly VexVerdict Resolved = new("resolved", null, "update", "fixed", null);

    /// <param name="approved">The reason of the approved suppression in effect. Null for an open finding.</param>
    public static VexVerdict Map(SuppressionReasonType? approved, ReachabilityStatus? reachability, bool isKev)
    {
        // A known exploited vulnerability is never called "not affected" without a person who says so.
        var provenUnreachable = reachability == ReachabilityStatus.Unreachable && !isKev;
        return approved switch
        {
            SuppressionReasonType.FalsePositive => FalsePositive,
            SuppressionReasonType.Mitigated => Mitigated,
            SuppressionReasonType.NotExploitable => NotReachable,
            not null => provenUnreachable ? NotReachable : RiskAccepted,
            null when provenUnreachable => NotReachable,
            null when reachability == ReachabilityStatus.Reachable => Exploitable,
            null => InTriage
        };
    }

    /// <param name="approval">From <see cref="ApprovedSuppressions.FindForVulnerability"/>, so approved and not expired.</param>
    /// <param name="kevChecked">False when the finding was not compared with the KEV catalog yet.</param>
    public static (VexVerdict Verdict, string Detail) Analyze(
        Suppression? approval, ReachabilityStatus? reachability, string? evidence, bool isKev, bool kevChecked)
    {
        // Not knowing whether it is exploited counts as exploited here: it only makes the statement more careful.
        var verdict = Map(approval?.ReasonType, reachability, isKev || !kevChecked);
        if (approval is not null)
        {
            return (verdict, string.Create(CultureInfo.InvariantCulture,
                $"Suppressed ({SuppressionTaxonomy.ToVexKind(approval.ReasonType)}) until {approval.ExpiresAt.UtcDateTime:yyyy-MM-dd}: {ForOutside(approval.Justification)}"));
        }

        var suffix = string.IsNullOrWhiteSpace(evidence) ? "" : $": {ForOutside(evidence)}";
        return (verdict, reachability switch
        {
            ReachabilityStatus.Unreachable when isKev => "Known exploited (CISA KEV). Static reachability found no path, but a manual review is required" + suffix,
            ReachabilityStatus.Unreachable when !kevChecked => "Static reachability found no path, but the finding was not checked against CISA KEV yet" + suffix,
            ReachabilityStatus.Unreachable => "No static path found from first-party code" + suffix,
            ReachabilityStatus.Reachable => "Vulnerable symbol statically reachable" + suffix,
            ReachabilityStatus.PackageReachable => "Package code statically reachable. Whether the vulnerable code is used is not known" + suffix,
            ReachabilityStatus.Unknown => "Reachability could not be determined" + suffix,
            _ => "Reachability was not analyzed"
        });
    }

    public static (VexVerdict Verdict, string Detail) Fixed { get; } = (Resolved, "No longer found in the project");

    /// <summary>VEX documents go to customers. Links, mail addresses, file shares and servers in a free text may be internal, so they are left out.</summary>
    public static string ForOutside(string text) => Private().Replace(text, "[removed]").Trim();

    // In this order: link, file share, mail address (also one without a domain ending, but not a package with a version), IP address, server with an internal name, and server with a path.
    [GeneratedRegex("""
        (?<![a-z0-9])[a-z][a-z0-9+.-]*://\S+
        |\\\\[^\s\\]+\\\S*
        |[^\s@<>()\[\],;:"'/]+@(?:[\p{L}\p{N}-]+\.)+\p{L}{2,}
        |(?<![^\s<>()\[\],;:"'])[^\s@<>()\[\],;:"'/]+@[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*(?![\w/])
        |(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+\S*|(?<![\w.])(?:(?:10|127)\.[0-9]{1,3}|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))(?:\.[0-9]{1,3}){2}(?![\w.]*\w)
        |(?<![\w./@\\-])(?:[a-z0-9-]+\.)+(?:local|internal|intranet|corp|lan|home\.arpa)(?![\w-]|\.\w)(?:[:/]\S*)?
        |(?<![\w./@\\-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::[0-9]+)?/\S*
        """, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex Private();
}
