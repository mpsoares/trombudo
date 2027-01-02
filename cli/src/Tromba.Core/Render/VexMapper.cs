using Tromba.Model;

namespace Tromba.Render;

/// <summary>What a VEX document says about one finding, in CycloneDX and in OpenVEX words.</summary>
internal sealed record VexVerdict(string State, string? Justification, string? Response, string Status, string? OpenVexJustification);

internal sealed record VexAnalysis(VexVerdict Verdict, string Detail);

/// <summary>
/// The mapping table of <c>plan/specs/sbom-vex-generation.md</c>, section 3.2. The portal has the same table. Both are tested with
/// copies of the same <c>vex-mapping.json</c>.
/// </summary>
internal static class VexMapper
{
    private static readonly VexVerdict FalsePositive = new("false_positive", null, null, "not_affected", "vulnerable_code_not_present");
    private static readonly VexVerdict Mitigated = new("not_affected", "protected_by_mitigating_control", "workaround_available", "not_affected", "inline_mitigations_already_exist");
    private static readonly VexVerdict NotReachable = new("not_affected", "code_not_reachable", null, "not_affected", "vulnerable_code_not_in_execute_path");
    private static readonly VexVerdict RiskAccepted = new("in_triage", null, "will_not_fix", "under_investigation", null);
    private static readonly VexVerdict Exploitable = new("exploitable", null, null, "affected", null);
    private static readonly VexVerdict InTriage = new("in_triage", null, null, "under_investigation", null);

    /// <param name="suppression">The kind of the suppression that applies, or null for an open finding.</param>
    public static VexVerdict Map(string? suppression, string? reachability, bool isKev)
    {
        // A known exploited vulnerability is never called "not affected" without a person who says so.
        var provenUnreachable = reachability == ReachabilityStatuses.Unreachable && !isKev;
        return suppression switch
        {
            "false-positive" => FalsePositive,
            "mitigated" => Mitigated,
            "not-affected" => NotReachable,
            not null => provenUnreachable ? NotReachable : RiskAccepted,
            null when provenUnreachable => NotReachable,
            null when reachability == ReachabilityStatuses.Reachable => Exploitable,
            null => InTriage,
        };
    }

    /// <summary>False when the KEV catalog was not asked for or could not be loaded, so nothing is known about exploitation.</summary>
    public static bool KevChecked(AssessmentReport r) =>
        r.Metadata.EffectiveOptions?.Enrichments?.Contains("kev") == true && !r.OperationalErrors.Any(e => e.Code == "KEV_ENRICH_ERROR");

    /// <summary>What a reader has to know before taking a missing statement as "not affected". Null when nothing is missing.</summary>
    public static string? Gaps(AssessmentReport r)
    {
        List<string> gaps = [];
        if (r.AssessmentStatus != AssessmentStatuses.Complete) gaps.Add($"the assessment is {r.AssessmentStatus}");
        var c = r.Coverage;
        if (c.Unassessed + c.Failed + c.Unsupported is > 0 and var missing) gaps.Add($"{missing} dependency file(s) not assessed");
        if (c.Excluded > 0) gaps.Add($"{c.Excluded} dependency file(s) excluded");
        if (r.Coverage.ExcludedAdvisories is { Count: > 0 } advisories) gaps.Add("excluded advisories: " + string.Join(", ", advisories));
        if (r.Coverage.ExcludedPackages is { Count: > 0 } packages) gaps.Add($"{packages.Count} excluded package(s)");
        return gaps.Count == 0 ? null : TerminalText.Sanitize(string.Join("; ", gaps));
    }

    public static VexAnalysis Analyze(Finding f, SuppressedFinding? sup, bool kevChecked)
    {
        // Not knowing whether it is exploited counts as exploited here: it only makes the statement more careful.
        var listed = f.ThreatIntel?.KnownExploited == true;
        var isKev = listed || !kevChecked;
        var kind = sup is null ? null : (sup.Kind ?? "risk-accepted").Trim().ToLowerInvariant();
        var verdict = Map(kind, f.Reachability?.Status, isKev);
        if (sup is not null)
        {
            var author = string.IsNullOrWhiteSpace(sup.Author) ? "" : $" (author: {TerminalText.Sanitize(sup.Author)})";
            return new(verdict, $"Suppressed ({kind}) in tromba config until {TerminalText.Sanitize(sup.Expires)}{author}: {TerminalText.Sanitize(sup.Reason)}");
        }

        var evidence = f.Reachability?.Evidence is { Count: > 0 } e ? TerminalText.Sanitize(e[0]) : null;
        var reason = !string.IsNullOrWhiteSpace(f.Reachability?.Reason) ? TerminalText.Sanitize(f.Reachability.Reason) : null;
        var suffix = evidence is not null ? $": {evidence}" : "";
        return new(verdict, f.Reachability?.Status switch
        {
            ReachabilityStatuses.Unreachable when !kevChecked && !listed => "Static reachability found no path, but the CISA KEV catalog was not checked, so manual review is required" + suffix,
            ReachabilityStatuses.Unreachable when isKev => "Known exploited (CISA KEV); static reachability found no path, manual review required" + suffix,
            ReachabilityStatuses.Unreachable => evidence ?? reason ?? "No static path found from first-party code",
            ReachabilityStatuses.Reachable => "Vulnerable symbol statically reachable" + suffix,
            ReachabilityStatuses.PackageReachable => "Package code statically reachable (no vulnerable symbol data to narrow further)" + suffix,
            ReachabilityStatuses.Unknown => "Reachability could not be determined" + (reason is not null ? $": {reason}" : ""),
            _ => "Reachability was not analyzed",
        });
    }
}
