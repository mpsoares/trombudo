using System.Security.Cryptography;
using System.Text;
using Tromba.Model;

namespace Tromba.Engine;

/// <summary>Scan options define the gate. Changing a view never redefines that gate or changes the evidence.</summary>
public static class ReportViews
{
    public static FilterOptions ScanFilters(EffectiveOptions o) => new()
    {
        Severities = o.Severities ?? [],
        MinSeverity = o.MinSeverity,
        FixableOnly = o.FixableOnly,
        UnfixableOnly = o.UnfixableOnly,
        ProdOnly = o.ProdOnly,
        ExcludeOptional = o.ExcludeOptional,
        ExcludeTestProjects = o.ExcludeTestProjects,
        QuickWinsOnly = o.QuickWinsOnly,
        DirectOnly = o.DirectOnly,
        KevOnly = o.KevOnly,
        MinEpss = o.MinEpss,
        HideUnreachable = o.HideUnreachable,
    };

    internal static string Identity(ReportMetadata m)
    {
        var input = new StringBuilder().Append(m.TargetPath).Append('\0').Append(m.SourceRevision).Append('\0').Append(m.AdvisorySource).Append('\0');
        foreach (var f in m.AssessedFiles.OrderBy(f => f.Path, StringComparer.Ordinal))
            input.Append(f.Path).Append('\0').Append(f.Sha256).Append('\0');
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(input.ToString()));
        return m.ScanTimestamp + "/" + Convert.ToHexStringLower(hash.AsSpan(0, 12));
    }

    public static List<ManagedFinding> FilterManaged(IReadOnlyList<ManagedFinding> findings, FilterOptions opts)
    {
        var allow = new HashSet<string>(opts.Severities, StringComparer.Ordinal);
        if (allow.Count == 0 && string.IsNullOrEmpty(opts.MinSeverity))
        {
            return [.. findings];
        }

        var result = new List<ManagedFinding>(findings.Count);
        foreach (var f in findings)
        {
            if (allow.Count > 0 && !allow.Contains(f.Severity)) continue;
            if (!string.IsNullOrEmpty(opts.MinSeverity)
                && (f.Severity == Model.Severities.Unknown || Model.Severities.Rank(f.Severity) < Model.Severities.Rank(opts.MinSeverity))) continue;
            result.Add(f);
        }

        return result;
    }

    internal static void Evaluate(AssessmentReport report, IReadOnlyList<Finding> active, IReadOnlyList<ManagedFinding>? allActiveManaged = null)
    {
        var m = report.Metadata;
        var o = m.EffectiveOptions;
        var filters = ScanFilters(o);
        var predicates = filters.Predicates();
        var visible = FindingSorter.Sort(FindingFilter.Apply(active, filters), o.Sort);
        var managedActive = allActiveManaged ?? report.Managed?.Findings;
        if (report.Managed is not null && managedActive is not null)
        {
            var visibleManaged = FilterManaged(managedActive, filters);
            report.Managed.Findings = visibleManaged;
            report.Managed.Metrics = ManagedMetrics.Compute(visibleManaged, managedActive.Count);
        }

        m.PolicyDecision = PolicyEvaluator.Decide(report.AssessmentStatus, o.FilterAffectsPolicy ? visible : active, report.Coverage, new PolicyOptions
        {
            FailOn = o.FailOn,
            FailOnUnknown = o.FailOnUnknown,
            FailOnFixableOnly = o.FailOnFixableOnly,
            IgnoreDevInPolicy = o.IgnoreDevInPolicy,
            FailOnUnassessed = o.FailOnUnassessed,
            MinCoverage = o.MinCoverage,
            FailOnKev = o.FailOnKev,
            FailOnEpss = o.FailOnEpss,
            FailOnNewOnly = o.FailOnNewOnly,
            IgnoreUnreachableInPolicy = o.IgnoreUnreachableInPolicy,
        }, o.FilterAffectsPolicy ? predicates : [], report.Licenses?.PolicyViolations?.Count ?? 0, report.Health?.PolicyViolations?.Count ?? 0, managedActive, report.Feeds?.Missing ?? 0);
        report.PolicyStatus = m.PolicyDecision.Status;
        // The gate saw every active finding: a blocker hidden by a severity filter would leave the failure unexplained.
        if (!o.FilterAffectsPolicy) visible = FindingSorter.Sort(FindingFilter.Apply(active, filters, m.PolicyDecision.Blocks), o.Sort);
        report.Findings = visible;
        report.Metrics = MetricsCalculator.Compute(visible, active.Count, o.Reachability);
        m.ReportView = Describe(active.Count, visible.Count, predicates);
    }

    private static ReportView Describe(int total, int visible, IReadOnlyList<string> filters, string? splitKey = null) =>
        new(splitKey is not null ? "split" : filters.Count > 0 || total != visible ? "filtered" : "full",
            total, visible, filters, splitKey);

    public static AssessmentReport Project(AssessmentReport source, List<Finding> visible, int total,
        IReadOnlyList<string> filters, string? splitKey = null, List<ManagedFinding>? visibleManaged = null, int? totalManaged = null)
    {
        var r = source.ShallowClone();
        r.Metadata = source.Metadata.ShallowClone();
        r.Metadata.ReportView = Describe(total, visible.Count, filters, splitKey);
        r.Findings = visible;
        r.Metrics = MetricsCalculator.Compute(visible, total, source.Metadata.EffectiveOptions.Reachability);
        if (source.Managed is not null)
        {
            r.Managed = source.Managed.ShallowClone();
            if (visibleManaged is not null)
            {
                r.Managed.Findings = visibleManaged;
                r.Managed.Metrics = ManagedMetrics.Compute(visibleManaged, totalManaged ?? visibleManaged.Count);
            }
        }

        return r;
    }
}
