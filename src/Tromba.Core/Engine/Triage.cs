using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Engine;

public sealed class FilterOptions
{
    public IReadOnlyList<string> Severities { get; init; } = [];
    public string? MinSeverity { get; init; }
    public bool FixableOnly { get; init; }
    public bool UnfixableOnly { get; init; }
    public bool KevOnly { get; init; }
    public double MinEpss { get; init; }
    public bool ProdOnly { get; init; }
    public bool ExcludeOptional { get; init; }
    public bool ExcludeTestProjects { get; init; }
    public bool QuickWinsOnly { get; init; }
    public bool DirectOnly { get; init; }
    public bool HideUnreachable { get; init; }

    public List<string> Predicates()
    {
        var filters = new List<string>();
        if (Severities.Count > 0) filters.Add("severity=" + string.Join(',', Severities));
        if (!string.IsNullOrEmpty(MinSeverity)) filters.Add("min-severity=" + MinSeverity);
        if (FixableOnly) filters.Add("fixable-only");
        if (UnfixableOnly) filters.Add("unfixable-only");
        if (KevOnly) filters.Add("kev-only");
        if (MinEpss > 0) filters.Add("min-epss=" + MinEpss.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (ProdOnly) filters.Add("prod-only");
        if (ExcludeOptional) filters.Add("exclude-optional");
        if (ExcludeTestProjects) filters.Add("exclude-test-projects");
        if (QuickWinsOnly) filters.Add("quick-wins-only");
        if (DirectOnly) filters.Add("direct-only");
        if (HideUnreachable) filters.Add("hide-unreachable");
        return filters;
    }
}

public static class FindingFilter
{
    /// <param name="blocks">Findings it accepts fail the policy gate: they bypass the severity filters and are marked, so the report shows every cause of a failure.</param>
    public static List<Finding> Apply(IReadOnlyList<Finding> findings, FilterOptions opts, Func<Finding, bool>? blocks = null)
    {
        var allow = new HashSet<string>(opts.Severities, StringComparer.Ordinal);
        var result = new List<Finding>();
        foreach (var original in findings)
        {
            var f = original;
            if ((allow.Count > 0 && !allow.Contains(f.Severity.Normalized))
                || (!string.IsNullOrEmpty(opts.MinSeverity)
                    && (f.Severity.Normalized == Model.Severities.Unknown || Model.Severities.Rank(f.Severity.Normalized) < Model.Severities.Rank(opts.MinSeverity))))
            {
                if (blocks?.Invoke(f) != true) continue;
                f = f.ShallowClone();
                f.BelowSeverityFilter = true;
            }

            if (opts.FixableOnly && !f.IsFixable) continue;
            if (opts.UnfixableOnly && f.IsFixable) continue;
            if (opts.KevOnly && f.ThreatIntel?.KnownExploited != true) continue;
            if (opts.MinEpss > 0 && !(f.ThreatIntel?.EpssScore >= opts.MinEpss)) continue;
            if (opts.ExcludeTestProjects)
            {
                if (f.TestOnly) continue;
                if (f.Locations.Count > 0)
                {
                    var prod = f.Locations.Where(l => !l.IsTestProject && !TestProjectDetector.IsTestPath(l.ProjectPath)).ToList();
                    if (prod.Count == 0) continue;
                    if (prod.Count < f.Locations.Count)
                    {
                        // Recompute context/chain from the remaining production locations without mutating the shared finding.
                        f = f.ShallowClone();
                        f.Locations = prod;
                        (f.DependencyContext, f.DependencyPath) = FindingEngine.SummarizeContext(prod);
                        if (f.Reachability is { } r)
                        {
                            f.Reachability = Reachability.ReachabilityAnalyzer.Rollup(prod, r.Symbols ?? []);
                        }
                    }
                }
            }

            if (opts.ProdOnly && f.DependencyContext.IsDev == true) continue;
            if (opts.ExcludeOptional && f.DependencyContext.IsOptional == true) continue;
            if (opts.QuickWinsOnly && !Remediation.IsQuickWin(f.IsFixable, f.UpgradeType)) continue;
            if (opts.DirectOnly && f.DependencyContext.Relationship != DependencyRelationships.Direct) continue;
            if (opts.HideUnreachable && f.Reachability?.Status == ReachabilityStatuses.Unreachable) continue;
            result.Add(f);
        }

        return result;
    }
}

public static class FindingSorter
{
    public static readonly string[] Modes = ["cvss", "severity", "package", "count", "epss", "reachability"];

    /// <summary>Stable deterministic sort; "count" applies to grouped views and falls back to "cvss" for flat findings.</summary>
    public static List<Finding> Sort(IEnumerable<Finding> findings, string? mode)
    {
        var m = (mode ?? "cvss").Trim().ToLowerInvariant();
        var list = findings.ToList();
        var indexed = list.Select((f, i) => (f, i)).ToList();
        indexed.Sort((x, y) =>
        {
            var c = Compare(x.f, y.f, m);
            return c != 0 ? c : x.i.CompareTo(y.i);
        });
        return indexed.Select(x => x.f).ToList();
    }

    private static int Compare(Finding a, Finding b, string mode)
    {
        int c;
        if (mode == "reachability")
        {
            c = ReachabilityStatuses.Rank(b.Reachability?.Status).CompareTo(ReachabilityStatuses.Rank(a.Reachability?.Status));
            if (c != 0) return c;
        }

        if (mode == "epss")
        {
            var ak = a.ThreatIntel?.KnownExploited == true;
            var bk = b.ThreatIntel?.KnownExploited == true;
            if (ak != bk) return ak ? -1 : 1;
            c = (b.ThreatIntel?.EpssScore ?? -1).CompareTo(a.ThreatIntel?.EpssScore ?? -1);
            if (c != 0) return c;
        }

        if (mode == "package")
        {
            c = string.CompareOrdinal(a.Package.Ecosystem, b.Package.Ecosystem);
            if (c != 0) return c;
            c = string.CompareOrdinal(a.Package.Name, b.Package.Name);
            if (c != 0) return c;
            c = SemVer.Compare(a.Package.ResolvedVersion, b.Package.ResolvedVersion);
            if (c != 0) return c;
            c = Severities.Rank(b.Severity.Normalized).CompareTo(Severities.Rank(a.Severity.Normalized));
            return c != 0 ? c : string.CompareOrdinal(a.Advisory.Id, b.Advisory.Id);
        }

        c = Severities.Rank(b.Severity.Normalized).CompareTo(Severities.Rank(a.Severity.Normalized));
        if (c != 0) return c;
        if (mode != "severity")
        {
            c = (b.Severity.RawScore ?? -1).CompareTo(a.Severity.RawScore ?? -1);
            if (c != 0) return c;
        }

        c = string.CompareOrdinal(a.Package.Ecosystem, b.Package.Ecosystem);
        if (c != 0) return c;
        c = string.CompareOrdinal(a.Package.Name, b.Package.Name);
        if (c != 0) return c;
        c = string.CompareOrdinal(a.Package.ResolvedVersion, b.Package.ResolvedVersion);
        return c != 0 ? c : string.CompareOrdinal(a.Advisory.Id, b.Advisory.Id);
    }
}

public static class MetricsCalculator
{
    public static Metrics Compute(IReadOnlyList<Finding> displayed, int totalBeforeFilter, bool reachability = false)
    {
        var m = new Metrics
        {
            TotalFindings = totalBeforeFilter,
            DisplayedFindings = displayed.Count,
            FilteredOutFindings = Math.Max(0, totalBeforeFilter - displayed.Count),
        };
        var advisories = new HashSet<string>(StringComparer.Ordinal);
        var versions = new HashSet<PackageCoordinate>();
        var occurrences = new HashSet<(string, string, string, string, string, string)>();
        foreach (var f in displayed)
        {
            advisories.Add(f.Advisory.Id);
            versions.Add(new PackageCoordinate(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion));
            foreach (var l in f.Locations)
            {
                occurrences.Add((f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, l.ProjectPath, l.Context, l.InventoryPath));
            }

            switch (f.Severity.Normalized)
            {
                case Severities.Critical: m.BySeverity.Critical++; break;
                case Severities.High: m.BySeverity.High++; break;
                case Severities.Medium: m.BySeverity.Medium++; break;
                case Severities.Low: m.BySeverity.Low++; break;
                default: m.BySeverity.Unknown++; break;
            }

            if (f.DependencyContext.Relationship == DependencyRelationships.Direct) m.DirectFindings++;
            else if (f.DependencyContext.Relationship == DependencyRelationships.Transitive) m.TransitiveFindings++;
            if (f.DependencyContext.IsDev == true) m.DevOnlyFindings++;
            else m.ProdFindings++;
            if (f.DependencyContext.IsOptional == true) m.OptionalFindings++;
            if (f.IsFixable)
            {
                m.FixableFindings++;
                if (Remediation.IsQuickWin(f.IsFixable, f.UpgradeType)) m.QuickWinFindings++;
                else m.MajorUpgradeFindings++;
            }
            else
            {
                m.UnfixableFindings++;
            }

            if (f.TestOnly) m.TestOnlyFindings++;
            if (f.ThreatIntel?.KnownExploited == true) m.KnownExploitedFindings++;
            if (reachability)
            {
                m.Reachability ??= new ReachabilityCounts();
                switch (f.Reachability?.Status)
                {
                    case ReachabilityStatuses.Reachable: m.Reachability.Reachable++; break;
                    case ReachabilityStatuses.PackageReachable: m.Reachability.PackageReachable++; break;
                    case ReachabilityStatuses.Unreachable: m.Reachability.Unreachable++; break;
                    default: m.Reachability.Unknown++; break;
                }
            }
        }

        if (reachability)
        {
            m.Reachability ??= new ReachabilityCounts();
        }

        m.UniqueAdvisories = advisories.Count;
        m.AffectedPackageVersions = versions.Count;
        m.AffectedOccurrences = occurrences.Count;
        return m;
    }
}

public sealed class PolicyOptions
{
    /// <summary>low | medium | high | critical | none.</summary>
    public string FailOn { get; init; } = "high";
    public bool FailOnUnknown { get; init; }
    public bool FailOnFixableOnly { get; init; }
    public bool FailOnKev { get; init; }
    public double FailOnEpss { get; init; }
    public bool IgnoreDevInPolicy { get; init; }
    public bool FailOnUnassessed { get; init; }
    public double MinCoverage { get; init; }
    public bool FailOnNewOnly { get; init; }
    public bool IgnoreUnreachableInPolicy { get; init; }
}

public static class PolicyEvaluator
{
    public static string Evaluate(string assessmentStatus, IReadOnlyList<Finding> findings, CoverageSummary coverage, PolicyOptions opts) =>
        Decide(assessmentStatus, findings, coverage, opts, []).Status;

    public static PolicyDecision Decide(string assessmentStatus, IReadOnlyList<Finding> findings, CoverageSummary coverage,
        PolicyOptions opts, IReadOnlyList<string> filters, int licenseViolations = 0, int healthViolations = 0,
        IReadOnlyList<ManagedFinding>? managedFindings = null, int feedViolations = 0)
    {
        var scope = filters.Count > 0 ? "scan-filters" : "all-active";
        if (assessmentStatus == AssessmentStatuses.Failed)
        {
            return new(PolicyStatuses.NotEvaluated, scope, 0, 0, filters,
                [new PolicyReason("assessment-failed", "unavailable", 1, "Assessment failed")]);
        }

        var counts = new Dictionary<string, PolicyReason>(StringComparer.Ordinal);
        void Record(string code, string effect, string description, int n = 1)
        {
            counts[code] = counts.TryGetValue(code, out var reason)
                ? reason with { Count = reason.Count + n }
                : new PolicyReason(code, effect, n, description);
        }

        if (opts.FailOnUnassessed && coverage.Unassessed > 0)
            Record("unassessed", "block", "Unassessed projects", coverage.Unassessed);
        if (opts.MinCoverage > 0 && coverage.Discovered > 0 && coverage.CoveragePercent < opts.MinCoverage)
            Record("coverage", "block", FormattableString.Invariant($"Coverage {coverage.CoveragePercent}% below {opts.MinCoverage}%"));
        if (licenseViolations > 0) Record("license", "block", "License violations", licenseViolations);
        if (feedViolations > 0) Record("feeds", "block", "Package versions missing from private feeds", feedViolations);
        if (healthViolations > 0) Record("health", "block", "Package health violations", healthViolations);

        var threshold = opts.FailOn.Trim().ToLowerInvariant();
        var minRank = threshold switch
        {
            "none" => int.MaxValue,
            "low" or "medium" or "critical" => Severities.Rank(threshold),
            _ => Severities.Rank(Severities.High),
        };
        var blocking = new HashSet<(FindingPackage, FindingAdvisory)>();
        foreach (var f in findings)
        {
            if (opts.IgnoreDevInPolicy && f.DependencyContext.IsDev == true)
            {
                Record("dev", "exclude", "Development only");
                continue;
            }

            if (opts.FailOnNewOnly && f.BaselineStatus == "existing")
            {
                if (f.NewlyKev)
                {
                    Record("newly-kev", "block", "Newly listed in KEV");
                    blocking.Add((f.Package, f.Advisory));
                }
                else Record("existing", "exclude", "Already in baseline");
                continue;
            }

            if (opts.FailOnFixableOnly && !f.IsFixable)
            {
                Record("unfixable", "exclude", "No published fix");
                continue;
            }

            var kev = opts.FailOnKev && f.ThreatIntel?.KnownExploited == true;
            if (kev) Record("kev", "block", "Known exploited");
            if (opts.IgnoreUnreachableInPolicy && f.Reachability?.Status == ReachabilityStatuses.Unreachable)
            {
                // A static negative never overrides a KEV block.
                if (kev) blocking.Add((f.Package, f.Advisory));
                else Record("unreachable", "exclude", "Statically unreachable");
                continue;
            }

            var epss = opts.FailOnEpss > 0 && f.ThreatIntel?.EpssScore >= opts.FailOnEpss;
            if (epss) Record("epss", "block", FormattableString.Invariant($"EPSS at least {opts.FailOnEpss}"));
            var unknown = f.Severity.Normalized == Severities.Unknown;
            var severity = unknown ? opts.FailOnUnknown : Severities.Rank(f.Severity.Normalized) >= minRank;
            if (severity)
            {
                if (unknown) Record("unknown", "block", "Unknown severity");
                else Record("severity", "block", $"Severity {threshold} or higher");
            }

            if (kev || epss || severity) blocking.Add((f.Package, f.Advisory));
        }

        var activeManaged = managedFindings?.Where(f => f.Disposition == ManagedDispositions.Active).ToList() ?? [];
        var blockingManaged = new HashSet<string>(StringComparer.Ordinal);
        foreach (var mf in activeManaged)
        {
            if (opts.FailOnNewOnly && mf.BaselineStatus == "existing")
            {
                Record("managed-existing", "exclude", "Managed already in baseline");
                continue;
            }

            var unknown = mf.Severity == Severities.Unknown;
            var blocked = unknown ? opts.FailOnUnknown : Severities.Rank(mf.Severity) >= minRank;
            if (!blocked)
            {
                continue;
            }

            if (blockingManaged.Add(mf.Id))
            {
                var code = unknown ? $"managed-{mf.Category}-unknown" : $"managed-{mf.Category}";
                var desc = unknown
                    ? $"Managed {mf.Category} (unknown severity)"
                    : $"Managed {mf.Category} (severity {threshold} or higher)";
                Record(code, "block", desc);
            }
        }

        var status = counts.Values.Any(r => r.Effect == "block") ? PolicyStatuses.Fail : PolicyStatuses.Pass;
        return new(status, scope, findings.Count + activeManaged.Count, blocking.Count + blockingManaged.Count, filters, counts.Values.OrderBy(r => r.Code, StringComparer.Ordinal).ToList())
        {
            Blockers = blocking,
            ManagedBlockers = blockingManaged,
        };
    }
}
