using System.Globalization;
using System.Text;
using Tromba.Model;

namespace Tromba.Render;

public sealed class TableOptions
{
    public bool UseColor { get; init; }
    /// <summary>summary | compact | detailed.</summary>
    public string View { get; init; } = "compact";
    public int Limit { get; init; }
    /// <summary>summary | gaps | all.</summary>
    public string ShowCoverage { get; init; } = "summary";
    /// <summary>0 = unlimited; otherwise ≥ 60.</summary>
    public int MaxWidth { get; init; } = 140;
    public string FailOn { get; init; } = "high";
    /// <summary>finding | package | project.</summary>
    public string GroupBy { get; init; } = "finding";
    public string Sort { get; init; } = "cvss";
}

/// <summary>Human-readable terminal report (group-by finding). All untrusted text passes through <see cref="TerminalText.Sanitize"/>.</summary>
public static class TableRenderer
{
    private const string Reset = "\u001b[0m";

    public static string Render(AssessmentReport r, TableOptions o)
    {
        var sb = new StringBuilder();
        var width = o.MaxWidth;
        // Prose and summary lines wrap (hanging indent); table rows are fitted to the width instead (see FitColumns).
        void Line(string s = "")
        {
            foreach (var l in TerminalText.Wrap(s, width))
            {
                sb.Append(l).Append('\n');
            }
        }

        void Raw(string s) => sb.Append(s).Append('\n');
        string Color(string text, string code) => o.UseColor ? $"\u001b[{code}m{text}{Reset}" : text;
        string Sev(string sev) => Color(sev.ToUpperInvariant(), sev switch
        {
            Severities.Critical => "1;35",
            Severities.High => "1;31",
            Severities.Medium => "33",
            Severities.Low => "36",
            _ => "2",
        });

        var m = r.Metadata;
        Line($"{ToolInfo.Name} {m.ToolVersion} - dependency vulnerability assessment");
        if (r.Feeds is { } feeds)
            foreach (var line in feeds.Render().Split('\n')) Line(line);
        Line($"Target:   {TerminalText.Sanitize(m.TargetPath)}");
        Line($"Scanned:  {m.ScanTimestamp}");
        Line($"Sources:  {TerminalText.Sanitize(m.AdvisorySource)}");
        var statusColor = r.AssessmentStatus == AssessmentStatuses.Complete ? "32" : "1;31";
        var policyColor = r.PolicyStatus == PolicyStatuses.Pass ? "32" : r.PolicyStatus == PolicyStatuses.Fail ? "1;31" : "2";
        Line($"Status:   assessment={Color(r.AssessmentStatus, statusColor)}  policy={Color(r.PolicyStatus, policyColor)}  (fail-on: {o.FailOn})");
        foreach (var line in ReportText.AssessmentLines(m)) Line(TerminalText.Sanitize(line));
        Line();

        RenderCoverage(r, o, Line);

        var met = r.Metrics;
        var s = met.BySeverity;
        var enriched = m.EnrichmentSources is { Count: > 0 };
        if (enriched)
        {
            Line($"Intel:    {TerminalText.Sanitize(string.Join(" + ", m.EnrichmentSources!))}");
        }

        Line($"Findings: {met.DisplayedFindings} shown of {met.TotalFindings} ({met.FilteredOutFindings} filtered) | {met.UniqueAdvisories} advisories, {met.AffectedPackageVersions} package versions, {met.AffectedOccurrences} occurrences");
        Line($"  {Sev(Severities.Critical)} {s.Critical}  {Sev(Severities.High)} {s.High}  {Sev(Severities.Medium)} {s.Medium}  {Sev(Severities.Low)} {s.Low}  {Sev(Severities.Unknown)} {s.Unknown}"
             + $"  | direct {met.DirectFindings}  transitive {met.TransitiveFindings}  fixable {met.FixableFindings}  quick-wins {met.QuickWinFindings}  dev-only {met.DevOnlyFindings}  test-only {met.TestOnlyFindings}"
             + (enriched || met.KnownExploitedFindings > 0 ? $"  CISA KEV {met.KnownExploitedFindings}" : ""));
        if (r.BaselineSummary is { } bs)
        {
            Line($"Baseline: new {bs.NewCount}  existing {bs.ExistingCount}  resolved {bs.ResolvedCount}{(bs.SuppressedCount > 0 ? $"  suppressed {bs.SuppressedCount}" : "")}{(bs.UnconfirmedCount > 0 ? $"  unconfirmed {bs.UnconfirmedCount}" : "")}{(bs.NewlyKevCount > 0 ? $"  newly KEV {bs.NewlyKevCount}" : "")}  (vs {TerminalText.Sanitize(bs.BaselinePath)})");
        }

        if (met.Reachability is { } rc)
        {
            Line($"Reachability: reachable {rc.Reachable}  package-reachable {rc.PackageReachable}  unreachable {rc.Unreachable}  unknown {rc.Unknown}  (static; see Boundary)");
        }

        if (r.SuppressedFindings is { Count: > 0 } || r.ExpiredSuppressions is { Count: > 0 })
        {
            Line($"Suppressions: {r.SuppressedFindings?.Count ?? 0} finding(s) suppressed, {r.ExpiredSuppressions?.Count ?? 0} expired rule(s)");
        }

        if (r.Licenses is { } lic)
        {
            var t = lic.ByTier;
            Line($"Licenses: {lic.TotalPackages} unique packages | permissive {t.Permissive}  weak-copyleft {t.WeakCopyleft}  strong-copyleft {t.StrongCopyleft}  proprietary {t.Proprietary}  unknown {t.Unknown}"
                 + (lic.PolicyViolations is { Count: > 0 } lv ? "  " + Color($"violations {lv.Count}", "1;31") : ""));
        }

        if (r.Health is { } health)
        {
            var hc = health.Counts;
            Line($"Health:   {string.Join(", ", health.Checks)} | malicious {hc.Malicious}  deprecated {hc.Deprecated}  unlisted {hc.Unlisted}  abandoned {hc.Abandoned}  typosquat {hc.Typosquat}"
                 + (health.PolicyViolations is { Count: > 0 } hv ? "  " + Color($"violations {hv.Count}", "1;31") : ""));
        }

        if (r.Managed is { } managed)
        {
            var mm = managed.Metrics;
            var ms = mm.BySeverity;
            var runsSummary = string.Join(", ", managed.Runs.Select(x => $"{x.Engine}:{x.Category}={x.Status}"));
            Line($"Managed:  {TerminalText.Sanitize(runsSummary)} | {mm.DisplayedFindings} finding(s) | {Sev(Severities.Critical)} {ms.Critical}  {Sev(Severities.High)} {ms.High}  {Sev(Severities.Medium)} {ms.Medium}  {Sev(Severities.Low)} {ms.Low}  {Sev(Severities.Unknown)} {ms.Unknown}");
        }

        Line();

        var findings = r.Findings;
        var limit = o.View == "summary" ? (o.Limit > 0 ? Math.Min(o.Limit, 10) : 10) : o.Limit;
        var shown = limit > 0 ? findings.Take(limit).ToList() : findings;

        if (findings.Count == 0)
        {
            var srcs = TerminalText.Sanitize(m.AdvisorySource);
            Line(r.AssessmentStatus == AssessmentStatuses.Failed
                ? "No findings: assessment failed; see operational errors."
                : r.AssessmentStatus == AssessmentStatuses.Partial
                    ? "No findings displayed: assessment was partial; absence of vulnerabilities is not confirmed (see operational errors)."
                    : met.FilteredOutFindings > 0
                        ? $"No findings matched the active display filters ({met.FilteredOutFindings} active finding(s) hidden)."
                        : $"No known vulnerabilities found in {r.Coverage.Assessed} assessed inventor{(r.Coverage.Assessed == 1 ? "y" : "ies")} against {srcs} at {m.ScanTimestamp}.");
        }
        else if (o.GroupBy is "package" or "project" && o.View != "summary")
        {
            RenderGroups(r, o, enriched, Line, Raw, Sev);
        }
        else
        {
            var baselined = r.BaselineSummary is not null;
            var reach = met.Reachability is not null;
            var rows = shown.Select(f => new[]
            {
                f.Severity.Normalized,
                f.Severity.RawScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "-",
                TerminalText.Sanitize($"{f.Package.Ecosystem}:{f.Package.Name}"),
                TerminalText.Sanitize(f.Package.ResolvedVersion),
                f.SuggestedVersion is null ? "-" : TerminalText.Sanitize(f.SuggestedVersion) + (f.NeedsFeedApproval ? " (not in feed)" : f.SuggestedUpgrade is null ? "" : $" ({f.SuggestedUpgrade})"),
                TerminalText.Sanitize(f.Advisory.Id),
                f.DependencyContext.Relationship + (f.DependencyContext.IsDev == true ? ",dev" : "") + (f.TestOnly ? ",test" : ""),
                f.Locations.Count.ToString(CultureInfo.InvariantCulture),
                Intel(f.ThreatIntel),
                f.BaselineStatus is null ? "-" : f.BaselineStatus + (f.NewlyKev ? ",newly-kev" : ""),
                f.Reachability?.Status ?? "-",
            }).Select(row => row.Where((_, i) => (i != 8 || enriched) && (i != 9 || baselined) && (i != 10 || reach)).ToArray()).ToList();
            string[] header = new[] { "SEVERITY", "SCORE", "PACKAGE", "VERSION", "FIX", "ADVISORY", "RELATION", "LOCS", "INTEL", "BASELINE", "REACH" }
                .Where((_, i) => (i != 8 || enriched) && (i != 9 || baselined) && (i != 10 || reach)).ToArray();
            var natural = header.Select((h, i) => Math.Max(h.Length, rows.Count == 0 ? 0 : rows.Max(row => row[i].Length))).ToArray();
            var widths = TerminalText.FitColumns(natural, width, 2, (2, 24), (5, 19), (4, 12));
            string Row(string[] cols) =>
                string.Join("  ", cols.Select((c, i) => TerminalText.Truncate(c, widths[i]).PadRight(widths[i]))).TrimEnd();

            Raw(width > 0 ? TerminalText.Truncate(Row(header), width) : Row(header));
            for (var i = 0; i < shown.Count; i++)
            {
                var row = rows[i];
                var sevCell = row[0].ToUpperInvariant();
                row[0] = sevCell;
                var text = Row(row);
                text = width > 0 ? TerminalText.Truncate(text, width) : text;
                // Colour is applied after truncation so escape codes never count toward the width budget.
                sb.Append(o.UseColor && text.StartsWith(sevCell, StringComparison.Ordinal) ? Sev(shown[i].Severity.Normalized) + text[sevCell.Length..] : text);
                sb.Append('\n');
                var f = shown[i];
                if (o.View == "detailed")
                {
                    if (f.Advisory.Aliases.Count > 0) Line($"    aliases: {TerminalText.Sanitize(string.Join(", ", f.Advisory.Aliases))}");
                    if (f.Advisory.Summary.Length > 0) Line($"    {TerminalText.Sanitize(f.Advisory.Summary)}");
                    foreach (var loc in f.Locations)
                    {
                        Line($"    at {TerminalText.Sanitize(loc.ProjectPath)} [{TerminalText.Sanitize(loc.Context)}] {loc.DependencyContext}{(loc.LocalAlias is null ? "" : $" as {TerminalText.Sanitize(loc.LocalAlias)}")}{(loc.IsDev == true ? " (dev)" : "")}{(loc.IsTestProject ? " (test)" : "")}");
                    }

                    if (f.Severity.Vector is not null) Line($"    vector: {TerminalText.Sanitize(f.Severity.Vector)}");
                    if (f.ThreatIntel is { KnownExploited: true } kev)
                    {
                        Line($"    CISA KEV: added {TerminalText.Sanitize(kev.KevDateAdded ?? "?")}, due {TerminalText.Sanitize(kev.KevDueDate ?? "?")}, ransomware use {TerminalText.Sanitize(kev.KevRansomware ?? "?")}");
                    }

                    if (f.ThreatIntel?.EpssScore is { } es)
                    {
                        Line($"    EPSS: {es.ToString("0.#####", CultureInfo.InvariantCulture)} (percentile {(f.ThreatIntel.EpssPercentile ?? 0).ToString("0.#####", CultureInfo.InvariantCulture)}){(f.ThreatIntel.EpssDate is null ? "" : $" as of {TerminalText.Sanitize(f.ThreatIntel.EpssDate)}")}");
                    }

                    if (f.Reachability is { } ra)
                    {
                        Line($"    reachability: {ra.Status}{(ra.Level is null ? "" : $" ({ra.Level} level)")}{(ra.Reason is null ? "" : $": {TerminalText.Sanitize(ra.Reason)}")}");
                        foreach (var ev in ra.Evidence ?? [])
                        {
                            Line($"      {TerminalText.Sanitize(ev)}");
                        }
                    }
                }

                if (f.DependencyContext.Relationship == DependencyRelationships.Transitive && f.DependencyPath is { Count: > 0 })
                {
                    Line($"    introduced by: {TerminalText.Sanitize(string.Join(" -> ", f.DependencyPath))}");
                }
            }

            if (shown.Count < findings.Count)
            {
                Line($"... {findings.Count - shown.Count} more finding(s) not shown (use --limit 0).");
            }
        }

        if (r.Licenses?.PolicyViolations is { Count: > 0 } viol)
        {
            Line();
            Line(Color($"License policy violations ({viol.Count}):", "1;31"));
            foreach (var v in viol)
            {
                Line($"  [{v.Tier.ToUpperInvariant()}] {TerminalText.Sanitize($"{v.Ecosystem}:{v.Package}@{v.ResolvedVersion}")} - {TerminalText.Sanitize(v.License)} ({TerminalText.Sanitize(v.Reason)})");
            }
        }

        if (r.Health?.Signals is { Count: > 0 } signals)
        {
            Line();
            Line(Color($"Package health signals ({signals.Count}):", r.Health.PolicyViolations is { Count: > 0 } ? "1;31" : "1;33"));
            var shownSignals = o.View == "detailed" ? signals : signals.Take(20).ToList();
            foreach (var h in shownSignals)
            {
                Line($"  [{h.Kind.ToUpperInvariant()}] {TerminalText.Sanitize($"{h.Ecosystem}:{h.Package}@{h.ResolvedVersion}")} - {TerminalText.Sanitize(h.Message)}{(h.DevOnly ? " (dev only)" : "")}");
            }

            if (shownSignals.Count < signals.Count)
            {
                Line($"  ... {signals.Count - shownSignals.Count} more signal(s) not shown (use --view detailed).");
            }
        }

        if (r.Licenses?.ExpiredExceptions is { Count: > 0 } expLic)
        {
            Line();
            Line(Color($"Expired license exceptions ({expLic.Count}):", "1;33"));
            foreach (var x in expLic)
            {
                Line($"  EXPIRED {x.Expires} {TerminalText.Sanitize(x.Package)}{(x.Reason is null ? "" : " - " + TerminalText.Sanitize(x.Reason))}");
            }
        }

        if (r.Licenses?.Packages is { Count: > 0 } inv && o.View == "detailed")
        {
            Line();
            Line($"License inventory ({inv.Count}):");
            foreach (var p in inv)
            {
                if (p.Curation is not null) Line(TerminalText.Sanitize(LicenseReportRenderer.AuditText(p)));
                Line($"  {p.Tier,-15} {TerminalText.Sanitize($"{p.Ecosystem}:{p.Name}@{p.ResolvedVersion}")} - {TerminalText.Sanitize(p.License)}{(p.Allowed ? " (allowed" + (p.AllowReason is null ? "" : ": " + TerminalText.Sanitize(p.AllowReason)) + ")" : "")}");
            }
        }

        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            Line();
            Line($"Suppressed findings ({sup.Count}):");
            foreach (var x in sup)
            {
                Line($"  {TerminalText.Sanitize(x.Finding.Advisory.Id)} {TerminalText.Sanitize($"{x.Finding.Package.Ecosystem}:{x.Finding.Package.Name}@{x.Finding.Package.ResolvedVersion}")} - {TerminalText.Sanitize(x.Reason)} (rule {TerminalText.Sanitize(x.RuleId)}, expires {x.Expires}{(x.Author is null ? "" : ", by " + TerminalText.Sanitize(x.Author))})");
            }
        }

        if (r.ExpiredSuppressions is { Count: > 0 } exp)
        {
            Line();
            Line(Color($"Expired suppressions ({exp.Count}):", "33"));
            foreach (var x in exp)
            {
                Line($"  {TerminalText.Sanitize(x.Message)} - {TerminalText.Sanitize(x.Reason)}");
            }
        }

        if (r.BaselineSummary?.ResolvedFindings is { Count: > 0 } res && o.View == "detailed")
        {
            Line();
            Line($"Resolved since baseline ({res.Count}):");
            foreach (var x in res)
            {
                Line($"  {TerminalText.Sanitize(x.AdvisoryId)} {TerminalText.Sanitize($"{x.Ecosystem}:{x.Package}@{x.ResolvedVersion}")} [{x.Severity}]");
            }
        }

        if (r.Managed is { } managedSec)
        {
            Line();
            var mHeader = $"Managed findings ({managedSec.Findings.Count}";
            if (managedSec.Metrics.FilteredOutFindings > 0) mHeader += $" of {managedSec.Metrics.TotalFindings}";
            if (managedSec.SuppressedFindings is { Count: > 0 } mSup) mHeader += $", {mSup.Count} suppressed";
            if (managedSec.ExpiredSuppressions is { Count: > 0 } mExp) mHeader += $", {mExp.Count} expired suppression(s)";
            mHeader += "):";
            Line(mHeader);
            if (managedSec.BaselineSummary is { } mb)
            {
                var mbLine = $"  Managed baseline: {mb.NewCount} new, {mb.ExistingCount} existing, {mb.ResolvedCount} resolved";
                if (mb.SuppressedCount > 0) mbLine += $", {mb.SuppressedCount} suppressed";
                if (mb.UnconfirmedCount > 0) mbLine += $", {mb.UnconfirmedCount} unconfirmed";
                if (!mb.Comparable && !string.IsNullOrEmpty(mb.IncomparableReason)) mbLine += $" (not fully comparable: {mb.IncomparableReason})";
                Line(TerminalText.Sanitize(mbLine));
                if (!string.IsNullOrEmpty(mb.UnconfirmedReason))
                {
                    Line($"  Managed baseline note: {TerminalText.Sanitize(mb.UnconfirmedReason)}");
                }
            }

            foreach (var run in managedSec.Runs)
            {
                var ver = string.IsNullOrEmpty(run.EngineVersion) ? "" : " " + run.EngineVersion;
                var detail = run.Status == ManagedRunStatuses.Failed
                    ? $"{run.ProblemCode}: {run.ProblemMessage}"
                    : run.CoverageNote ?? $"{run.FindingCount} finding(s)";
                Line($"  [{run.Engine}{ver} {run.Category}] {run.Status} - {TerminalText.Sanitize(detail)}");
            }

            foreach (var mf in managedSec.Findings)
            {
                var loc = mf.Category == ManagedCategories.Containers && mf.PackageName is not null
                    ? $"{mf.Target} ({mf.PackageName}@{mf.InstalledVersion}{(mf.FixedVersion is not null ? $" -> >={mf.FixedVersion}" : ", no fix")})"
                    : mf.StartLine is { } sl
                        ? mf.EndLine is { } el && el != sl ? $"{mf.Target}:{sl}-{el}" : $"{mf.Target}:{sl}"
                        : mf.Target;
                var tag = mf.BaselineStatus is not null ? $" [{mf.BaselineStatus}]" : "";
                Line($"  {Sev(mf.Severity)}  [{mf.Category}]{tag} {TerminalText.Sanitize(mf.RuleId)}  {TerminalText.Sanitize(loc)}  {TerminalText.Sanitize(mf.Title)}");
            }
        }

        if (r.OperationalErrors.Count > 0)
        {
            Line();
            Line(Color($"Operational errors ({r.OperationalErrors.Count}):", "1;31"));
            foreach (var e in r.OperationalErrors)
            {
                Line($"  [{e.Code}] {TerminalText.Sanitize(e.Scope)}: {TerminalText.Sanitize(e.Message)}");
            }
        }

        Line();
        Line($"Scope: {m.ScopeDisclaimer}");
        Line($"Boundary: {m.AssessmentBoundary}");
        return sb.ToString();
    }

    private static void RenderCoverage(AssessmentReport r, TableOptions o, Action<string> line)
    {
        var c = r.Coverage;
        line($"Coverage: {c.CoveragePercent.ToString("0.0", CultureInfo.InvariantCulture)}% | discovered {c.Discovered}, assessed {c.Assessed}, unassessed {c.Unassessed}, excluded {c.Excluded}, unsupported {c.Unsupported}, failed {c.Failed}; unresolved {c.UnresolvedItems.Count}, excluded packages {c.ExcludedPackages.Count}, excluded advisories {c.ExcludedAdvisories.Count}");
        var gaps = c.Items.Where(i => i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported or CoverageStatuses.Failed).ToList();
        var items = o.ShowCoverage switch
        {
            "all" => c.Items,
            "gaps" => gaps,
            _ => [],
        };

        if (o.ShowCoverage == "summary" && gaps.Count > 0)
        {
            line($"  WARNING: {gaps.Count} coverage gap(s) - results do not cover these inputs (use --show-coverage gaps).");
        }

        foreach (var i in items)
        {
            line($"  {i.Status,-11} {i.Ecosystem,-5} {TerminalText.Sanitize(i.ProjectPath)}{(string.IsNullOrEmpty(i.Reason) ? "" : " - " + TerminalText.Sanitize(i.Reason))}");
            if (!string.IsNullOrEmpty(i.Instructions))
            {
                line($"              fix: {TerminalText.Sanitize(i.Instructions)}");
            }
        }

        if (o.ShowCoverage != "summary")
        {
            foreach (var u in c.UnresolvedItems)
            {
                line($"  unresolved  {u.Ecosystem,-5} {TerminalText.Sanitize(u.ProjectPath)}: {TerminalText.Sanitize(u.Name)} {TerminalText.Sanitize(u.RawSpec)} - {TerminalText.Sanitize(u.Reason)}");
            }
        }

        line("");
    }

    /// <summary>"KEV", "E:43%", "KEV E:97%" or "-".</summary>
    internal static string Intel(ThreatIntel? ti)
    {
        if (ti is null)
        {
            return "-";
        }

        var parts = new List<string>();
        if (ti.KnownExploited) parts.Add("KEV");
        if (ti.EpssScore is { } e) parts.Add("E:" + Math.Round(e * 100, MidpointRounding.AwayFromZero).ToString("0", CultureInfo.InvariantCulture) + "%");
        return parts.Count == 0 ? "-" : string.Join(' ', parts);
    }

    private static void RenderGroups(AssessmentReport r, TableOptions o, bool enriched, Action<string> line, Action<string> raw, Func<string, string> sev)
    {
        var findings = r.Findings;
        if (o.GroupBy == "package")
        {
            var groups = Grouping.ByPackage(findings, o.Sort);
            var shown = o.Limit > 0 ? groups.Take(o.Limit).ToList() : groups;
            line($"Affected packages ({groups.Count} packages, {findings.Count} findings):");
            PackageTable(shown, o, enriched, raw, sev, "  ");
            if (shown.Count < groups.Count)
            {
                line($"... {groups.Count - shown.Count} more package(s) not shown (use --limit 0).");
            }

            return;
        }

        var projects = Grouping.ByProject(findings, o.Sort);
        var shownProjects = o.Limit > 0 ? projects.Take(o.Limit).ToList() : projects;
        line($"Affected projects ({projects.Count} projects, {findings.Count} findings):");
        foreach (var pg in shownProjects)
        {
            line($"  {TerminalText.Sanitize(pg.ProjectPath)}  ({pg.FindingCount} findings across {pg.PackageCount} packages | {Grouping.Chips(pg.Counts)})");
            PackageTable(Grouping.ByPackage(pg.Findings, o.Sort), o, enriched, raw, sev, "    ");
        }

        if (shownProjects.Count < projects.Count)
        {
            line($"... {projects.Count - shownProjects.Count} more project(s) not shown (use --limit 0).");
        }
    }

    /// <summary>Package table; rows are fitted to the width (shrinking PACKAGE / PROJECTS / TARGET FIX), truncated, then coloured.</summary>
    private static void PackageTable(List<PackageGroup> groups, TableOptions o, bool enriched, Action<string> raw, Func<string, string> sev, string indent)
    {
        string[] header = ["MAX SEV", "SCORE", "PACKAGE", "VERSION", "CONTEXT", "ADVISORIES", "TARGET FIX", "PROJECTS", "INTEL"];
        var rows = groups.Select(g => new[]
        {
            g.MaxSeverity.ToUpperInvariant(),
            g.MaxRawScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "-",
            TerminalText.Sanitize($"{g.Ecosystem}:{g.Name}") + (g.LocalAlias is null ? "" : $" (alias:{TerminalText.Sanitize(g.LocalAlias)})"),
            TerminalText.Sanitize(g.ResolvedVersion),
            g.Relationship + (g.IsDev == true ? ",dev" : "") + (g.IsOptional == true ? ",optional" : ""),
            $"{g.AdvisoryCount} ({Grouping.Chips(g.Counts)})",
            g.DisplayFix is null ? "none listed" : ">= " + TerminalText.Sanitize(g.DisplayFix) + (g.NeedsFeedApproval ? " (not in feed)" : g.FixableCount < g.AdvisoryCount ? $" ({g.FixableCount}/{g.AdvisoryCount})" : ""),
            g.Projects.Count == 1 ? TerminalText.Truncate(TerminalText.Sanitize(g.Projects[0]), 36) : g.Projects.Count.ToString(CultureInfo.InvariantCulture),
            (g.HasKev ? "KEV" : "") + (g.MaxEpss is { } e ? (g.HasKev ? " " : "") + "E:" + Math.Round(e * 100, MidpointRounding.AwayFromZero).ToString("0", CultureInfo.InvariantCulture) + "%" : "") is { Length: > 0 } intel ? intel : "-",
        }.Take(enriched ? 9 : 8).ToArray()).ToList();
        var hdr = header.Take(enriched ? 9 : 8).ToArray();
        var natural = hdr.Select((h, i) => Math.Max(h.Length, rows.Count == 0 ? 0 : rows.Max(row => row[i].Length))).ToArray();
        var widths = TerminalText.FitColumns(natural, o.MaxWidth > 0 ? o.MaxWidth - indent.Length : 0, 2, (2, 24), (7, 8), (6, 12));
        string Row(string[] cols)
        {
            var text = indent + string.Join("  ", cols.Select((c, i) => TerminalText.Truncate(c, widths[i]).PadRight(widths[i]))).TrimEnd();
            return o.MaxWidth > 0 ? TerminalText.Truncate(text, o.MaxWidth) : text;
        }

        raw(Row(hdr));
        for (var i = 0; i < rows.Count; i++)
        {
            var text = Row(rows[i]);
            var cell = rows[i][0];
            // Colour is applied after fitting so escape codes never count toward the width budget.
            raw(o.UseColor && text.Length >= indent.Length + cell.Length ? indent + sev(groups[i].MaxSeverity) + text[(indent.Length + cell.Length)..] : text);
        }
    }
}
