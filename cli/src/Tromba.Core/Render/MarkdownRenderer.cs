using System.Globalization;
using System.Text;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

public sealed class MarkdownOptions
{
    public string GroupBy { get; init; } = "finding";
    public string View { get; init; } = "compact";
    public string Sort { get; init; } = "cvss";
    public int Limit { get; init; }
}

/// <summary>PR-friendly GitHub / Azure DevOps Markdown (<c>markdown</c>) and the remediation checklist (<c>action-md</c>).</summary>
public static class MarkdownRenderer
{
    private static StringBuilder L(this StringBuilder b, string s = "") => b.Append(s).Append('\n');

    public static string Render(AssessmentReport r, MarkdownOptions o)
    {
        var b = new StringBuilder();
        var m = r.Metadata;
        b.L($"# {ToolInfo.Name} Vulnerability Report").L();
        b.L($"- **Target:** `{MdCode(m.TargetPath)}`");
        b.L($"- **Tool:** `{ToolInfo.Name} {MdCode(m.ToolVersion)}` (report schema `{MdCode(m.SchemaVersion)}`)");
        b.L($"- **Timestamp (UTC):** `{MdCode(m.ScanTimestamp)}`");
        b.L($"- **Advisory Source:** {Md(m.AdvisorySource)}");
        if (m.EnrichmentSources is { Count: > 0 } es) b.L($"- **Threat Intel Enrichment:** {Md(string.Join(", ", es))}");
        b.L($"- **Assessment Status:** `{r.AssessmentStatus}` | **Policy Status:** `{r.PolicyStatus}` (`--fail-on {MdCode(m.EffectiveOptions.FailOn)}`)");
        foreach (var line in AssessmentLines(m)) b.L("- " + Md(line));
        if (r.BaselineSummary is { } bs)
        {
            b.L($"- **Baseline Diff (`{MdCode(bs.BaselinePath)}`):** New: `{bs.NewCount}` | Existing: `{bs.ExistingCount}` | Resolved: `{bs.ResolvedCount}`"
                + (bs.SuppressedCount > 0 ? $" | Suppressed: `{bs.SuppressedCount}`" : "")
                + (bs.UnconfirmedCount > 0 ? $" | Unconfirmed: `{bs.UnconfirmedCount}`" : "")
                + (bs.NewlyKevCount > 0 ? $" | Newly KEV: `{bs.NewlyKevCount}`" : ""));
        }

        var c = r.Coverage;
        var eligible = Eligible(c);
        b.L($"- **Coverage:** `{c.Assessed}/{eligible}` eligible projects assessed (`{F1(c.CoveragePercent)}%`) — Unassessed: `{c.Unassessed}`, Unsupported: `{c.Unsupported}`, Failed: `{c.Failed}`, Excluded: `{c.Excluded}`").L();
        if (eligible > 0 && c.Assessed < eligible)
        {
            var hint = c.Unassessed > 0 && !m.EffectiveOptions.AllowRestore
                ? " Run `dotnet restore` (or `--allow-restore`) / `npm install --package-lock-only` for full coverage."
                : "";
            b.L($"> **Warning:** {c.Assessed} of {eligible} eligible projects assessed ({F1(c.CoveragePercent)}%) — {CoverageGaps(c)}.{hint}").L();
        }

        var mt = r.Metrics;
        var s = mt.BySeverity;
        b.L("## Summary").L();
        b.L("| Critical | High | Medium | Low | Unknown | Unique Advisories | Affected Packages | Prod | Dev-only | Fixable | CISA KEV |");
        b.L("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        b.L($"| {s.Critical} | {s.High} | {s.Medium} | {s.Low} | {s.Unknown} | {mt.UniqueAdvisories} | {mt.AffectedPackageVersions} | {mt.ProdFindings} | {mt.DevOnlyFindings} | {mt.FixableFindings} | {mt.KnownExploitedFindings} |").L();
        if (mt.FilteredOutFindings > 0)
        {
            b.L($"_Showing **{mt.DisplayedFindings}** of **{mt.TotalFindings}** findings ({mt.FilteredOutFindings} filtered out by active filters)._").L();
        }

        b.L("## Findings").L();
        if (r.Findings.Count == 0)
        {
            b.L(r.AssessmentStatus == AssessmentStatuses.Failed
                ? "**Assessment failed:** advisory assessment could not complete; absence of vulnerabilities is not confirmed. See Operational Errors below."
                : r.AssessmentStatus == AssessmentStatuses.Partial
                    ? $"**Assessment partial:** no native findings were displayed within scanned scope (`{c.Assessed}` assessed inventories), but operational errors occurred; absence of vulnerabilities is not confirmed."
                    : mt.TotalFindings > 0 && mt.FilteredOutFindings > 0
                        ? $"No native findings matched the active filters ({mt.FilteredOutFindings} findings were filtered out)."
                        : r.Managed is { Findings.Count: > 0 }
                            ? $"No native dependency vulnerabilities found within scanned scope (`{c.Assessed}` assessed inventories); see Managed Scanners below ({r.Managed.Findings.Count} finding(s))."
                            : $"No known vulnerabilities found within scanned scope (`{c.Assessed}` assessed inventories) using {Md(m.AdvisorySource)} as of `{MdCode(m.ScanTimestamp)}`.").L();
        }
        else if (o.GroupBy == "package" || o.View == "summary")
        {
            var groups = Grouping.ByPackage(r.Findings, o.Sort);
            b.L("| Max Severity | Ecosystem | Package | Version | Context | Advisories | Recommended Target Fix | Projects |");
            b.L("| --- | --- | --- | --- | --- | --- | --- | ---: |");
            foreach (var g in o.Limit > 0 ? groups.Take(o.Limit) : groups)
            {
                var sev = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? $" ({F1(rs)})" : "")
                          + (g.HasKev ? " `KEV`" : "") + (g.MaxEpss is { } e ? $" (EPSS {Pct1(e)})" : "")
                          + (g.BaselineStatus is { } st ? $" `{Upper(st)}`" : "") + GateTag(g.BelowSeverityFilter);
                var fix = g.DisplayFix is null ? "none listed" : $"`>= {MdCode(g.DisplayFix)}`" + (g.NeedsFeedApproval ? " (not in private feed)" : "");
                var ctx = $"`{ContextBadge(g.Relationship, g.IsDev, g.IsOptional)}`"
                          + (g.DependencyPath is { Count: > 0 } dp ? $"<br>Introduced by: `{MdCode(string.Join(" -> ", dp))}`" : "");
                b.L($"| **{sev}** | {Md(g.Ecosystem)} | `{MdCode(g.Name)}` | `{MdCode(g.ResolvedVersion)}` | {ctx} | {g.AdvisoryCount} ({Chips(g.Counts)}) | {fix} | {g.Projects.Count} |");
            }

            b.L();
        }
        else
        {
            b.L("| Severity | Ecosystem | Package | Version | Context | Advisory | Recommended Fix | Summary |");
            b.L("| --- | --- | --- | --- | --- | --- | --- | --- |");
            foreach (var f in o.Limit > 0 ? r.Findings.Take(o.Limit) : r.Findings)
            {
                var sev = Upper(f.Severity.Normalized) + (f.Severity.RawScore is { } rs ? $" ({F1(rs)})" : "")
                          + (f.ThreatIntel?.KnownExploited == true ? " `KEV`" : "") + (f.ThreatIntel?.EpssScore is { } e ? $" (EPSS {Pct1(e)})" : "")
                          + (f.BaselineStatus is { } st ? $" `{Upper(st)}`" : "") + GateTag(f.BelowSeverityFilter);
                var fix = f.SuggestedVersion is null ? "none listed" : $"`{MdCode(f.SuggestedVersion)}`" + (f.NeedsFeedApproval ? " (not in private feed)" : "");
                var summary = Md(Truncate(TerminalText.Sanitize(f.Advisory.Summary), 100));
                if (f.DependencyPath is { Count: > 0 } dp)
                {
                    var chain = $"Introduced by: `{MdCode(string.Join(" -> ", dp))}`";
                    summary = summary.Length > 0 ? summary + "<br>" + chain : chain;
                }

                b.L($"| **{sev}** | {Md(f.Package.Ecosystem)} | `{MdCode(f.Package.Name)}` | `{MdCode(f.Package.ResolvedVersion)}` | `{ContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)}` | `{MdCode(f.Advisory.Id)}` | {fix} | {summary} |");
            }

            b.L();
        }

        if (c.Items.Count > 0)
        {
            b.L($"<details>\n<summary>Coverage Details ({c.Items.Count} discovered items)</summary>\n");
            b.L("| Status | Ecosystem | Project | Reason |\n| --- | --- | --- | --- |");
            foreach (var i in c.Items)
            {
                b.L($"| `{MdCode(i.Status)}` | {Md(i.Ecosystem)} | `{MdCode(i.ProjectPath)}` | {Md(i.Reason)} |");
            }

            b.L("\n</details>\n");
        }

        if (m.AssessedFiles.Count > 0)
        {
            b.L($"<details>\n<summary>Assessed Inventories ({m.AssessedFiles.Count})</summary>\n");
            b.L("| Kind | Inventory | SHA-256 |\n| --- | --- | --- |");
            foreach (var f in m.AssessedFiles)
            {
                b.L($"| {Md(f.Kind)} | `{MdCode(f.Path)}` | `{MdCode(f.Sha256)}` |");
            }

            b.L("\n</details>\n");
        }

        Managed(b, r, table: true);
        Licenses(b, r, table: true);
        Health(b, r, table: true);
        Suppressions(b, r, table: true);
        Exclusions(b, r);
        if (r.OperationalErrors.Count > 0)
        {
            b.L("## Operational Errors").L();
            foreach (var e in r.OperationalErrors)
            {
                b.L($"- `[{MdCode(e.Code)}]` (`{MdCode(e.Scope)}`): {Md(e.Message)}");
            }

            b.L();
        }

        b.L("---").L().L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
        return b.ToString();
    }

    public static string RenderAction(AssessmentReport r, IManifestLocator? manifests = null)
    {
        var plan = ActionPlan.Build(r, manifests);
        var b = new StringBuilder();
        var m = r.Metadata;
        var title = ScopeTitle(m.TargetPath);
        b.L(title.Length > 0 ? $"# Security Remediation Plan — {Md(title)}" : "# Security Remediation Plan").L();
        b.L($"- **Scope:** `{MdCode(m.TargetPath)}`");
        foreach (var line in AssessmentLines(m)) b.L("- " + Md(line));
        b.Append(CultureInfo.InvariantCulture, $"- **Scanned (UTC):** `{MdCode(m.ScanTimestamp)}` | **Source:** {Md(m.AdvisorySource)}");
        if (m.EnrichmentSources is { Count: > 0 } es) b.Append(" + ").Append(Md(string.Join(", ", es)));
        b.L();
        var c = r.Coverage;
        var eligible = Eligible(c);
        b.Append(CultureInfo.InvariantCulture, $"- **Coverage:** `{c.Assessed}/{eligible}` projects assessed (`{F1(c.CoveragePercent)}%`)");
        if (c.Assessed < eligible) b.Append(" — _").Append(CoverageGaps(c)).Append('_');
        b.L();
        b.L($"- **Action Summary:** {ActionSummary(plan)}");
        if (r.BaselineSummary is { } bs)
        {
            b.L($"- **Baseline Diff (`{MdCode(bs.BaselinePath)}`):** `{bs.NewCount}` new, `{bs.ExistingCount}` existing, `{bs.ResolvedCount}` resolved"
                + (bs.SuppressedCount > 0 ? $", `{bs.SuppressedCount}` suppressed" : "")
                + (bs.UnconfirmedCount > 0 ? $", `{bs.UnconfirmedCount}` unconfirmed" : ""));
        }

        b.L();
        if (r.Findings.Count == 0)
        {
            b.L(r.AssessmentStatus == AssessmentStatuses.Failed
                ? "**Assessment failed:** advisory assessment could not complete; see Operational Errors below."
                : r.AssessmentStatus == AssessmentStatuses.Partial
                    ? "**Assessment partial:** no native findings matched the displayed scope, but errors occurred; see Operational Errors below."
                    : r.Metrics.FilteredOutFindings > 0
                        ? $"**No native findings matched the active display filters** ({r.Metrics.FilteredOutFindings} active finding(s) hidden by filters)."
                        : r.Managed is { Findings.Count: > 0 }
                            ? $"**No native dependency vulnerabilities found**; see Managed Scanners below ({r.Managed.Findings.Count} finding(s))."
                            : "**No actionable vulnerabilities matched the selected scope and filters.**").L();
            Managed(b, r, table: false);
            Licenses(b, r, table: false);
            Health(b, r, table: false);
            Suppressions(b, r, table: false);
            Errors(b, r);
            b.L("---").L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
            return b.ToString();
        }

        var s = r.Metrics.BySeverity;
        b.L("| Findings | Critical | High | Medium | Low | Unknown | CISA KEV |");
        b.L("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
        b.L($"| {r.Metrics.DisplayedFindings} | {s.Critical} | {s.High} | {s.Medium} | {s.Low} | {s.Unknown} | {r.Metrics.KnownExploitedFindings} |").L();

        b.L("## Remediation Queue (highest risk first)").L();
        b.L("Work top to bottom. Rank is global: KEV, then severity, CVSS score, EPSS, advisory count.").L();
        QueueTable(b, plan.Items, plan.Items.Count);
        b.L(ChangeLegend).L();
        b.L("## Remediation Details").L();
        foreach (var i in plan.Items) Item(b, i);

        b.L("## Definition of Done").L();
        b.L("- [ ] Update package versions and regenerate lockfiles/assets (`dotnet restore` / `npm install`)");
        b.L("- [ ] Build and verify automated unit/integration tests pass");
        b.L("- [ ] Re-run verification and confirm policy passes (exit code `0`):").L();
        b.L($"```powershell\n{Fence(plan.VerifyCommand)}\n```").L();

        Managed(b, r, table: false);
        Licenses(b, r, table: false);
        Health(b, r, table: false);
        Suppressions(b, r, table: false);
        Errors(b, r);
        b.L("---").L($"_{Md(m.ScopeDisclaimer)}_  \n_{Md(m.AssessmentBoundary)}_");
        return b.ToString();
    }

    /// <summary>
    /// Compact pull-request comment: gate verdict, severity counts, baseline delta (new / resolved), coverage, the top
    /// remediation actions, and the rest of the queue folded into a details block. Bounded output: a PR comment is read in a
    /// review, not archived, so lists are capped and the full report is the place for everything else.
    /// </summary>
    public static string RenderPrComment(AssessmentReport r, IManifestLocator? manifests = null)
    {
        const int TopActions = 5;
        const int MaxListed = 10;
        const int MaxFolded = 40;
        var plan = ActionPlan.Build(r, manifests);
        var b = new StringBuilder();
        var m = r.Metadata;
        var o = m.EffectiveOptions;
        var verdict = r.PolicyStatus switch
        {
            PolicyStatuses.Pass => "PASS",
            PolicyStatuses.Fail => "FAIL",
            _ => "NOT EVALUATED",
        };
        b.L($"### {ToolInfo.Name}: policy **{verdict}** (fail-on `{MdCode(o.FailOn)}`) · assessment `{MdCode(r.AssessmentStatus)}`").L();
        foreach (var line in AssessmentLines(m)) b.L("- " + Md(line));
        b.L();

        var s = r.Metrics.BySeverity;
        var sev = new List<string>();
        if (s.Critical > 0) sev.Add($"{s.Critical} critical");
        if (s.High > 0) sev.Add($"{s.High} high");
        if (s.Medium > 0) sev.Add($"{s.Medium} medium");
        if (s.Low > 0) sev.Add($"{s.Low} low");
        if (s.Unknown > 0) sev.Add($"{s.Unknown} unknown");
        if (r.Metrics.KnownExploitedFindings > 0) sev.Add($"**{r.Metrics.KnownExploitedFindings} CISA KEV**");
        if (r.Metrics.Reachability is { } rc) sev.Add($"reachability: {rc.Reachable} reachable, {rc.PackageReachable} in use, {rc.Unreachable} unreachable, {rc.Unknown} unknown");
        b.L(r.Findings.Count == 0
            ? r.AssessmentStatus == AssessmentStatuses.Failed
                ? "**Assessment failed** — advisory assessment did not complete; vulnerabilities cannot be ruled out.  "
                : r.AssessmentStatus == AssessmentStatuses.Partial
                    ? "**Assessment partial** — no findings displayed, but operational errors occurred; vulnerabilities cannot be ruled out.  "
                    : r.Metrics.FilteredOutFindings > 0
                        ? $"**No findings matched the active filters** ({r.Metrics.FilteredOutFindings} active finding(s) hidden).  "
                        : "**No vulnerable package versions** in the assessed scope.  "
            : $"**{Plural(r.Metrics.DisplayedFindings, "finding", "findings")}** in {Plural(plan.TotalPackages, "package", "packages")}: {string.Join(" · ", sev)}  ");

        if (r.BaselineSummary is { } bs)
        {
            b.L($"Baseline: **{bs.NewCount} new** · {bs.ExistingCount} existing · {bs.ResolvedCount} resolved{(bs.SuppressedCount > 0 ? $" · {bs.SuppressedCount} suppressed" : "")}{(bs.UnconfirmedCount > 0 ? $" · **{bs.UnconfirmedCount} unconfirmed**" : "")}{(bs.NewlyKevCount > 0 ? $" · **{bs.NewlyKevCount} newly KEV**" : "")}  ");
        }

        var c = r.Coverage;
        var eligible = Eligible(c);
        var coverage = $"Coverage: {c.Assessed}/{eligible} projects assessed ({F1(c.CoveragePercent)}%){(c.Assessed < eligible ? " — " + CoverageGaps(c) : "")}";
        b.L(r.OperationalErrors.Count > 0
            ? $"{coverage}  \n:warning: {Plural(r.OperationalErrors.Count, "operational error", "operational errors")} — results may be incomplete; see the full report."
            : coverage);
        if (r.Licenses is { } lic)
        {
            var lv = lic.PolicyViolations?.Count ?? 0;
            b.L($"  \nLicenses: {Plural(lic.TotalPackages, "package", "packages")} · {(lv > 0 ? $"**{Plural(lv, "policy violation", "policy violations")}**" : "no policy violations")}"
                + (lic.ExpiredExceptions is { Count: > 0 } ee ? $" · :warning: {Plural(ee.Count, "expired exception", "expired exceptions")}" : ""));
        }

        if (r.Health is { } health)
        {
            var hv = health.PolicyViolations?.Count ?? 0;
            var hs = health.Signals.Count;
            b.L($"  \nPackage health: {(hs == 0 ? "no signals" : Plural(hs, "signal", "signals"))}{(hv > 0 ? $" · **{Plural(hv, "policy violation", "policy violations")}**" : "")}"
                + (health.Counts.Malicious > 0 ? $" · :rotating_light: **{health.Counts.Malicious} malicious**" : ""));
        }

        if (r.Managed is { } managedPr)
        {
            var mFailed = managedPr.Runs.Count(x => x.Status == ManagedRunStatuses.Failed);
            var mSummary = $"{Plural(managedPr.Findings.Count, "finding", "findings")} across {Plural(managedPr.Runs.Count, "run", "runs")}";
            if (mFailed > 0) mSummary += $" · :warning: **{mFailed} failed**";
            if (managedPr.BaselineSummary is { } mb)
            {
                mSummary += $" (baseline: **{mb.NewCount} new**, {mb.ExistingCount} existing, {mb.ResolvedCount} resolved"
                    + (mb.UnconfirmedCount > 0 ? $", **{mb.UnconfirmedCount} unconfirmed**" : "") + ")";
            }

            b.L($"  \nManaged scanners: {mSummary}");
        }

        b.L();

        if (r.Managed is { Findings.Count: > 0 } managedPrList)
        {
            b.L($"#### Managed scanner findings ({managedPrList.Findings.Count})").L();
            b.L("| Severity | Category | Rule | Target | Detail |\n| --- | --- | --- | --- | --- |");
            foreach (var mf in managedPrList.Findings.Take(MaxListed))
            {
                var loc = FormatManagedLocation(mf);
                var sevTag = Upper(mf.Severity) + (mf.BaselineStatus is { } mst ? $" · {Upper(mst)}" : "");
                b.L($"| **{sevTag}** | `{MdCode(mf.Category)}` | `{MdCode(mf.RuleId)}` | `{MdCode(loc)}` | {Md(mf.Title)} |");
            }

            if (managedPrList.Findings.Count > MaxListed) b.L($"| | _...and {managedPrList.Findings.Count - MaxListed} more_ | | | |");
            b.L();
        }

        if (r.Health?.PolicyViolations is { Count: > 0 } healthViol)
        {
            b.L($"#### Package health violations ({healthViol.Count})").L();
            b.L("| Package | Signal | Detail |\n| --- | --- | --- |");
            foreach (var h in healthViol.Take(MaxListed))
            {
                b.L($"| `{MdCode(h.Package)}@{MdCode(h.ResolvedVersion)}` ({Md(h.Ecosystem)}) | `{MdCode(h.Kind)}` | {Md(h.Message)} |");
            }

            if (healthViol.Count > MaxListed) b.L($"| _...and {healthViol.Count - MaxListed} more_ | | |");
            b.L();
        }

        if (r.Licenses?.PolicyViolations is { Count: > 0 } licViol)
        {
            b.L($"#### License policy violations ({licViol.Count})").L();
            b.L("| Package | License | Rule | Reason |\n| --- | --- | --- | --- |");
            foreach (var v in licViol.Take(MaxListed))
            {
                b.L($"| `{MdCode(v.Package)}@{MdCode(v.ResolvedVersion)}` ({Md(v.Ecosystem)}) | `{MdCode(v.License)}` | `{MdCode(v.Rule)}` | {Md(v.Reason)} |");
            }

            if (licViol.Count > MaxListed) b.L($"| _...and {licViol.Count - MaxListed} more_ | | | |");
            b.L();
        }

        if (r.BaselineSummary is not null)
        {
            var fresh = r.Findings.Where(f => f.BaselineStatus == "new").ToList();
            if (fresh.Count > 0)
            {
                b.L($"#### New in this change ({fresh.Count})").L();
                b.L("| Severity | Package | Advisory | Fix |\n| --- | --- | --- | --- |");
                foreach (var f in fresh.Take(MaxListed))
                {
                    var fsev = Upper(f.Severity.Normalized) + (f.Severity.RawScore is { } rs ? " " + F1(rs) : "") + (f.ThreatIntel?.KnownExploited == true ? " · KEV" : "") + ReachTag(f.Reachability?.Status) + GateTag(f.BelowSeverityFilter);
                    b.L($"| {fsev} | `{MdCode(f.Package.Name)}@{MdCode(f.Package.ResolvedVersion)}` ({Md(f.Package.Ecosystem)}) | `{MdCode(f.Advisory.Id)}` | {(f.SuggestedVersion is { } fx ? $"`>= {MdCode(fx)}`" + (f.NeedsFeedApproval ? " (not in private feed)" : "") : "—")} |");
                }

                if (fresh.Count > MaxListed) b.L($"| | _...and {fresh.Count - MaxListed} more_ | | |");
                b.L();
            }

            if (r.BaselineSummary.ResolvedFindings is { Count: > 0 } resolved)
            {
                b.L($"#### Resolved ({resolved.Count})").L();
                foreach (var x in resolved.Take(MaxListed)) b.L($"- ~~`{MdCode(x.AdvisoryId)}` `{MdCode(x.Package)}@{MdCode(x.ResolvedVersion)}`~~ ({Md(x.Ecosystem)}, {Md(x.Severity)})");
                if (resolved.Count > MaxListed) b.L($"- _...and {resolved.Count - MaxListed} more_");
                b.L();
            }
        }

        if (plan.Items.Count > 0)
        {
            b.L($"#### Top actions").L();
            QueueTable(b, plan.Items, TopActions, moreRow: false);
            if (plan.Items.Count > TopActions)
            {
                b.L($"<details><summary>Remaining {Plural(plan.Items.Count - TopActions, "action", "actions")}</summary>").L();
                QueueTable(b, plan.Items.Skip(TopActions).ToList(), MaxFolded);
                b.L("</details>").L();
            }

            b.L(ChangeLegend).L();
        }

        var reach = o.Reachability ? "static reachability evaluated" : "reachability not evaluated";
        b.L($"<sub>{ToolInfo.Name} {MdCode(m.ToolVersion)} · {MdCode(m.ScanTimestamp)} · {Md(m.AdvisorySource)} · exact-version advisory matches · {reach}</sub>");
        return b.ToString();
    }

    /// <summary>One sentence of package counts; the same quick-win / major / no-fix rule as triage and the table metrics.</summary>
    internal static string ActionSummary(ActionPlan plan)
    {
        var parts = new List<string>();
        if (plan.QuickWins > 0) parts.Add($"`{plan.QuickWins}` quick {(plan.QuickWins == 1 ? "win" : "wins")} (patch/minor)");
        if (plan.MajorUpgrades > 0) parts.Add($"`{plan.MajorUpgrades}` major {(plan.MajorUpgrades == 1 ? "upgrade" : "upgrades")}");
        if (plan.NoFix > 0) parts.Add($"`{plan.NoFix}` without a published fix");
        var pins = plan.Pins > 0 ? $"; `{plan.Pins}` of the fixable ones are transitive (pin or upgrade the parent)" : "";
        return $"`{plan.TotalPackages}` {(plan.TotalPackages == 1 ? "package" : "packages")}: {string.Join(", ", parts)}{pins} — across `{plan.ProdProjectCount}` prod and `{plan.TestProjectCount}` test projects";
    }

    internal const string ChangeLegend = "<sub>Change: <code>upgrade</code> bumps the direct reference; <code>pin</code> is a transitive dependency (upgrade the parent, or pin/override it); patch / minor / major is the size of the version jump.</sub>";

    /// <summary>Compact queue: one row per package in rank order.</summary>
    internal static void QueueTable(StringBuilder b, IReadOnlyList<ActionItem> items, int max, bool moreRow = true)
    {
        b.L("| # | Priority | Package | Version | Fix | Change | Advisories |");
        b.L("| ---: | --- | --- | --- | --- | --- | --- |");
        foreach (var i in items.Take(max))
        {
            var g = i.Group;
            var sev = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? " " + F1(rs) : "") + (g.HasKev ? " · KEV" : "") + (g.BaselineStatus == "new" ? " · NEW" : "") + ReachTag(g.Reachability) + GateTag(g.BelowSeverityFilter);
            var fix = g.DisplayFix is null ? "—" : $"`>= {MdCode(g.DisplayFix)}`" + (g.NeedsFeedApproval ? " (not in private feed)" : "");
            var adv = string.Join(", ", i.TopAdvisories.Take(2).Select(a => $"`{MdCode(a.Cve ?? a.Id)}`")) + (g.AdvisoryCount > 2 ? $" +{g.AdvisoryCount - 2}" : "");
            b.L($"| {i.Rank} | **{i.Priority}** {sev} | `{MdCode(g.Name)}` ({Md(g.Ecosystem)}{(i.IsDev ? ", dev" : "")}) | `{MdCode(g.ResolvedVersion)}` | {fix} | {Md(i.FixLabel)} | {adv} |");
        }

        if (moreRow && items.Count > max) b.L($"| | | _...and {items.Count - max} more_ | | | | |");
        b.L();
    }

    private static string Fence(string s) => s.Replace("```", "'''", StringComparison.Ordinal);

    private static void Item(StringBuilder b, ActionItem i)
    {
        var g = i.Group;
        var sev = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? " " + F1(rs) : "") + (g.HasKev ? " · CISA KEV" : "")
                  + (g.MaxEpss is { } e ? $" · EPSS {Pct0(e)}" : "") + (g.BaselineStatus is { } st ? " · " + Upper(st) : "") + ReachTag(g.Reachability) + GateTag(g.BelowSeverityFilter);
        var target = g.DisplayFix is null ? "no published fix" : $"`>= {MdCode(g.DisplayFix)}` ({Upper(i.FixLabel)})";
        var role = g.Relationship + (i.IsDev ? ", dev" : "");
        b.L($"### #{i.Rank} [{i.Priority} · {sev}] `{MdCode(g.Name)}` `{MdCode(g.ResolvedVersion)}` → {target}").L();
        b.L($"- **Ecosystem / Scope:** {Md(g.Ecosystem)} ({role}) — **{Plural(g.AdvisoryCount, "advisory", "advisories")}** ({Chips(g.Counts)})");
        if (g.DependencyPath is { Count: > 0 } dp) b.L($"- **Introduced By:** `{MdCode(string.Join(" -> ", dp))}`");
        if (i.Guidance.Length > 0) b.L($"- **Action:** {Md(i.Guidance)}");
        if (g.Findings.Select(f => f.Reachability).Where(ra => ra is not null).OrderByDescending(ra => ReachabilityStatuses.Rank(ra!.Status)).FirstOrDefault() is { } reach)
        {
            b.L($"- **Reachability:** `{MdCode(reach.Status)}`" + (reach.Evidence is { Count: > 0 } ev ? $" — {Md(ev[0])}" : reach.Reason is { } why ? $" — {Md(why)}" : ""));
        }

        if (i.TopAdvisories.Count > 0)
        {
            b.L("- **Key Advisories:**");
            foreach (var a in i.TopAdvisories)
            {
                var label = a.Cve is { } cve && cve != a.Id ? $"{a.Id} / {cve}" : a.Id;
                var link = a.Url is { } u ? $"[`{MdCode(label)}`]({u})" : $"`{MdCode(label)}`";
                var extra = Upper(a.Severity) + (a.RawScore is { } s ? " " + F1(s) : "") + (a.KnownExploited ? ", KEV" : "");
                b.L($"  - {link} ({extra}) — {Md(Truncate(a.Summary.Length > 0 ? a.Summary : "See advisory link for details", 140))}");
            }

            if (g.AdvisoryCount > i.TopAdvisories.Count)
            {
                b.L($"  - _...and {g.AdvisoryCount - i.TopAdvisories.Count} additional advisories resolved by this upgrade_");
            }
        }

        b.L($"- **Affected Projects ({i.ProdProjects.Count + i.TestProjects.Count} total: {i.ProdProjects.Count} prod, {i.TestProjects.Count} test):**");
        Projects(b, i.ProdProjects, isTest: false, 20);
        Projects(b, i.TestProjects, isTest: true, 10);
        if (i.FixCommands.Count > 0)
        {
            b.L("- **Suggested Fix:**").L().L("```powershell");
            foreach (var cmd in i.FixCommands) b.L(Fence(cmd));
            b.L("```");
        }

        b.L();
    }

    private static void Projects(StringBuilder b, IReadOnlyList<ActionProject> projects, bool isTest, int max)
    {
        foreach (var p in projects.Take(max))
        {
            var ctx = p.Contexts.Count > 0 && !(p.Contexts.Count == 1 && p.Contexts[0] == ".") ? $" `[{MdCode(string.Join(", ", p.Contexts))}]`" : "";
            b.L($"  - [ ] `{MdCode(p.ProjectPath)}`{ctx}{(isTest ? " _(test)_" : "")}");
        }

        if (projects.Count > max) b.L($"  - _...and {projects.Count - max} more {(isTest ? "test" : "production")} project(s)_");
    }

    private static string FormatManagedLocation(ManagedFinding mf)
    {
        if (mf.Category == ManagedCategories.Containers && mf.PackageName is not null)
        {
            return $"{mf.Target} ({mf.PackageType}:{mf.PackageName}@{mf.InstalledVersion}{(mf.FixedVersion is not null ? $" -> >={mf.FixedVersion}" : ", no fix")})";
        }

        var loc = mf.StartLine is { } sl
            ? mf.EndLine is { } el && el != sl ? $"{mf.Target}:{sl}-{el}" : $"{mf.Target}:{sl}"
            : mf.Target;
        return string.IsNullOrEmpty(mf.Resource) ? loc : $"{loc} ({mf.Resource})";
    }

    private static void Managed(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.Managed is not { } managed) return;
        b.L($"## Managed Scanners ({managed.Findings.Count} displayed{(managed.Metrics.FilteredOutFindings > 0 ? $" of {managed.Metrics.TotalFindings}" : "")})").L();
        foreach (var run in managed.Runs)
        {
            var ver = string.IsNullOrEmpty(run.EngineVersion) ? "" : " " + run.EngineVersion;
            var detail = run.Status == ManagedRunStatuses.Failed
                ? $"{run.ProblemCode}: {run.ProblemMessage}"
                : run.CoverageNote ?? $"{run.FindingCount} finding(s)";
            b.L($"- **{Md(run.Engine + ver)} · `{MdCode(run.Category)}`** (`{MdCode(run.Status)}`) — {Md(detail)}");
        }

        if (managed.BaselineSummary is { } mb)
        {
            b.L($"- **Managed Baseline:** `{mb.NewCount}` new | `{mb.ExistingCount}` existing | `{mb.ResolvedCount}` resolved"
                + (mb.SuppressedCount > 0 ? $" | `{mb.SuppressedCount}` suppressed" : "")
                + (mb.UnconfirmedCount > 0 ? $" | `{mb.UnconfirmedCount}` unconfirmed" : "")
                + (!mb.Comparable && !string.IsNullOrEmpty(mb.IncomparableReason) ? $" — _{Md(mb.IncomparableReason)}_" : ""));
        }

        b.L();
        if (managed.Findings.Count > 0)
        {
            if (table)
            {
                b.L("| Severity | Category | Rule | Target / Location | Title | Guidance |\n| --- | --- | --- | --- | --- | --- |");
                foreach (var mf in managed.Findings)
                {
                    var sev = Upper(mf.Severity) + (mf.BaselineStatus is { } st ? $" `{Upper(st)}`" : "");
                    b.L($"| **{sev}** | `{MdCode(mf.Category)}` | `{MdCode(mf.RuleId)}` | `{MdCode(FormatManagedLocation(mf))}` | {Md(mf.Title)} | {Md(mf.Guidance ?? "")} |");
                }
            }
            else
            {
                foreach (var mf in managed.Findings)
                {
                    var sev = Upper(mf.Severity) + (mf.BaselineStatus is { } st ? $" · {Upper(st)}" : "");
                    b.L($"- **[{sev}]** `{MdCode(mf.Category)}` `{MdCode(mf.RuleId)}` `{MdCode(FormatManagedLocation(mf))}` — {Md(mf.Title)}{(string.IsNullOrEmpty(mf.Guidance) ? "" : " (" + Md(mf.Guidance) + ")")}");
                }
            }

            b.L();
        }

        if (managed.SuppressedFindings is { Count: > 0 } mSup)
        {
            b.L($"### Managed Suppressed Findings ({mSup.Count})").L();
            foreach (var x in mSup)
            {
                b.L($"- `trivy/{MdCode(x.Category)}` `{MdCode(x.RuleId)}` on `{MdCode(x.Target)}` — {Md(x.Reason)} _(expires `{MdCode(x.Expires)}`{(x.Author is null ? "" : ", author: " + Md(x.Author))})_");
            }

            b.L();
        }

        if (managed.ExpiredSuppressions is { Count: > 0 } mExp)
        {
            b.L($"### Managed Expired Suppressions Warning ({mExp.Count})").L();
            foreach (var x in mExp)
            {
                b.L($"- **Expired {Md(x.Expires)}** (`trivy/{MdCode(x.Category)}` `{MdCode(x.RuleId)}`): {Md(x.Message)}");
            }

            b.L();
        }
    }

    private static void Licenses(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.Licenses is not { } lic) return;
        var t = lic.ByTier;
        var viol = lic.PolicyViolations ?? [];
        b.L($"## License Inventory ({lic.TotalPackages} packages)").L();
        foreach (var p in lic.Packages.Where(p => p.Curation is not null))
            b.L($"- {Md(p.Name)}@{Md(p.ResolvedVersion)} {Md(LicenseReportRenderer.AuditText(p))}").L();
        if (table)
        {
            b.L("| Permissive | Weak-Copyleft | Strong-Copyleft | Proprietary | Unknown | Policy Violations |\n| ---: | ---: | ---: | ---: | ---: | ---: |");
            b.L($"| {t.Permissive} | {t.WeakCopyleft} | {t.StrongCopyleft} | {t.Proprietary} | {t.Unknown} | {viol.Count} |").L();
            if (viol.Count > 0)
            {
                b.L("| Tier | Ecosystem | Package | Version | License | Rule | Reason |\n| --- | --- | --- | --- | --- | --- | --- |");
                foreach (var v in viol) b.L($"| **{Upper(v.Tier)}** | {Md(v.Ecosystem)} | `{MdCode(v.Package)}` | `{MdCode(v.ResolvedVersion)}` | `{MdCode(v.License)}` | `{MdCode(v.Rule)}` | {Md(v.Reason)} |");
                b.L();
            }

            ExpiredLicenseExceptions(b, lic);
            return;
        }

        b.L($"- Permissive: `{t.Permissive}` | Weak-Copyleft: `{t.WeakCopyleft}` | Strong-Copyleft: `{t.StrongCopyleft}` | Proprietary: `{t.Proprietary}` | Unknown: `{t.Unknown}`");
        if (viol.Count > 0)
        {
            b.L($"- **License Policy Violations ({viol.Count}):**");
            foreach (var v in viol) b.L($"  - [{Upper(v.Tier)}] `{MdCode(v.Package)}@{MdCode(v.ResolvedVersion)}` ({Md(v.Ecosystem)}) — `{MdCode(v.License)}`: {Md(v.Reason)}");
        }

        b.L();
        ExpiredLicenseExceptions(b, lic);
    }

    private static void Health(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.Health is not { } h) return;
        const int MaxListed = 10;
        var c = h.Counts;
        b.L($"## Package Health ({string.Join(", ", h.Checks)})").L();
        if (table)
        {
            b.L("| Malicious | Deprecated | Unlisted | Abandoned | Typosquat | Policy Violations |\n| ---: | ---: | ---: | ---: | ---: | ---: |");
            b.L($"| {c.Malicious} | {c.Deprecated} | {c.Unlisted} | {c.Abandoned} | {c.Typosquat} | {h.PolicyViolations?.Count ?? 0} |").L();
            if (h.Signals.Count > 0)
            {
                b.L("| Signal | Ecosystem | Package | Version | Detail | Projects |\n| --- | --- | --- | --- | --- | --- |");
                foreach (var s in h.Signals.Take(MaxListed * 4))
                {
                    b.L($"| **{Upper(s.Kind)}** | {Md(s.Ecosystem)} | `{MdCode(s.Package)}` | `{MdCode(s.ResolvedVersion)}` | {Md(s.Message)}{(s.DevOnly ? " _(dev only)_" : "")} | {Md(string.Join(", ", s.Projects.Take(3)))}{(s.Projects.Count > 3 ? $" +{s.Projects.Count - 3}" : "")} |");
                }

                if (h.Signals.Count > MaxListed * 4) b.L($"| _...and {h.Signals.Count - MaxListed * 4} more_ | | | | | |");
                b.L();
            }

            return;
        }

        b.L($"- Malicious: `{c.Malicious}` | Deprecated: `{c.Deprecated}` | Unlisted: `{c.Unlisted}` | Abandoned: `{c.Abandoned}` | Typosquat: `{c.Typosquat}`");
        foreach (var s in h.Signals.Take(MaxListed * 2))
        {
            b.L($"  - [{Upper(s.Kind)}] `{MdCode(s.Package)}@{MdCode(s.ResolvedVersion)}` ({Md(s.Ecosystem)}) — {Md(s.Message)}");
        }

        if (h.Signals.Count > MaxListed * 2) b.L($"  - _...and {h.Signals.Count - MaxListed * 2} more_");
        b.L();
    }

    private static void ExpiredLicenseExceptions(StringBuilder b, LicenseSummary lic)
    {
        if (lic.ExpiredExceptions is not { Count: > 0 } exp) return;
        b.L($"**Expired license exceptions ({exp.Count}):**").L();
        foreach (var x in exp) b.L($"- **Expired {Md(x.Expires)}** `{MdCode(x.Package)}`{(x.Reason is null ? "" : " — " + Md(x.Reason))}{(x.Author is null ? "" : $" _(author: {Md(x.Author)})_")}");
        b.L();
    }

    private static void Suppressions(StringBuilder b, AssessmentReport r, bool table)
    {
        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            b.L($"## Suppressed Findings ({sup.Count})").L();
            if (table) b.L("| Advisory | Package | Version | Reason | Author | Expires |\n| --- | --- | --- | --- | --- | --- |");
            foreach (var x in sup)
            {
                var f = x.Finding;
                b.L(table
                    ? $"| `{MdCode(f.Advisory.Id)}` | `{MdCode(f.Package.Name)}` | `{MdCode(f.Package.ResolvedVersion)}` | {Md(x.Reason)} | {Md(x.Author)} | `{MdCode(x.Expires)}` |"
                    : $"- `{MdCode(f.Advisory.Id)}` on `{MdCode(f.Package.Name)}@{MdCode(f.Package.ResolvedVersion)}` — {Md(x.Reason)} _(expires `{MdCode(x.Expires)}`{(x.Author is null ? "" : ", author: " + Md(x.Author))})_");
            }

            b.L();
        }

        if (r.ExpiredSuppressions is { Count: > 0 } exp)
        {
            b.L($"## Expired Suppressions Warning ({exp.Count})").L();
            foreach (var x in exp) b.L($"- **Expired {Md(x.Expires)}** (`{MdCode(x.Id)}`): {Md(x.Message)}");
            b.L();
        }
    }

    private static void Exclusions(StringBuilder b, AssessmentReport r)
    {
        var c = r.Coverage;
        if (c.ExcludedPackages.Count == 0 && c.ExcludedAdvisories.Count == 0) return;
        b.L("## Exclusions").L();
        if (c.ExcludedAdvisories.Count > 0) b.L($"- **Excluded advisories ({c.ExcludedAdvisories.Count}):** {string.Join(", ", c.ExcludedAdvisories.Select(a => $"`{MdCode(a)}`"))}");
        if (c.ExcludedPackages.Count > 0)
        {
            b.L($"- **Excluded packages ({c.ExcludedPackages.Count} occurrences):**");
            foreach (var p in c.ExcludedPackages.Take(50))
            {
                b.L($"  - `{MdCode(p.Ecosystem)}:{MdCode(p.Name)}@{MdCode(p.ResolvedVersion)}` in `{MdCode(p.ProjectPath)}` (rule `{MdCode(p.Pattern)}`)");
            }

            if (c.ExcludedPackages.Count > 50) b.L($"  - _...and {c.ExcludedPackages.Count - 50} more_");
        }

        b.L();
    }

    private static void Errors(StringBuilder b, AssessmentReport r)
    {
        if (r.OperationalErrors.Count == 0) return;
        b.L("## Operational Warnings").L();
        foreach (var e in r.OperationalErrors) b.L($"- `[{MdCode(e.Code)}]` {Md(e.Message)}");
        b.L();
    }
}
