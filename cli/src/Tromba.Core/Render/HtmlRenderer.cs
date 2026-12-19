using System.Globalization;
using System.Text;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

/// <summary>
/// Self-contained remediation report for email clients and issue trackers: script-free by default, no external
/// assets, every untrusted value HTML-escaped, links restricted to http(s).
/// </summary>
public static class HtmlRenderer
{
    private const string Mono = "font-family:Consolas,Monaco,monospace;";

    private static StringBuilder A(this StringBuilder b, string s) => b.Append(s);

    public static string Render(AssessmentReport r, IManifestLocator? manifests = null, bool interactive = false)
    {
        var plan = ActionPlan.Build(r, manifests);
        var b = new StringBuilder();
        var m = r.Metadata;
        var title = $"{ToolInfo.Name} Security Remediation Plan" + (ScopeTitle(m.TargetPath) is { Length: > 0 } t ? " — " + t : "");
        b.A("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
            .A("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
            .A($"<title>{Html(title)}</title>\n").A(Brand.FaviconLink).A(HtmlUi.Styles).A("</head>\n")
            .A("<body style=\"margin:0;padding:20px;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5;\">\n")
            .A("<div style=\"max-width:1180px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden;\" class=\"report\">\n");

        b.A("<div class=\"report-head\" style=\"background:#0f172a;color:#f8fafc;padding:20px 24px;\">")
            .A($"<h1 style=\"margin:0 0 6px 0;font-size:20px;font-weight:700;display:flex;align-items:center;\">{Brand.HeaderIcon(32)}<span>{Html(title)}</span></h1>")
            .A($"<div style=\"font-size:13px;color:#cbd5e1;\">Scope: <code style=\"background:#1e293b;padding:2px 6px;border-radius:4px;color:#f1f5f9;\">{Html(m.TargetPath)}</code> &nbsp;|&nbsp; Scanned: {Html(m.ScanTimestamp)} &nbsp;|&nbsp; Source: {Html(m.AdvisorySource)} &nbsp;|&nbsp; {Html(ToolInfo.Name + " " + m.ToolVersion)}</div>");
        if (m.EnrichmentSources is { Count: > 0 } es)
        {
            b.A($"<div style=\"font-size:12px;color:#94a3b8;margin-top:4px;\">Threat Intel Enrichment: {Html(string.Join(", ", es))}</div>");
        }

        var blocking = m.PolicyDecision is { } gate ? $" {Plural(gate.BlockingFindings, "blocking finding", "blocking findings")} &nbsp;|&nbsp;" : "";
        b.A($"<div style=\"font-size:13px;color:#cbd5e1;margin-top:8px;\">{HtmlUi.PolicyPill(r.PolicyStatus)}{blocking} fail-on {Html(m.EffectiveOptions.FailOn)} &nbsp;|&nbsp; Assessment: <strong>{Html(r.AssessmentStatus)}</strong></div>");
        b.A("</div><div style=\"padding:20px 24px;\">");
        if (m.ReportView is { Kind: not "full" })
        {
            b.A("<div style=\"border-left:3px solid #64748b;padding:4px 12px;color:#334155;margin-bottom:16px;\">");
            foreach (var line in AssessmentLines(m).Take(2)) b.A($"<div>{Html(line)}</div>");
            b.A("</div>");
        }

        var c = r.Coverage;
        var eligible = Eligible(c);
        if (eligible > 0 && c.Assessed < eligible)
        {
            var hint = c.Unassessed > 0 && !m.EffectiveOptions.AllowRestore
                ? " Run <code>dotnet restore</code> (or <code>--allow-restore</code>) / <code>npm install --package-lock-only</code> to improve coverage."
                : c.Failed > 0 ? " Check Operational Errors below for failed restore/parse details." : "";
            b.A($"<div style=\"background:#fffbeb;border-left:4px solid #d97706;padding:12px 16px;margin-bottom:16px;border-radius:4px;color:#92400e;\"><strong>Partial Coverage Warning:</strong> {c.Assessed} of {eligible} eligible projects assessed ({F1(c.CoveragePercent)}%) &mdash; {Html(CoverageGaps(c))}.{hint}{HtmlUi.CoverageGapList(c)}</div>");
        }

        if (r.BaselineSummary is { } bs)
        {
            b.A($"<div style=\"background:#eff6ff;border-left:4px solid #2563eb;padding:10px 14px;margin-bottom:16px;border-radius:4px;color:#1e40af;font-size:13px;\"><strong>Baseline Diff ({Html(bs.BaselinePath)}):</strong> <strong>{bs.NewCount}</strong> New &nbsp;|&nbsp; <strong>{bs.ExistingCount}</strong> Existing &nbsp;|&nbsp; <strong>{bs.ResolvedCount}</strong> Resolved{(bs.SuppressedCount > 0 ? $" &nbsp;|&nbsp; <strong>{bs.SuppressedCount}</strong> Suppressed" : "")}{(bs.UnconfirmedCount > 0 ? $" &nbsp;|&nbsp; <strong>{bs.UnconfirmedCount}</strong> Unconfirmed" : "")}{(bs.NewlyKevCount > 0 ? $" &nbsp;|&nbsp; <strong>{bs.NewlyKevCount}</strong> Newly KEV" : "")}</div>");
        }

        var hasManagedFindings = (r.Managed?.Findings.Count ?? 0) > 0;
        if (plan.Items.Count > 0)
        {
            // One unit (packages) across the strip, matching the queue and the rows a card click shows.
            b.A("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"8\" style=\"border-collapse:separate;margin:0 -8px 18px -8px;\"><tr>");
            Kpi(b, "Critical", Pkgs(plan.Items.Count(i => i.Group.MaxSeverity == Severities.Critical)), "#dc2626", "#fef2f2");
            Kpi(b, "High", Pkgs(plan.Items.Count(i => i.Group.MaxSeverity == Severities.High)), "#ea580c", "#fff7ed");
            Kpi(b, "CISA KEV", Pkgs(plan.Items.Count(i => i.Group.HasKev)), "#991b1b", "#fef2f2");
            Kpi(b, "Quick Wins", Pkgs(plan.QuickWins), "#15803d", "#f0fdf4");
            Kpi(b, "Major Upgrades", Pkgs(plan.MajorUpgrades), "#1d4ed8", "#eff6ff");
            Kpi(b, "No Fix", Pkgs(plan.NoFix), "#6b21a8", "#faf5ff");
            var full = c.CoveragePercent >= 100;
            Kpi(b, "Coverage", F1(c.CoveragePercent) + "%", full ? "#334155" : "#b45309", full ? "#f8fafc" : "#fffbeb");
            b.A("</tr></table>");
        }
        if (r.Findings.Count == 0)
        {
            if (r.AssessmentStatus == AssessmentStatuses.Failed)
            {
                b.A("<div style=\"background:#fef2f2;border:1px solid #fecaca;border-left:4px solid #dc2626;color:#991b1b;padding:14px 16px;border-radius:6px;margin-bottom:16px;\"><strong>Assessment failed</strong> &mdash; advisory assessment could not complete; absence of vulnerabilities is not confirmed. See Operational Errors below.</div>");
            }
            else if (r.AssessmentStatus == AssessmentStatuses.Partial)
            {
                b.A($"<div style=\"background:#fffbeb;border:1px solid #fde68a;border-left:4px solid #d97706;color:#92400e;padding:14px 16px;border-radius:6px;margin-bottom:16px;\"><strong>Assessment partial</strong> &mdash; no native findings were reported in the displayed scope ({c.Assessed} assessed inventories), but errors occurred and absence of vulnerabilities is not confirmed. See Operational Errors below.</div>");
            }
            else if (r.Metrics.FilteredOutFindings > 0)
            {
                b.A($"<div style=\"background:#f8fafc;border:1px solid #cbd5e1;color:#334155;padding:14px 16px;border-radius:6px;margin-bottom:16px;\"><strong>No native findings matched the active display filters</strong> ({r.Metrics.FilteredOutFindings} active finding(s) hidden by filters).</div>");
            }
            else if (hasManagedFindings)
            {
                b.A($"<div style=\"background:#fff7ed;border:1px solid #fed7aa;border-left:4px solid #ea580c;color:#9a3412;padding:14px 16px;border-radius:6px;margin-bottom:16px;\"><strong>No native dependency vulnerabilities found</strong> ({c.Assessed} assessed inventories), but <strong>{r.Managed!.Findings.Count} managed scanner finding(s)</strong> were reported below.</div>");
            }
            else
            {
                b.A($"<div style=\"background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;padding:14px 16px;border-radius:6px;margin-bottom:16px;\"><strong>No actionable vulnerabilities found</strong> within scanned scope ({c.Assessed} assessed inventories) as of {Html(m.ScanTimestamp)}.</div>");
            }
            if (interactive && (hasManagedFindings || r.Feeds is not null))
            {
                b.A(HtmlUi.Controls(r.Feeds is null ? "findings" : "items", "Interactive display filters narrow visible rows without altering the assessment policy verdict."));
            }
        }
        else
        {
            if (interactive) b.A(HtmlUi.Controls(hasManagedFindings || r.Feeds is not null ? "items" : "packages", "Filters match individual findings and locations. Each matching package keeps its original priority and summary."));
            b.A(HtmlUi.Section($"Remediation Queue (highest risk first) · {plan.Items.Count} packages", open: true));
            Queue(b, plan, interactive, m.PolicyDecision);
            b.A(HtmlUi.End);
            Bucket(b, "Remediation Details", "Same order as the queue. Select a package in the queue to jump to its card.", "#0f172a", plan.Items, interactive);
        }

        if (r.Feeds is { } feeds) b.A(FeedRenderer.Section(feeds));
        if (r.Managed is { } managed)
        {
            RenderManaged(b, managed, interactive, m.PolicyDecision);
        }

        if (plan.Items.Count > 0 || hasManagedFindings)
            b.A("<div style=\"background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:14px 16px;margin-top:16px;\">")
            .A("<h3 style=\"margin:0 0 8px 0;font-size:15px;color:#0f172a;\">Definition of Done</h3><ul style=\"margin:0 0 10px 0;padding-left:20px;\">")
            .A("<li>Update affected package references and regenerate lockfiles/assets (<code>dotnet restore</code> / <code>npm install</code>).</li>")
            .A("<li>Verify build and automated tests pass.</li>")
            .A($"<li>Re-run <code>{ToolInfo.Name}</code> to confirm exit code <code>0</code>:</li></ul>")
            .A($"<pre style=\"margin:0;padding:10px 12px;background:#0f172a;color:#e2e8f0;border-radius:4px;{Mono}font-size:12px;overflow-x:auto;\">{Html(plan.VerifyCommand)}</pre></div>");

        if (r.Licenses is { } lic)
        {
            var lt = lic.ByTier;
            b.A("<div style=\"background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:12px 16px;margin-top:16px;\">")
                .A($"<h3 style=\"margin:0 0 6px 0;font-size:14px;color:#0f172a;\">License Inventory ({lic.TotalPackages} packages)</h3>")
                .A($"<div style=\"font-size:12px;color:#334155;\">Permissive: <strong>{lt.Permissive}</strong> &nbsp;|&nbsp; Weak-Copyleft: <strong>{lt.WeakCopyleft}</strong> &nbsp;|&nbsp; Strong-Copyleft: <strong>{lt.StrongCopyleft}</strong> &nbsp;|&nbsp; Proprietary: <strong>{lt.Proprietary}</strong> &nbsp;|&nbsp; Unknown: <strong>{lt.Unknown}</strong></div>");
            foreach (var p in lic.Packages.Where(p => p.Curation is not null))
                b.A($"<details><summary>{Html(p.Name)}@{Html(p.ResolvedVersion)} ({Html(p.Curation!.Status)})</summary>{Html(LicenseReportRenderer.AuditText(p))}</details>");
            if (lic.PolicyViolations is { Count: > 0 } viol)
            {
                b.A($"<div style=\"margin-top:8px;color:#991b1b;font-size:12px;\"><strong>License Policy Violations ({viol.Count}):</strong><ul style=\"margin:4px 0 0 0;padding-left:18px;\">");
                foreach (var v in viol)
                {
                    b.A($"<li><strong>[{Html(Upper(v.Tier))}]</strong> <code>{Html(v.Package)}@{Html(v.ResolvedVersion)}</code> ({Html(v.Ecosystem)}) &mdash; <code>{Html(v.License)}</code>: {Html(v.Reason)}</li>");
                }

                b.A("</ul></div>");
            }

            if (lic.ExpiredExceptions is { Count: > 0 } expLic)
            {
                b.A($"<div style=\"margin-top:8px;color:#92400e;font-size:12px;\"><strong>Expired License Exceptions ({expLic.Count}):</strong><ul style=\"margin:4px 0 0 0;padding-left:18px;\">");
                foreach (var x in expLic)
                {
                    b.A($"<li><strong>EXPIRED {Html(x.Expires)}</strong> <code>{Html(x.Package)}</code>{(x.Reason is null ? "" : " &mdash; " + Html(x.Reason))}</li>");
                }

                b.A("</ul></div>");
            }

            b.A("</div>");
        }

        if (r.Health is { } health)
        {
            var hc = health.Counts;
            b.A("<div style=\"background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:12px 16px;margin-top:16px;\">")
                .A($"<h3 style=\"margin:0 0 6px 0;font-size:14px;color:#0f172a;\">Package Health ({Html(string.Join(", ", health.Checks))})</h3>")
                .A($"<div style=\"font-size:12px;color:#334155;\">Malicious: <strong>{hc.Malicious}</strong> &nbsp;|&nbsp; Deprecated: <strong>{hc.Deprecated}</strong> &nbsp;|&nbsp; Unlisted: <strong>{hc.Unlisted}</strong> &nbsp;|&nbsp; Abandoned: <strong>{hc.Abandoned}</strong> &nbsp;|&nbsp; Typosquat: <strong>{hc.Typosquat}</strong>{(health.PolicyViolations is { Count: > 0 } hv ? $" &nbsp;|&nbsp; <span style=\"color:#991b1b;\">Policy violations: <strong>{hv.Count}</strong></span>" : "")}</div>");
            if (health.Signals.Count > 0)
            {
                b.A("<ul style=\"margin:6px 0 0 0;padding-left:18px;font-size:12px;color:#334155;\">");
                foreach (var h in health.Signals.Take(100))
                {
                    var color = h.Severity is Severities.Critical or Severities.High ? "#991b1b" : h.Severity == Severities.Medium ? "#92400e" : "#475569";
                    b.A($"<li><strong style=\"color:{color};\">[{Html(Upper(h.Kind))}]</strong> <code>{Html(h.Package)}@{Html(h.ResolvedVersion)}</code> ({Html(h.Ecosystem)}) &mdash; {Html(h.Message)}{(h.DevOnly ? " <em>(dev only)</em>" : "")}</li>");
                }

                if (health.Signals.Count > 100) b.A($"<li>...and {health.Signals.Count - 100} more</li>");
                b.A("</ul>");
            }

            b.A("</div>");
        }

        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            b.A(HtmlUi.Section($"Suppressed Findings ({sup.Count})")).A("<ul style=\"margin:0;padding-left:18px;font-size:12px;color:#475569;\">");
            foreach (var x in sup)
            {
                b.A($"<li><code>{Html(x.Finding.Advisory.Id)}</code> on <code>{Html(x.Finding.Package.Name)}@{Html(x.Finding.Package.ResolvedVersion)}</code> — {Html(x.Reason)} (expires <code>{Html(x.Expires)}</code>{(x.Author is null ? "" : ", author: " + Html(x.Author))})</li>");
            }

            b.A("</ul>").A(HtmlUi.End);
        }

        if (r.ExpiredSuppressions is { Count: > 0 } exp)
        {
            b.A(HtmlUi.Section($"Expired Suppressions Warning ({exp.Count})", open: true)).A("<ul style=\"margin:0;padding-left:18px;font-size:12px;\">");
            foreach (var x in exp)
            {
                b.A($"<li><strong>EXPIRED {Html(x.Expires)}</strong> (<code>{Html(x.Id)}</code>): {Html(x.Message)}</li>");
            }

            b.A("</ul>").A(HtmlUi.End);
        }

        if (r.OperationalErrors.Count > 0)
        {
            b.A(HtmlUi.Section($"Operational Errors ({r.OperationalErrors.Count})")).A("<ul style=\"margin:0;padding-left:18px;font-size:12px;\">");
            foreach (var e in r.OperationalErrors.Take(25))
            {
                b.A(string.IsNullOrEmpty(e.Scope)
                    ? $"<li><code>[{Html(e.Code)}]</code> {Html(e.Message)}</li>"
                    : $"<li><code>[{Html(e.Code)}]</code> <strong>{Html(e.Scope)}</strong>: {Html(e.Message)}</li>");
            }

            if (r.OperationalErrors.Count > 25) b.A($"<li>...and {r.OperationalErrors.Count - 25} more operational error(s)</li>");
            b.A("</ul>").A(HtmlUi.End);
        }

        b.A(HtmlUi.Section("Scan details")).A("<div style=\"font-size:12px;color:#334155;\">");
        foreach (var line in AssessmentLines(m)) b.A($"<div>{Html(line)}</div>");
        b.A("</div>").A(HtmlUi.End);
        b.A($"<div style=\"margin-top:18px;padding-top:12px;border-top:1px solid #e5e7eb;font-size:12px;color:#6b7280;\">{Html(m.ScopeDisclaimer)}<br>{Html(m.AssessmentBoundary)}</div>")
            .A("</div></div>");
        if (interactive && (plan.Items.Count > 0 || hasManagedFindings)) b.A(HtmlUi.Script);
        b.A("</body></html>\n");
        return b.ToString();
    }

    private static void RenderManaged(StringBuilder b, ManagedScanSection managed, bool interactive, PolicyDecision? decision)
    {
        const string Th = "text-align:left;padding:6px 8px;font-size:11px;color:#475569;text-transform:uppercase;border-bottom:2px solid #cbd5e1;";
        const string Td = "padding:6px 8px;font-size:13px;border-bottom:1px solid #e2e8f0;vertical-align:top;";
        b.A("<div style=\"background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;padding:14px 16px;margin-top:16px;\">")
            .A($"<h2 style=\"margin:0 0 8px 0;font-size:16px;color:#0f172a;\">Managed Scanners ({managed.Findings.Count} displayed{(managed.Metrics.FilteredOutFindings > 0 ? $" of {managed.Metrics.TotalFindings}" : "")})</h2>");

        b.A("<ul style=\"margin:0 0 10px 0;padding-left:18px;font-size:13px;color:#334155;\">");
        foreach (var run in managed.Runs)
        {
            var ver = string.IsNullOrEmpty(run.EngineVersion) ? "" : " " + run.EngineVersion;
            var detail = run.Status == ManagedRunStatuses.Failed
                ? $"{run.ProblemCode}: {run.ProblemMessage}"
                : run.CoverageNote ?? $"{run.FindingCount} finding(s)";
            var statusColor = run.Status == ManagedRunStatuses.Failed ? "#991b1b" : run.Status == ManagedRunStatuses.Inapplicable ? "#475569" : "#166534";
            b.A($"<li><strong>{Html(run.Engine + ver)} · {Html(run.Category)}</strong> (<span style=\"color:{statusColor};font-weight:600;\">{Html(run.Status)}</span>) &mdash; {Html(detail)}</li>");
        }
        b.A("</ul>");

        if (managed.BaselineSummary is { } mb)
        {
            b.A($"<div style=\"background:#eff6ff;border-left:4px solid #2563eb;padding:8px 12px;margin-bottom:10px;border-radius:4px;color:#1e40af;font-size:12px;\"><strong>Managed Baseline:</strong> <strong>{mb.NewCount}</strong> New &nbsp;|&nbsp; <strong>{mb.ExistingCount}</strong> Existing &nbsp;|&nbsp; <strong>{mb.ResolvedCount}</strong> Resolved{(mb.SuppressedCount > 0 ? $" &nbsp;|&nbsp; <strong>{mb.SuppressedCount}</strong> Suppressed" : "")}{(mb.UnconfirmedCount > 0 ? $" &nbsp;|&nbsp; <strong>{mb.UnconfirmedCount}</strong> Unconfirmed" : "")}{(!mb.Comparable && !string.IsNullOrEmpty(mb.IncomparableReason) ? $" &mdash; <em>{Html(mb.IncomparableReason)}</em>" : "")}</div>");
        }

        foreach (var cat in ManagedCategories.All)
        {
            var items = managed.Findings.Where(f => f.Category == cat).ToList();
            if (items.Count == 0) continue;
            var label = cat switch
            {
                ManagedCategories.Secrets => $"Managed Secrets ({items.Count})",
                ManagedCategories.Iac => $"Managed IaC Misconfigurations ({items.Count})",
                _ => $"Managed Container Vulnerabilities ({items.Count})",
            };
            b.A(HtmlUi.Section(label, open: true))
                .A("<table data-grid width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse;\">")
                .A($"<thead><tr><th style=\"{Th}\">Severity</th><th style=\"{Th}\">Rule</th><th style=\"{Th}\">Target / Location</th><th style=\"{Th}\">Details &amp; Guidance</th></tr></thead><tbody>");
            foreach (var mf in items)
            {
                var loc = mf.Category == ManagedCategories.Containers && mf.PackageName is not null
                    ? $"{mf.Target} · {mf.PackageType}:{mf.PackageName}@{mf.InstalledVersion}" + (mf.FixedVersion is not null ? $" (fix >= {mf.FixedVersion})" : " (no fix)")
                    : mf.StartLine is { } sl
                        ? mf.EndLine is { } el && el != sl ? $"{mf.Target}:{sl}-{el}" : $"{mf.Target}:{sl}"
                        : mf.Target;
                if (!string.IsNullOrEmpty(mf.Resource)) loc += $" ({mf.Resource})";
                var policy = decision?.BlocksManaged(mf) == true ? "Blocking" : "Not blocking";
                var search = $"{mf.Engine} {mf.Category} {mf.RuleId} {mf.Title} {loc} {mf.Guidance}";
                b.A($"<tr data-item><td data-sort='{6 - Severities.Rank(mf.Severity)}' style=\"{Td}\">");
                if (interactive)
                {
                    b.A($"<span hidden data-fact data-engine='{Html(mf.Engine)}' data-category='{Html(mf.Category)}' data-severity='{Html(mf.Severity)}' data-policy='{policy}' data-baseline='{Html(mf.BaselineStatus ?? "Uncompared")}' data-search='{Html(search)}'></span>");
                }

                b.A($"<strong>{Html(Upper(mf.Severity))}</strong>{(mf.BaselineStatus is { } st ? $" <small>[{Html(Upper(st))}]</small>" : "")}</td>")
                    .A($"<td style=\"{Td}\"><code>{Html(mf.RuleId)}</code></td>")
                    .A($"<td style=\"{Td}\"><code>{Html(loc)}</code></td>")
                    .A($"<td style=\"{Td}\">{Html(mf.Title)}{(string.IsNullOrEmpty(mf.Guidance) ? "" : $"<div style=\"color:#475569;font-size:12px;margin-top:2px;\">{Html(mf.Guidance)}</div>")}</td></tr>");
            }
            b.A("</tbody></table>").A(HtmlUi.End);
        }

        if (managed.SuppressedFindings is { Count: > 0 } mSup)
        {
            b.A(HtmlUi.Section($"Managed Suppressed Findings ({mSup.Count})")).A("<ul style=\"margin:0;padding-left:18px;font-size:12px;color:#475569;\">");
            foreach (var x in mSup)
            {
                b.A($"<li><code>trivy/{Html(x.Category)}</code> <code>{Html(x.RuleId)}</code> on <code>{Html(x.Target)}</code> &mdash; {Html(x.Reason)} (expires <code>{Html(x.Expires)}</code>{(x.Author is null ? "" : ", author: " + Html(x.Author))})</li>");
            }
            b.A("</ul>").A(HtmlUi.End);
        }

        if (managed.ExpiredSuppressions is { Count: > 0 } mExp)
        {
            b.A(HtmlUi.Section($"Managed Expired Suppressions Warning ({mExp.Count})", open: true)).A("<ul style=\"margin:0;padding-left:18px;font-size:12px;\">");
            foreach (var x in mExp)
            {
                b.A($"<li><strong>EXPIRED {Html(x.Expires)}</strong> (<code>trivy/{Html(x.Category)} {Html(x.RuleId)}</code>): {Html(x.Message)}</li>");
            }
            b.A("</ul>").A(HtmlUi.End);
        }

        b.A("</div>");
    }

    private static string Pkgs(int n) => Plural(n, "pkg", "pkgs");

    private static void Kpi(StringBuilder b, string label, string value, string fg, string bg) =>
        b.A($"<td {HtmlUi.Card(label)} style=\"background:{bg};border:1px solid #e5e7eb;border-radius:6px;padding:10px 12px;text-align:center;\">")
            .A($"<div style=\"font-size:11px;text-transform:uppercase;letter-spacing:0.04em;color:#64748b;font-weight:600;\">{Html(label)}</div>")
            .A($"<div style=\"font-size:18px;font-weight:700;color:{fg};margin-top:2px;\">{Html(value)}</div></td>");

    private static void Queue(StringBuilder b, ActionPlan plan, bool interactive, PolicyDecision? decision)
    {
        const string Th = "text-align:left;padding:6px 8px;font-size:11px;color:#475569;text-transform:uppercase;border-bottom:2px solid #cbd5e1;";
        const string Td = "padding:6px 8px;font-size:13px;border-bottom:1px solid #e2e8f0;vertical-align:top;";
        b.A($"<div style=\"font-size:12px;color:#64748b;margin-bottom:10px;\">{Html(Strip(MarkdownRenderer.ActionSummary(plan)))}</div>")
            .A("<table data-grid class=\"queue\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse;margin-bottom:12px;\">")
            .A("<colgroup><col style=\"width:5%\"><col style=\"width:17%\"><col><col style=\"width:11%\"><col style=\"width:14%\"><col style=\"width:14%\"></colgroup>")
            .A($"<thead><tr><th style=\"{Th}\">#</th><th style=\"{Th}\">Priority</th><th style=\"{Th}\">Package</th><th style=\"{Th}\">Version</th><th style=\"{Th}\">Fix</th><th style=\"{Th}\">Change</th></tr></thead><tbody>");
        foreach (var i in plan.Items)
        {
            var g = i.Group;
            var (sevBg, sevFg) = HtmlUi.SeverityColors(g.MaxSeverity);
            var sev = $"<span class=\"sev\" style=\"{HtmlUi.Badge}background:{sevBg};color:{sevFg};\">{Html(i.Priority)} · {Html(Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? " " + F1(rs) : ""))}</span>"
                + (g.HasKev ? $"<span class=\"sev\" style=\"{HtmlUi.Badge}background:#7f1d1d;color:#ffffff;\">KEV</span>" : "")
                + (ReachTag(g.Reachability) is { Length: > 0 } rt ? $"<span style=\"color:#475569;font-size:11px;\">{Html(rt[3..])}</span>" : "")
                + (g.BelowSeverityFilter ? $"<span style=\"{HtmlUi.Badge}background:#fef3c7;color:#92400e;\">{Html(GateTag(true)[3..])}</span>" : "");
            var isNew = g.BaselineStatus == "new" ? " <span style=\"background:#fee2e2;color:#991b1b;padding:1px 5px;border-radius:3px;font-size:10px;font-weight:700;\">NEW</span>" : "";
            var fix = g.DisplayFix is null ? "<span style=\"color:#991b1b;font-weight:600;\">no published fix</span>" : $"<code>&gt;= {Html(g.DisplayFix)}</code>"
                + (g.NeedsFeedApproval ? " <span style=\"color:#92400e;\">not in private feed</span>" : "");
            b.A($"<tr data-item data-key='{i.Rank}'><td style=\"{Td}\">{i.Rank}");
            if (interactive)
            {
                var change = i.IsQuickWin ? "Quick win" : i.FixKind is FixKinds.NoFix or FixKinds.Approval ? "No fix" : "Major upgrade";
                foreach (var f in g.Findings)
                {
                    var kev = f.ThreatIntel?.KnownExploited == true ? "Listed" : "Not flagged";
                    var policy = decision?.Blocks(f) == true ? "Blocking" : "Not blocking";
                    HtmlUi.FindingFacts(b, f, $"data-change='{change}' data-kev='{kev}' data-policy='{policy}' data-baseline='{Html(f.BaselineStatus ?? "Uncompared")}'");
                }
            }

            b.A($"</td><td data-sort='{i.Priority}-{6 - Severities.Rank(g.MaxSeverity)}' style=\"{Td}\">{sev}</td><td class=\"pkg\" style=\"{Td}\"><a href=\"#item-{i.Rank}\" style=\"color:#0f172a;font-weight:700;text-decoration:none;\">{Html(g.Name)}</a>{isNew} <span style=\"color:#64748b;font-size:11px;\">{Html(g.Ecosystem)}{(i.IsDev ? " · dev" : "")}</span></td><td style=\"{Td}\"><code>{Html(g.ResolvedVersion)}</code></td><td style=\"{Td}\">{fix}</td><td style=\"{Td}\">{Html(i.FixLabel)}</td></tr>");
        }

        b.A("</tbody></table>");
    }

    private static string Strip(string md) => md.Replace("`", "", StringComparison.Ordinal);

    private static void Bucket(StringBuilder b, string title, string subtitle, string accent, List<ActionItem> items, bool interactive)
    {
        if (items.Count == 0) return;
        b.A($"<h2 class=\"details-start\" style=\"margin:22px 0 4px 0;font-size:16px;color:#0f172a;border-bottom:2px solid {accent};padding-bottom:6px;\">{Html(title)} ({items.Count})</h2>")
            .A($"<div style=\"font-size:12px;color:#64748b;margin-bottom:12px;\">{Html(subtitle)}</div>");
        foreach (var i in items)
        {
            var g = i.Group;
            var (sevBg, sevFg) = HtmlUi.SeverityColors(g.MaxSeverity);
            var sevText = Upper(g.MaxSeverity) + (g.MaxRawScore is { } rs ? " " + F1(rs) : "");
            const string Badge = HtmlUi.Badge;
            // Fixed reports have no expand-all, so the most urgent cards start open.
            var open = !interactive && i.Rank <= 10 && i.Priority == "P0" ? " open" : "";
            b.A($"<details data-mirror='{i.Rank}'{open} style=\"border:1px solid #e2e8f0;border-radius:6px;margin-bottom:12px;\">")
                .A("<summary style=\"background:#f8fafc;padding:10px 14px;border-bottom:1px solid #e2e8f0;\">")
                .A($"<span style=\"{Badge}background:#0f172a;color:#ffffff;\">#{i.Rank}</span>")
                .A($"<span style=\"{Badge}background:{sevBg};color:{sevFg};\">{Html(i.Priority)} · {Html(sevText)}</span>");
            if (g.HasKev) b.A($"<span style=\"{Badge}background:#7f1d1d;color:#ffffff;\">CISA KEV</span>");
            if (g.MaxEpss is { } e) b.A($"<span style=\"{Badge}background:#f1f5f9;color:#334155;\">EPSS {Pct0(e)}</span>");
            if (g.BelowSeverityFilter) b.A($"<span style=\"{Badge}background:#fef3c7;color:#92400e;\">{Html(GateTag(true)[3..])}</span>");
            if (ReachTag(g.Reachability) is { Length: > 0 } rt) b.A($"<span style=\"{Badge}background:#f1f5f9;color:#334155;\">{Html(rt[3..])}</span>");
            if (i.UpgradeType is not "none")
            {
                var (ub, uf) = i.UpgradeType switch
                {
                    "patch" => ("#dcfce7", "#166534"),
                    "minor" => ("#e0f2fe", "#075985"),
                    "major" => ("#fef3c7", "#92400e"),
                    _ => ("#f1f5f9", "#475569"),
                };
                b.A($"<span style=\"{Badge}background:{ub};color:{uf};\">{Html(Upper(i.FixLabel))}</span>");
            }

            var target = g.DisplayFix is null
                ? "<span style=\"color:#991b1b;font-weight:600;\">No published fix</span>"
                : g.NeedsFeedApproval
                    ? $"<code style=\"background:#fef3c7;color:#92400e;padding:2px 6px;border-radius:4px;font-weight:700;\">&gt;= {Html(g.DisplayFix)}</code> <span style=\"color:#92400e;font-weight:600;\">published, not in private feed: request approval</span>"
                    : $"<code style=\"background:#dcfce7;color:#166534;padding:2px 6px;border-radius:4px;font-weight:700;\">&gt;= {Html(g.DisplayFix)}</code>";
            b.A($"<div style=\"margin-top:6px;font-size:15px;\"><strong>{Html(g.Name)}</strong>");
            if (g.BaselineStatus is { } st)
            {
                var (bb, bf) = st == "new" ? ("#fee2e2", "#991b1b") : ("#e2e8f0", "#475569");
                b.A($" <span style=\"background:{bb};color:{bf};padding:1px 6px;border-radius:3px;font-size:11px;font-weight:700;\">{Html(Upper(st))}</span>");
            }

            b.A($" <span style=\"color:#64748b;font-size:12px;\">({Html(g.Ecosystem)} · {Html(g.Relationship)}{(i.IsDev ? " · dev" : "")})</span> &nbsp; <code style=\"background:#f1f5f9;padding:2px 6px;border-radius:4px;\">{Html(g.ResolvedVersion)}</code> &rarr; {target}</div></summary>");

            b.A($"<div id=\"item-{i.Rank}\" style=\"padding:12px 14px;\">")
                .A($"<div style=\"margin-bottom:8px;font-size:13px;\"><strong>Impact:</strong> {Html(Plural(g.AdvisoryCount, "advisory", "advisories"))} ({Html(HtmlUi.SeverityWords(g.Counts))}) &nbsp;|&nbsp; <strong>Affected:</strong> {i.ProdProjects.Count} prod, {i.TestProjects.Count} test project(s)</div>");
            if (g.DependencyPath is { Count: > 0 } dp)
            {
                b.A($"<div style=\"margin-bottom:8px;font-size:12px;color:#475569;\"><strong>Introduced By:</strong> <code style=\"background:#f1f5f9;padding:2px 6px;border-radius:3px;\">{Html(string.Join(" -> ", dp))}</code></div>");
            }

            if (i.Guidance.Length > 0) b.A($"<div style=\"margin-bottom:8px;font-size:13px;color:#334155;\"><strong>Action:</strong> {Html(i.Guidance)}</div>");
            if (interactive)
            {
                b.A($"<details><summary>All advisories and locations ({Plural(g.Findings.Count, "finding", "findings")})</summary>");
                foreach (var f in g.Findings)
                {
                    var a = f.Advisory;
                    var ids = string.Join(" / ", a.Aliases.Prepend(a.Id));
                    var link = ActionPlan.BestAdvisoryUrl(a) is { } url ? $"<a href='{Html(url)}'>{Html(ids)}</a>" : Html(ids);
                    b.A($"<p><strong>{link} · {Html(f.Severity.Normalized)}</strong> — {Html(a.Summary)}</p><ul>");
                    foreach (var l in f.Locations)
                    {
                        b.A($"<li>{Html(l.ProjectPath)} · {Html(l.DependencyContext)} · {HtmlUi.Scope(l.IsDev, l.IsTestProject)}");
                        if (l.LocalAlias is { } alias) b.A($" · {Html(alias)}");
                        b.A("</li>");
                    }
                    b.A("</ul>");
                }
                b.A("</details>");
            }
            else if (i.TopAdvisories.Count > 0)
            {
                b.A("<div style=\"margin-bottom:8px;\"><strong style=\"font-size:12px;color:#475569;\">Key Advisories:</strong><ul style=\"margin:4px 0 0 0;padding-left:18px;font-size:13px;\">");
                foreach (var a in i.TopAdvisories)
                {
                    var label = a.Cve is { } cve && cve != a.Id ? $"{a.Id} / {cve}" : a.Id;
                    var link = a.Url is { } u
                        ? $"<a href=\"{Html(u)}\" style=\"color:#2563eb;text-decoration:none;font-weight:600;\">{Html(label)}</a>"
                        : $"<code>{Html(label)}</code>";
                    b.A($"<li>{link} — {Html(Truncate(a.Summary, 150))}</li>");
                }

                b.A("</ul></div>");
            }

            if (!interactive) // interactive lists every location under each advisory instead
            {
                b.A($"<div style=\"margin-bottom:8px;\"><strong style=\"font-size:12px;color:#475569;\">Affected Projects:</strong><ul style=\"margin:4px 0 0 0;padding-left:18px;font-size:12px;{Mono}\">");
                Projects(b, i.ProdProjects, isTest: false, 15);
                Projects(b, i.TestProjects, isTest: true, 8);
                b.A("</ul></div>");
            }
            if (i.FixCommands.Count > 0)
            {
                b.A($"<pre style=\"margin:8px 0 0 0;padding:8px 10px;background:#0f172a;color:#e2e8f0;border-radius:4px;{Mono}font-size:12px;overflow-x:auto;\">{string.Join("\n", i.FixCommands.Select(Html))}</pre>");
            }

            b.A("</div></details>");
        }
    }

    private static void Projects(StringBuilder b, IReadOnlyList<ActionProject> projects, bool isTest, int max)
    {
        var badge = isTest ? " <span style=\"background:#f1f5f9;color:#64748b;padding:1px 5px;border-radius:3px;font-family:sans-serif;font-size:11px;\">test</span>" : "";
        foreach (var p in projects.Take(max))
        {
            var ctx = p.Contexts.Count > 0 && !(p.Contexts.Count == 1 && p.Contexts[0] == ".") ? $" <span style=\"color:#64748b;\">[{Html(string.Join(", ", p.Contexts))}]</span>" : "";
            b.A($"<li>{Html(p.ProjectPath)}{ctx}{badge}</li>");
        }

        if (projects.Count > max) b.A($"<li style=\"color:#64748b;font-family:sans-serif;\">...and {projects.Count - max} more {(isTest ? "test" : "production")} project(s)</li>");
    }
}
