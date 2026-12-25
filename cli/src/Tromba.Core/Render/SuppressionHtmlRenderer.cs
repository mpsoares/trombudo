using System.Globalization;
using System.Text;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

internal static class SuppressionHtmlRenderer
{
    internal static string Render(AssessmentReport report, bool interactive)
    {
        var rules = report.SuppressionDecisions;
        var managedRules = report.Managed?.SuppressionDecisions ?? [];
        var m = report.Metadata;
        var b = new StringBuilder();
        b.Append("<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>")
            .Append("<title>Tromba | Suppression register</title>").Append(Brand.FaviconLink).Append(HtmlUi.Styles)
            .Append("</head><body class='audit'><main><header><h1>").Append(Brand.HeaderIcon(32)).Append(" Suppression register</h1>")
            .Append($"<div>{Html(m.TargetPath)} · {Html(m.ScanTimestamp)} · {Html(m.ToolVersion)}</div>")
            .Append($"<div>Assessment <strong>{Html(report.AssessmentStatus)}</strong> · Policy <strong>{Html(report.PolicyStatus)}</strong> · {report.Coverage.Assessed} inventories assessed</div></header>")
            .Append("<article>");
        if (m.ConfigPath is { Length: > 0 } config) b.Append($"<p>Configuration · <code>{Html(config)}</code></p>");
        var eligible = Eligible(report.Coverage);
        if (report.Coverage.Assessed < eligible)
            b.Append($"<p class='warning'><strong>Partial coverage.</strong> {report.Coverage.Assessed} of {eligible} eligible projects assessed. {Html(CoverageGaps(report.Coverage))}.</p>");
        if (report.AssessmentStatus != AssessmentStatuses.Complete)
        {
            b.Append("<p class='warning'><strong>Incomplete assessment.</strong> Matches may be missing. Review coverage before changing any rule.</p>");
        }

        var totalRules = rules.Count + managedRules.Count;
        var applied = rules.Where(d => d.Status == "Applied").ToList();
        var totalSuppressed = applied.Sum(d => d.Matches.Count) + managedRules.Sum(d => d.Matches.Count);
        b.Append($"<p><strong>{totalRules} configured rules</strong> ({rules.Count} native{(managedRules.Count > 0 ? $", {managedRules.Count} managed" : "")}) · {totalSuppressed} suppressed findings · {applied.Sum(d => d.Matches.Sum(f => f.Locations.Count))} native locations</p>")
            .Append("<p>All rules in this scan, before display filters. Dates are inclusive through the end of the UTC day. Review flags can overlap.</p>");
        if (totalRules == 0) b.Append("<p>No suppression rules configured.</p>");
        else
        {
            b.Append("<div class='cards'>");
            Card("Applied", rules.Count(d => d.Status == "Applied") + managedRules.Count(d => d.Status == "Applied"), "status", "Applied");
            if (rules.Any(d => d.NotApproved)) Card("Not approved", rules.Count(d => d.Status == "Not approved"), "status", "Not approved");
            Card("Expires in 0–30 days", rules.Count(d => d.ExpiringSoon) + managedRules.Count(d => d.ExpiringSoon), "expiry", "Due soon");
            Card("Expired", rules.Count(d => d.Expired) + managedRules.Count(d => d.Expired), "status", "Expired");
            Card("Unmatched", rules.Count(d => d.Status == "Unmatched") + managedRules.Count(d => d.Status == "Unmatched"), "status", "Unmatched");
            Card("Missing author", rules.Count(d => d.Author is null) + managedRules.Count(d => d.Author is null), "attribution", "Missing");
            Card("Broad scope", rules.Count(d => d.Package is null), "scope", "All packages");
            b.Append("</div>");
            if (interactive) b.Append(HtmlUi.Controls("rules"));
            foreach (var group in rules.GroupBy(d => d.Status).OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                b.Append(HtmlUi.Section($"{group.Key} rules ({group.Count()})", open: true));
                if (group.Key == "Unmatched")
                    b.Append("<p>No findings credited to these rules. An earlier rule, an exclusion or incomplete coverage may explain this. Review before removal.</p>");
                if (group.Key == "Not approved") b.Append("<p>These rules hide nothing until they are approved in the portal. Their findings still count.</p>");
                if (group.Key == "Expired") b.Append("<p>These rules no longer suppress findings.</p>");
                b.Append("<table data-grid><thead><tr><th>Rule and scope</th><th>Findings</th><th>Decision</th><th>Author</th><th>Expires (UTC)</th></tr></thead><tbody>");
                foreach (var rule in group.OrderBy(d => d.Expires, StringComparer.Ordinal)) Row(b, rule, interactive);
                b.Append("</tbody></table>").Append(HtmlUi.End);
            }

            if (managedRules.Count > 0)
            {
                foreach (var group in managedRules.GroupBy(d => d.Status).OrderBy(g => g.Key, StringComparer.Ordinal))
                {
                    b.Append(HtmlUi.Section($"Managed {group.Key} rules ({group.Count()})", open: true));
                    b.Append("<table data-grid><thead><tr><th>Managed rule and scope</th><th>Findings</th><th>Decision</th><th>Author</th><th>Expires (UTC)</th></tr></thead><tbody>");
                    foreach (var rule in group.OrderBy(d => d.Expires, StringComparer.Ordinal)) ManagedRow(b, rule, interactive);
                    b.Append("</tbody></table>").Append(HtmlUi.End);
                }
            }
        }

        b.Append("</article></main>");
        if (interactive && totalRules > 0) b.Append(HtmlUi.Script);
        return b.Append("</body></html>\n").ToString();

        void Card(string label, int count, string field, string value) =>
            b.Append($"<div data-filter='{field}' data-value='{value}'><strong>{count}</strong> {label}</div>");
    }

    private static void Row(StringBuilder b, SuppressionDecision rule, bool interactive)
    {
        var days = rule.DaysRemaining switch
        {
            null => "Unknown",
            < 0 => "Expired",
            0 => "Expires today",
            1 => "1 day left",
            var n => n.Value.ToString(CultureInfo.InvariantCulture) + " days left",
        };
        b.Append($"<tr data-item><td data-sort='{Html(rule.Id)}'>");
        if (interactive) HtmlUi.RuleFacts(b, rule);
        b.Append($"<details><summary>{Html(rule.Id)}<br><small>{Html(rule.Package ?? "All packages · broad rule")}</small></summary>")
            .Append($"<p><strong>Reason</strong> {Html(rule.Reason)}</p>");
        foreach (var f in rule.Matches)
        {
            var a = f.Advisory;
            b.Append($"<div class='evidence'><strong>{Html(a.Id)} · {Html(f.Severity.Normalized)}</strong>")
                .Append($"<br>{Html(f.Package.Ecosystem)} / {Html(f.Package.Name)}@{Html(f.Package.ResolvedVersion)}");
            if (a.Aliases.Count > 0) b.Append($"<br>Aliases · {Html(string.Join(", ", a.Aliases))}");
            b.Append($"<p>{Html(a.Summary)}</p><p>Recommended fix · {Html(f.RecommendedFix ?? "Not recorded")}</p>");
            foreach (var l in f.Locations)
            {
                b.Append($"<p><strong>{Html(l.ProjectPath)}</strong> · {Html(l.DependencyContext)}<br>Inventory · {Html(l.InventoryPath)}");
                if (l.LocalAlias is { Length: > 0 } alias) b.Append($"<br>Local alias · {Html(alias)}");
                if (l.Context is not ("" or ".")) b.Append($"<br>Context · {Html(l.Context)}");
                if (l.DependencyPath is { Count: > 0 } path) b.Append($"<br>Path · {Html(string.Join(" → ", path))}");
                b.Append("</p>");
            }
            b.Append("</div>");
        }
        b.Append($"</details></td><td>{rule.Matches.Count}</td><td>{Html(rule.Kind)}</td><td>{Html(rule.Author ?? "Not recorded")}</td>")
            .Append($"<td data-sort='{Html(rule.Expires)}'>{Html(rule.Expires)}<br><small{(rule.ExpiringSoon || rule.Expired ? " class='due'" : "")}>{days}</small></td></tr>");
    }

    private static void ManagedRow(StringBuilder b, ManagedSuppressionDecision rule, bool interactive)
    {
        var days = rule.DaysRemaining switch
        {
            null => "Unknown",
            < 0 => "Expired",
            0 => "Expires today",
            1 => "1 day left",
            var n => n.Value.ToString(CultureInfo.InvariantCulture) + " days left",
        };
        var scope = $"trivy/{rule.Category} · {rule.Target}"
            + (rule.Resource is null ? "" : $" · {rule.Resource}")
            + (rule.Package is null ? "" : $" · {rule.Package}");
        b.Append($"<tr data-item><td data-sort='{Html(rule.RuleId)}'>");
        if (interactive)
        {
            var expiry = rule.Expired ? "Expired" : rule.ExpiringSoon ? "Due soon" : "Later";
            b.Append($"<span hidden data-fact data-engine='trivy' data-category='{Html(rule.Category)}' data-author='{Html(rule.Author ?? "Not recorded")}' data-kind='{Html(rule.Kind)}' data-expiry='{expiry}' data-status='{rule.Status}' data-attribution='{(rule.Author is null ? "Missing" : "Recorded")}' data-search='{Html($"{rule.Category} {rule.RuleId} {rule.Target} {rule.Reason}")}'></span>");
        }

        b.Append($"<details><summary>{Html(rule.RuleId)}<br><small>{Html(scope)}</small></summary>")
            .Append($"<p><strong>Reason</strong> {Html(rule.Reason)}</p>");
        foreach (var mf in rule.Matches)
        {
            var loc = mf.StartLine is { } sl ? $"{mf.Target}:{sl}" : mf.Target;
            b.Append($"<div class='evidence'><strong>{Html(mf.RuleId)} · {Html(mf.Severity)}</strong>")
                .Append($"<br>trivy/{Html(mf.Category)} · {Html(loc)}<p>{Html(mf.Title)}</p></div>");
        }

        b.Append($"</details></td><td>{rule.Matches.Count}</td><td>{Html(rule.Kind)}</td><td>{Html(rule.Author ?? "Not recorded")}</td>")
            .Append($"<td data-sort='{Html(rule.Expires)}'>{Html(rule.Expires)}<br><small{(rule.ExpiringSoon || rule.Expired ? " class='due'" : "")}>{days}</small></td></tr>");
    }
}
