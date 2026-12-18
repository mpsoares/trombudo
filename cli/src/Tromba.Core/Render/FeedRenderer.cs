using System.Text;
using Tromba.Feeds;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

public static class FeedRenderer
{
    internal static string Section(FeedReport report)
    {
        var b = new StringBuilder(HtmlUi.Section(report.Summary(), report.ExitCode != 0));
        foreach (var issue in report.Issues)
            b.Append($"<p>Incomplete | {Html(issue.Project)} | {Html(issue.Reason)}</p>");
        foreach (var item in report.Skipped)
            b.Append($"<p>Skipped | {Html(item.Project)} | {Html(item.Reason)}</p>");
        foreach (var p in report.Packages)
        {
            b.Append($"<details data-item><summary><strong>{Html(p.Status)}</strong> | {Html(p.Ecosystem)} {Html(p.Name)}@{Html(p.Version)} | {Html(p.Reason)}</summary>");
            foreach (var l in p.Locations)
                b.Append($"<p data-fact data-status='{Html(p.Status)}' data-ecosystem='{Html(p.Ecosystem)}' data-project='{Html(l.Project)}' data-relationship='{Html(l.Relationship)}' data-search='{Html(p.Name)} {Html(p.Version)} {Html(l.Context)}'>{Html(l.Project)} | {Html(l.Context)} | {Html(l.Relationship)} | {Html(string.Join(" > ", l.Path ?? []))}</p>");
            b.Append("</details>");
        }
        foreach (var f in report.Fixes)
            b.Append($"<p>Fix for {Html(f.Name)}@{Html(f.Installed)} | Published {Html(f.Published ?? "-")} | Feed {Html(f.Target ?? "-")} | {Html(f.Reason)}{(f.Detail is null ? "" : " (" + Html(f.Detail) + ")")}</p>");
        return b.Append(HtmlUi.End).ToString();
    }

    public static string Csv(FeedReport? report)
    {
        var b = new StringBuilder("ecosystem,package,version,status,reason,project,inventory,context,relationship,path,published_fix,feed_fix,fix_status\r\n");
        if (report is null) return b.Append(",,,not-checked,enable --check-feeds,,,,,,,,\r\n").ToString();
        void Row(params string[] values) => b.AppendJoin(',', values.Select(CsvRenderer.Field)).Append("\r\n");
        foreach (var i in report.Issues) Row("", "", "", "incomplete", i.Reason, i.Project, "", "", "", "", "", "", "");
        foreach (var i in report.Skipped) Row("", "", "", "skipped", i.Reason, i.Project, "", "", "", "", "", "", "");
        var fixes = report.Fixes.ToLookup(f => (f.Ecosystem, f.Name, f.Installed));
        foreach (var p in report.Packages)
        {
            var fix = fixes[(p.Ecosystem, p.Name, p.Version)].FirstOrDefault();
            foreach (var l in p.Locations)
                Row(p.Ecosystem, p.Name, p.Version, p.Status, p.Reason, l.Project, l.Inventory, l.Context, l.Relationship,
                    string.Join(" > ", l.Path ?? []), fix?.Published ?? "", fix?.Target ?? "", fix?.Reason ?? "");
        }
        return b.ToString();
    }
}
