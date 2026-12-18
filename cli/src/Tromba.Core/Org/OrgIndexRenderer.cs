using System.Globalization;
using System.Text;
using Tromba.Model;
using Tromba.Render;
using static Tromba.Render.ReportText;

namespace Tromba.Org;

/// <summary>
/// Aggregate org dashboard: self-contained HTML (inline CSS and SVG, no script, no external assets), every value escaped,
/// links only to the per-repository reports written next to it.
/// </summary>
public static class OrgIndexRenderer
{
    private const int MaxShared = 25;
    private const int SparkPoints = 20;
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static string Render(OrgSummary s)
    {
        var b = new StringBuilder();
        var prev = s.History.Count > 1 ? s.History[^2] : null;
        var failing = s.Repos.Count(r => r.FatalError is not null || r.Report!.PolicyStatus == PolicyStatuses.Fail);
        var title = $"{ToolInfo.Name} organization report";
        b.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n")
            .Append(CultureInfo.InvariantCulture, $"<title>{Html(title)}</title>\n")
            .Append(Brand.FaviconLink)
            .Append("<style>")
            .Append("body{margin:0;padding:20px;background:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5}")
            .Append(".wrap{max-width:1180px;margin:0 auto;background:#fff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden}")
            .Append(".hd{background:#0f172a;color:#f8fafc;padding:20px 24px}.hd h1{margin:0 0 6px;font-size:20px;display:flex;align-items:center}.hd div{font-size:13px;color:#cbd5e1}")
            .Append(".bd{padding:20px 24px}h2{font-size:16px;margin:24px 0 8px;color:#0f172a}")
            .Append(".kpis{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:8px}.kpi{flex:1 1 130px;border-radius:6px;padding:10px 12px;border:1px solid #e5e7eb}")
            .Append(".kpi .l{font-size:12px;color:#475569}.kpi .v{font-size:22px;font-weight:700}.kpi .d{font-size:12px}")
            .Append("table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:middle}")
            .Append("th{background:#f8fafc;color:#334155;font-weight:600;white-space:nowrap}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}")
            .Append(".b{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-weight:600}")
            .Append(".fail{background:#fee2e2;color:#991b1b}.pass{background:#dcfce7;color:#166534}.err{background:#fef3c7;color:#92400e}.na{background:#e2e8f0;color:#334155}")
            .Append(".up{color:#b91c1c}.down{color:#15803d}.muted{color:#64748b}code{font-family:Consolas,Monaco,monospace;font-size:12px}")
            .Append("a{color:#1d4ed8;text-decoration:none}a:hover{text-decoration:underline}")
            .Append("</style>\n</head>\n<body>\n<div class=\"wrap\">\n");

        b.Append(CultureInfo.InvariantCulture, $"<div class=\"hd\"><h1>{Brand.HeaderIcon(32)}<span>{Html(title)}</span></h1><div>{s.Repos.Count} repositories &nbsp;|&nbsp; Generated {Html(s.GeneratedAt)} &nbsp;|&nbsp; Source {Html(s.Source)} &nbsp;|&nbsp; {Html(ToolInfo.Name + " " + ToolInfo.Version)}");
        if (prev is not null)
        {
            b.Append(CultureInfo.InvariantCulture, $" &nbsp;|&nbsp; Compared with run {Html(prev.Timestamp)}");
        }

        b.Append("</div></div>\n<div class=\"bd\">\n<div class=\"kpis\">");
        var t = s.Totals;
        var p = prev?.Totals;
        Kpi(b, "Critical", t.Critical, p?.Critical, "#dc2626", "#fef2f2");
        Kpi(b, "High", t.High, p?.High, "#ea580c", "#fff7ed");
        Kpi(b, "CISA KEV", t.Kev, p?.Kev, "#991b1b", "#fef2f2");
        Kpi(b, "Findings", t.Findings, p?.Findings, "#0f172a", "#f8fafc");
        Kpi(b, "Fixable", t.Fixable, p?.Fixable, "#15803d", "#f0fdf4");
        Kpi(b, "Repos failing", failing, null, "#7c2d12", "#fff7ed");
        b.Append("</div>\n");

        var hasManaged = s.Repos.Any(r => r.Report?.Managed is not null);
        if (s.History.Count >= 2)
        {
            b.Append(CultureInfo.InvariantCulture, $"<h2>Trend (last {s.History.Count} runs{(hasManaged ? " · native dependency findings" : "")})</h2>\n");
            Trend(b, s.History);
        }
        else
        {
            b.Append("<p class=\"muted\">First run in this output folder: the trend chart and new/resolved counts appear from the next run (keep <code>history.json</code> and <code>repos/*/report.json</code> between runs).</p>\n");
        }

        b.Append($"<h2>Repositories</h2>\n<table><thead><tr><th>Repository</th><th>Status</th><th class=\"n\">Crit</th><th class=\"n\">High</th><th class=\"n\">Med</th><th class=\"n\">Low</th><th class=\"n\">KEV</th><th class=\"n\">Findings</th><th class=\"n\">Fixable</th><th class=\"n\">Quick-win pkgs</th><th class=\"n\">Coverage</th><th class=\"n\">New</th><th class=\"n\">Resolved</th>{(hasManaged ? "<th>Managed</th>" : "")}<th>Trend</th></tr></thead><tbody>\n");
        foreach (var r in s.ByRisk)
        {
            var link = r.Report is null ? Html(r.Repo.Name) : $"<a href=\"repos/{Html(r.Repo.Slug)}/report.html\">{Html(r.Repo.Name)}</a>";
            b.Append("<tr><td>").Append(link).Append("</td><td>").Append(Badge(r)).Append("</td>");
            if (r.Report is null)
            {
                b.Append(CultureInfo.InvariantCulture, $"<td colspan=\"{(hasManaged ? 13 : 12)}\" class=\"muted\">{Html(Truncate(r.FatalError ?? "", 200))}</td></tr>\n");
                continue;
            }

            Num(b, r.Critical, r.Critical > 0 ? "#dc2626" : null);
            Num(b, r.High, r.High > 0 ? "#ea580c" : null);
            Num(b, r.Medium, null);
            Num(b, r.Low, null);
            Num(b, r.Kev, r.Kev > 0 ? "#991b1b" : null);
            Num(b, r.Findings, null);
            Num(b, r.Fixable, null);
            Num(b, r.QuickWinPackages, null);
            b.Append(CultureInfo.InvariantCulture, $"<td class=\"n\">{F1(r.Coverage)}%</td>");
            b.Append("<td class=\"n\">").Append(r.New is { } n ? (n > 0 ? $"<span class=\"up\">+{n}</span>" : "0") : "<span class=\"muted\">-</span>").Append("</td>");
            b.Append("<td class=\"n\">").Append(r.Resolved is { } res ? (res > 0 ? $"<span class=\"down\">-{res}</span>" : "0") : "<span class=\"muted\">-</span>").Append("</td>");
            if (hasManaged)
            {
                b.Append("<td>").Append(ManagedCell(r)).Append("</td>");
            }

            b.Append("<td>").Append(Spark(s.History.Select(h => h.Repos.TryGetValue(r.Repo.Slug, out var c) ? (int?)c.Findings : null).TakeLast(SparkPoints).ToList())).Append("</td></tr>\n");
        }

        b.Append("</tbody></table>\n");

        var shared = s.Shared.Where(x => x.Repos.Count > 1).Take(MaxShared).ToList();
        if (shared.Count > 0)
        {
            b.Append("<h2>Vulnerable packages shared across repositories</h2>\n<p class=\"muted\">One upgrade (or a shared central version) clears these in every listed repository.</p>\n");
            b.Append("<table><thead><tr><th>Package</th><th>Version</th><th>Severity</th><th>Fix</th><th class=\"n\">Repos</th><th class=\"n\">Advisories</th><th>Repositories</th></tr></thead><tbody>\n");
            foreach (var x in shared)
            {
                b.Append(CultureInfo.InvariantCulture, $"<tr><td><code>{Html(x.Name)}</code> <span class=\"muted\">{Html(x.Ecosystem)}</span></td><td><code>{Html(x.Version)}</code></td>")
                    .Append(CultureInfo.InvariantCulture, $"<td>{Html(Upper(x.MaxSeverity))}{(x.Kev ? " <span class=\"b fail\">KEV</span>" : "")}</td>")
                    .Append(CultureInfo.InvariantCulture, $"<td>{(x.TargetFix is null ? "<span class=\"muted\">no fix</span>" : "<code>" + Html(x.TargetFix) + "</code>")}</td>")
                    .Append(CultureInfo.InvariantCulture, $"<td class=\"n\">{x.Repos.Count}</td><td class=\"n\">{x.Advisories}</td><td>{Html(Truncate(string.Join(", ", x.Repos), 240))}</td></tr>\n");
            }

            b.Append("</tbody></table>\n");
        }

        b.Append($"<p class=\"muted\" style=\"margin-top:24px;font-size:12px\">Counts are findings within each repository's assessed scope, after its own configuration (suppressions, filters).{(hasManaged ? " Historical trend counts track native dependency findings only; per-repository managed status is shown in the Managed column." : "")} Per-repository details: <code>repos/&lt;name&gt;/report.html</code> and <code>report.json</code>; machine-readable aggregate: <code>org-summary.json</code>; trend data: <code>history.json</code>.</p>\n");
        b.Append("</div>\n</div>\n</body>\n</html>\n");
        return b.ToString();
    }

    private static void Kpi(StringBuilder b, string label, int value, int? previous, string fg, string bg)
    {
        b.Append(CultureInfo.InvariantCulture, $"<div class=\"kpi\" style=\"background:{bg}\"><div class=\"l\">{Html(label)}</div><div class=\"v\" style=\"color:{fg}\">{value}</div>");
        if (previous is { } pv)
        {
            var d = value - pv;
            b.Append(d switch
            {
                > 0 => $"<div class=\"d up\">&#9650; +{d.ToString(Inv)} since last run</div>",
                < 0 => $"<div class=\"d down\">&#9660; {d.ToString(Inv)} since last run</div>",
                _ => "<div class=\"d muted\">no change</div>",
            });
        }

        b.Append("</div>");
    }

    private static void Num(StringBuilder b, int v, string? color) =>
        b.Append(color is null || v == 0 ? $"<td class=\"n\">{v.ToString(Inv)}</td>" : $"<td class=\"n\" style=\"color:{color};font-weight:600\">{v.ToString(Inv)}</td>");

    private static string ManagedCell(OrgRepoResult r)
    {
        if (r.Report?.Managed is not { } m) return "<span class=\"muted\">-</span>";
        var failed = m.Runs.Count(x => x.Status == ManagedRunStatuses.Failed);
        var blocking = m.Findings.Count(mf => r.Report.Metadata.PolicyDecision?.BlocksManaged(mf) == true);
        if (failed > 0) return $"<span class=\"b err\">{failed} failed</span>" + (m.Findings.Count > 0 ? $" · {m.Findings.Count}" : "");
        if (blocking > 0) return $"<span class=\"b fail\">{blocking} blocking</span>" + (m.Findings.Count > blocking ? $" / {m.Findings.Count}" : "");
        if (m.Findings.Count > 0) return $"{m.Findings.Count} finding(s)";
        if (m.Runs.All(x => x.Status == ManagedRunStatuses.Inapplicable)) return "<span class=\"muted\">n/a</span>";
        return "<span class=\"b pass\">clean</span>";
    }

    private static string Badge(OrgRepoResult r)
    {
        if (r.FatalError is not null) return "<span class=\"b err\">error</span>";
        var rep = r.Report!;
        if (r.Empty) return "<span class=\"b na\">no inputs</span>";
        if (rep.AssessmentStatus != AssessmentStatuses.Complete) return $"<span class=\"b err\">{Html(rep.AssessmentStatus)}</span>";
        return rep.PolicyStatus switch
        {
            PolicyStatuses.Fail => "<span class=\"b fail\">fail</span>",
            PolicyStatuses.Pass => "<span class=\"b pass\">pass</span>",
            _ => $"<span class=\"b na\">{Html(rep.PolicyStatus)}</span>",
        };
    }

    /// <summary>Tiny inline SVG line of a repository's finding count over the kept runs (gaps where it was not scanned).</summary>
    private static string Spark(List<int?> values)
    {
        if (values.Count(v => v.HasValue) < 2)
        {
            return "<span class=\"muted\">-</span>";
        }

        const int w = 90, h = 22;
        var max = Math.Max(1, values.Max(v => v ?? 0));
        var step = values.Count > 1 ? (double)(w - 4) / (values.Count - 1) : 0;
        var pts = new StringBuilder();
        for (var i = 0; i < values.Count; i++)
        {
            if (values[i] is not { } v) continue;
            var x = 2 + i * step;
            var y = h - 2 - (double)v / max * (h - 4);
            pts.Append(CultureInfo.InvariantCulture, $"{x:0.#},{y:0.#} ");
        }

        var last = values.Last(v => v.HasValue)!.Value;
        var first = values.First(v => v.HasValue)!.Value;
        var color = last > first ? "#b91c1c" : last < first ? "#15803d" : "#64748b";
        return $"<svg width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"findings {first.ToString(Inv)} to {last.ToString(Inv)}\"><polyline fill=\"none\" stroke=\"{color}\" stroke-width=\"1.5\" points=\"{pts.ToString().TrimEnd()}\"/></svg>";
    }

    /// <summary>Org trend: findings, critical+high and KEV per run on a shared axis.</summary>
    private static void Trend(StringBuilder b, IReadOnlyList<OrgRun> runs)
    {
        const int w = 1120, h = 180, left = 44, right = 12, top = 12, bottom = 28;
        var series = new (string Label, string Color, Func<OrgCounts, int> Value)[]
        {
            ("KEV", "#991b1b", c => c.Kev),
            ("Critical + high", "#ea580c", c => c.Critical + c.High),
            ("Findings", "#334155", c => c.Findings),
        };
        var max = Math.Max(1, runs.Max(r => r.Totals.Findings));
        var step = (double)(w - left - right) / Math.Max(1, runs.Count - 1);
        double X(int i) => left + i * step;
        double Y(int v) => top + (h - top - bottom) * (1 - (double)v / max);

        b.Append("<div style=\"font-size:12px;color:#334155;margin:0 0 4px\">");
        foreach (var (label, color, _) in series)
        {
            b.Append(CultureInfo.InvariantCulture, $"<span style=\"display:inline-block;width:14px;height:3px;background:{color};vertical-align:middle;margin:0 5px 0 14px\"></span>{Html(label)}");
        }

        b.Append("</div>\n");
        b.Append(CultureInfo.InvariantCulture, $"<svg width=\"100%\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Findings trend\" style=\"max-width:{w}px;border:1px solid #e5e7eb;border-radius:6px;background:#fff\">");
        foreach (var frac in new[] { 0.0, 0.5, 1.0 })
        {
            var v = (int)Math.Round(max * frac);
            var y = Y(v);
            b.Append(CultureInfo.InvariantCulture, $"<line x1=\"{left}\" x2=\"{w - right}\" y1=\"{y:0.#}\" y2=\"{y:0.#}\" stroke=\"#e5e7eb\"/><text x=\"{left - 6}\" y=\"{y + 4:0.#}\" font-size=\"11\" text-anchor=\"end\" fill=\"#64748b\">{v}</text>");
        }

        foreach (var (label, color, value) in series)
        {
            var pts = string.Join(' ', runs.Select((r, i) => string.Create(Inv, $"{X(i):0.#},{Y(value(r.Totals)):0.#}")));
            b.Append(CultureInfo.InvariantCulture, $"<polyline fill=\"none\" stroke=\"{color}\" stroke-width=\"2\"{(label == "Findings" ? " stroke-dasharray=\"6 4\"" : "")} points=\"{pts}\"><title>{Html(label)}</title></polyline>");
            for (var i = 0; i < runs.Count; i++)
            {
                b.Append(CultureInfo.InvariantCulture, $"<circle cx=\"{X(i):0.#}\" cy=\"{Y(value(runs[i].Totals)):0.#}\" r=\"2.5\" fill=\"{color}\"><title>{Html(runs[i].Timestamp)}: {Html(label)} {value(runs[i].Totals)}</title></circle>");
            }
        }

        b.Append(CultureInfo.InvariantCulture, $"<text x=\"{left}\" y=\"{h - 8}\" font-size=\"11\" fill=\"#64748b\">{Html(Day(runs[0].Timestamp))}</text>");
        b.Append(CultureInfo.InvariantCulture, $"<text x=\"{w - right}\" y=\"{h - 8}\" font-size=\"11\" text-anchor=\"end\" fill=\"#64748b\">{Html(Day(runs[^1].Timestamp))}</text>");
        b.Append("</svg>\n");
    }

    private static string Day(string ts) => ts.Length >= 16 ? ts[..16].Replace('T', ' ') + "Z" : ts;
}
