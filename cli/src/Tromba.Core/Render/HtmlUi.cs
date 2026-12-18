using System.Text;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

internal static class HtmlUi
{
    internal static string Section(string label, bool open = false) =>
        $"<details class='section'{(open ? " open" : "")}><summary>{Html(label)}</summary><div class='section-body'>";

    internal const string End = "</div></details>";

    internal static string PolicyPill(string status) => status switch
    {
        PolicyStatuses.Pass => Pill("#15803d", "POLICY PASS"),
        PolicyStatuses.Fail => Pill("#dc2626", "POLICY FAIL"),
        _ => Pill("#475569", "POLICY " + Upper(status)),
    };

    private static string Pill(string bg, string text) =>
        $"<span class='pill' style=\"background:{bg};color:#fff;padding:2px 8px;border-radius:4px;font-weight:700;font-size:12px;\">{Html(text)}</span>";

    internal static (string Bg, string Fg) SeverityColors(string? severity) => severity switch
    {
        Severities.Critical => ("#dc2626", "#ffffff"),
        Severities.High => ("#ea580c", "#ffffff"),
        Severities.Medium => ("#f59e0b", "#1f2937"),
        Severities.Low => ("#0284c7", "#ffffff"),
        _ => ("#64748b", "#ffffff"),
    };

    internal const string Badge = "display:inline-block;font-weight:700;font-size:11px;padding:2px 8px;border-radius:4px;margin-right:6px;white-space:nowrap;";

    /// <summary>"3 high, 2 medium" (zero tiers omitted).</summary>
    internal static string SeverityWords(SeverityCounts c) => string.Join(", ",
        new[] { (c.Critical, "critical"), (c.High, "high"), (c.Medium, "medium"), (c.Low, "low"), (c.Unknown, "unknown") }
            .Where(x => x.Item1 > 0).Select(x => $"{x.Item1} {x.Item2}"));

    /// <summary>Names every discovered inventory that was not assessed, so the reader can close the gap.</summary>
    internal static string CoverageGapList(CoverageSummary c, int max = 20)
    {
        var gaps = c.Items.Where(i => i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported or CoverageStatuses.Failed).ToList();
        if (gaps.Count == 0) return "";
        var b = new StringBuilder("<ul style=\"margin:6px 0 0 0;padding-left:18px;font-size:12px;\">");
        foreach (var g in gaps.Take(max))
            b.Append($"<li><code>{Html(g.ProjectPath)}</code> ({Html(g.Status)}){(g.Reason is null ? "" : ": " + Html(g.Reason))}{(g.Instructions is null ? "" : $"<br><span style=\"color:#78350f;\">{Html(g.Instructions)}</span>")}</li>");
        if (gaps.Count > max) b.Append($"<li>...and {gaps.Count - max} more</li>");
        return b.Append("</ul>").ToString();
    }

    internal static string Card(string label) => label switch
    {
        "Critical" => "data-filter='severity' data-value='critical'",
        "High" => "data-filter='severity' data-value='high'",
        "CISA KEV" => "data-filter='kev' data-value='Listed'",
        "Quick Wins" => "data-filter='change' data-value='Quick win'",
        "Major Upgrades" => "data-filter='change' data-value='Major upgrade'",
        "No Fix" => "data-filter='change' data-value='No fix'",
        "Packages" => "data-filter='all'",
        "Identified" => "data-filter='identified' data-value='Identified'",
        "Permissive" => "data-filter='tier' data-value='permissive'",
        "Weak Copyleft" => "data-filter='tier' data-value='weak-copyleft'",
        "Strong Copyleft" => "data-filter='tier' data-value='strong-copyleft'",
        "Proprietary" => "data-filter='tier' data-value='proprietary'",
        "Curated" => "data-filter='curation' data-value='curated'",
        "Curation conflicts" => "data-filter='curation' data-value='conflict'",
        "Review overdue" => "data-filter='curation' data-value='overdue'",
        "Expired overrides" => "data-filter='curation' data-value='expired'",
        "Unresolved" => "data-filter='resolution' data-value='unresolved'",
        "Unknown" => "data-filter='tier' data-value='unknown'",
        "Violations" => "data-filter='status' data-value='violation'",
        "Exceptions" => "data-filter='status' data-value='excepted'",
        _ => "",
    };

    // Hidden until report.js runs, so script-free viewers never see dead controls or the note about them.
    internal static string Controls(string unit, string? note = null) => $"""
        <div id="tools" hidden data-unit="{unit}">
          {(note is null ? "" : $"<p class=\"note\">{Html(note)}</p>")}
          <div class="fields"><label>Search <input type="search" placeholder="Package, ID or text"></label></div>
          <details class="more" hidden><summary>More filters</summary><div class="fields"></div></details>
          <div class="actions">
            <button type="button" id="reset">Clear filters</button>
            <button type="button" id="expand">Expand all</button>
            <button type="button" id="collapse">Collapse all</button>
          </div>
          <p role="status"></p>
        </div>
        """;

    // Only fixed application code goes into the script. Values live in escaped HTML attributes.
    internal static string Script
    {
        get
        {
            using var stream = typeof(HtmlUi).Assembly.GetManifestResourceStream("Tromba.Render.report.js")!;
            using var reader = new StreamReader(stream);
            return "<script>\n" + reader.ReadToEnd().ReplaceLineEndings("\n") + "</script>";
        }
    }

    internal static string Scope(bool? dev, bool test) => test ? "Test" : dev == true ? "Development" : "Production";

    // A fact represents one location of one finding. All active filters must match the same fact.
    internal static void FindingFacts(StringBuilder b, Finding f, string attributes)
    {
        var p = f.Package;
        var a = f.Advisory;
        var search = $"{p.Name} {p.ResolvedVersion} {a.Id} {string.Join(" ", a.Aliases)} {a.Summary}";
        var common = $"data-ecosystem='{Html(p.Ecosystem)}' data-severity='{Html(f.Severity.Normalized)}' data-fix='{(f.IsFixable ? "Available" : "Unavailable")}'";
        if (f.Locations.Count == 0) Location(null);
        foreach (var l in f.Locations) Location(l);

        void Location(FindingLocation? l)
        {
            var scope = Scope(l?.IsDev ?? f.DependencyContext.IsDev, l?.IsTestProject ?? f.TestOnly);
            var rel = l?.DependencyContext ?? f.DependencyContext.Relationship;
            var reach = l?.Reachability?.Status ?? (l is null ? f.Reachability?.Status : null) ?? "unknown";
            b.Append($"<span hidden data-fact {attributes} {common} data-search='{Html(search)}' data-project='{Html(l?.ProjectPath)}' data-alias='{Html(l?.LocalAlias)}' ")
                .Append($"data-relationship='{Html(rel)}' data-environment='{scope}' data-reachability='{Html(reach)}'></span>");
        }
    }

    internal static void RuleFacts(StringBuilder b, SuppressionDecision rule)
    {
        var expiry = rule.Expired ? "Expired" : rule.ExpiringSoon ? "Due soon" : "Later";
        var fields = $"data-author='{Html(rule.Author ?? "Not recorded")}' data-kind='{Html(rule.Kind)}' data-expiry='{expiry}' data-status='{rule.Status}' "
            + $"data-attribution='{(rule.Author is null ? "Missing" : "Recorded")}' data-scope='{(rule.Package is null ? "All packages" : "Package specific")}' "
            + $"data-rule='{Html($"{rule.Id} {rule.Package} {rule.Reason}")}'";
        if (rule.Matches.Count == 0) b.Append($"<span hidden data-fact {fields}{RuleEcosystem(rule.Package)}></span>");
        foreach (var f in rule.Matches) FindingFacts(b, f, fields);
    }

    // Expired and unmatched rules have no findings, so an explicit ecosystem:name scope is their only ecosystem evidence.
    private static string RuleEcosystem(string? package)
    {
        var colon = package?.IndexOf(':', StringComparison.Ordinal) ?? -1;
        if (colon <= 0) return "";
        var ecosystem = package![..colon].Trim();
        ecosystem = new[] { Ecosystems.NuGet, Ecosystems.Npm }.FirstOrDefault(e => e.Equals(ecosystem, StringComparison.OrdinalIgnoreCase)) ?? ecosystem;
        return $" data-ecosystem='{Html(ecosystem)}'";
    }

    internal const string Styles = """
        <style>
        body {line-height:1.5;overflow-wrap:anywhere}
        table[role=presentation] {table-layout:fixed}
        @media screen and (max-width:760px) {
          table[role=presentation] tr {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px}
        }
        .section {margin:16px 0;border:1px solid #dbe3ee;border-radius:8px;background:white}
        summary {cursor:pointer;padding:12px 14px;font-weight:650;font-size:15px;color:#0f2744;background:#f4f7fb;border-radius:7px}
        .curation {max-width:225px;margin-top:5px}
        .curation summary {font-size:12px;padding:5px 7px}
        .curation dl {width:190px;max-width:100%;margin:4px 0;padding:0 6px;overflow-wrap:anywhere}
        .curation dt {font-weight:600;color:#475569;margin-top:6px}
        .curation dd {margin:0}
        summary:hover {background:#e8f1fc}
        :focus-visible {outline:3px solid #1565c0;outline-offset:2px}
        .section-body {padding:10px;overflow-x:auto}
        .section-body table {min-width:600px}
        .section-body tbody tr:hover {background:#f1f7ff}
        [hidden] {display:none!important}
        .queue th {white-space:nowrap}
        .queue td {overflow-wrap:break-word}
        .queue td.pkg {overflow-wrap:anywhere}
        .queue a:hover {text-decoration:underline!important}
        [id^=item-] {scroll-margin-top:96px}
        .audit {margin:0;background:#f1f5f9;color:#243750;font:14px/1.5 system-ui,sans-serif}
        .audit main {max-width:1180px;margin:20px auto;background:white}
        .audit header,.audit article {padding:24px}
        .audit header {background:#0f2039;color:white}
        .audit h1 {display:flex;align-items:center;margin:0 0 8px;gap:10px;font-size:23px}
        .audit table {width:100%;border-collapse:collapse;text-align:left}
        .audit th,.audit td {padding:9px;vertical-align:top;border-bottom:1px solid #e2e8f0}
        .audit td:first-child {width:42%}
        .audit .evidence {border-top:1px solid #cbd5e1;padding-top:10px}
        .warning,.due {color:#92400e;background:#fff7ed;font-weight:600}
        .cards,.fields,.actions {display:flex;flex-wrap:wrap;gap:10px}
        .cards>div {flex:1 1 115px;background:#eff6ff;color:#18478b;padding:12px;border-radius:8px}
        .cards strong {display:block;font-size:22px}
        #tools {padding:16px;margin:18px 0;background:#f6f9fd;border:1px solid #d5e0ee;border-radius:10px;font-size:13px;color:#183150}
        .fields label {font-weight:600;flex:1 1 130px;min-width:0}
        .fields input,.fields select,.actions button {display:block;box-sizing:border-box;width:100%;font:inherit;font-weight:400;background:white;color:#183150;border:1px solid #aec1d9;border-radius:6px;padding:7px;margin-top:4px}
        .actions button {width:auto;margin-top:14px;cursor:pointer}
        .actions button:hover {background:#e2edfa}
        #tools p {margin:10px 0 0;font-weight:600}
        #tools p.note {margin:0 0 10px;font-weight:400;color:#475569}
        #tools .more {margin-top:10px}
        #tools .more>summary {display:inline-block;padding:4px 0;background:none;font-size:13px;color:#1d4ed8}
        [data-filter].active {outline:2px solid #1565c0;outline-offset:-2px}
        details[data-mirror] details>summary {padding:4px 0;background:none;font-size:13px;font-weight:600;color:#1d4ed8}
        details[data-mirror] details>summary:hover {background:none;text-decoration:underline}
        .link-button {background:transparent;color:inherit;font:inherit;border:0;text-align:inherit;width:100%;padding:0;cursor:pointer}
        .link-button:hover {text-decoration:underline}
        th button:after {content:" ↕"}
        [aria-sort=ascending] button:after {content:" ↑"}
        [aria-sort=descending] button:after {content:" ↓"}
        @media print {
          body {background:#fff!important;padding:0!important}
          .report {border:0!important;border-radius:0!important;max-width:none!important}
          .report-head {background:#fff!important;padding:0 0 10px!important;border-bottom:2px solid #0f172a}
          .report-head *:not(.pill) {color:#1f2937!important}
          .report-head code {background:#f1f5f9!important}
          .report-head + div {padding:12px 0!important}
          details[data-mirror] {break-inside:avoid}
          .details-start {break-before:page}
          table[role=presentation] td {overflow-wrap:normal!important}
          .fields,.actions,th button:after {display:none!important}
          .audit main,.audit article {margin:0;padding:0}
          .audit th:first-child {width:42%}
          .cards {display:grid;grid-template-columns:repeat(3,1fr)}
          .cards>div {padding:6px}
          .audit header {background:white;color:black}
          body * {print-color-adjust:exact}
          details::details-content {display:block!important;content-visibility:visible!important}
          .section-body,pre {overflow:visible!important}
          .section-body table {min-width:0;table-layout:fixed;font-size:8pt!important}
          table[role=presentation] td,.section-body td,.section-body th {padding:3px!important}
          .section-body td * {white-space:normal!important;overflow-wrap:anywhere;font-size:inherit!important}
          table[role=presentation] td * {font-size:9pt!important}
          .section-body td .sev {white-space:nowrap!important;font-size:7pt!important}
          pre {white-space:pre-wrap}
          summary,tr {break-inside:avoid}
          summary {break-after:avoid}
          #tools.idle,#tools .note,#tools .more>summary {display:none!important}
        }
        </style>
        """;
}
