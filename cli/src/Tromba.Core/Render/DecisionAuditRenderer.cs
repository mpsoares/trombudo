using System.Globalization;
using System.Text;
using Tromba.Engine;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

/// <summary>Renders <c>tromba audit</c>: table, markdown, html or json.</summary>
public static class DecisionAuditRenderer
{
    public static string? NormalizeFormat(string? fmt) => (fmt ?? "").Trim().ToLowerInvariant() switch
    {
        "table" => "table",
        "md" or "markdown" => "markdown",
        "html" => "html",
        "json" => "json",
        _ => null,
    };

    public static string Render(DecisionAuditReport r, string format) => format switch
    {
        "markdown" => Markdown(r),
        "html" => RenderHtml(r),
        "json" => Json(r),
        _ => Table(r),
    };

    private static string Matches(DecisionEntry e) => e.Matches?.ToString(CultureInfo.InvariantCulture) ?? "not checked";

    private static string Summary(DecisionAuditReport r)
    {
        var counts = DecisionAudit.AllFlags.Select(f => (f, n: r.Entries.Count(e => e.Flags.Contains(f)))).Where(x => x.n > 0)
            .Select(x => $"{x.n} {x.f}");
        return $"{r.Entries.Count} decisions" + (counts.Any() ? ": " + string.Join(", ", counts) : "");
    }

    private static string Inventory(DecisionAuditReport r) =>
        r.Packages is { } n ? $"{n} package versions" : "not assessed";

    private static string Table(DecisionAuditReport r)
    {
        var b = new StringBuilder();
        string S(string? s) => TerminalText.Sanitize(s ?? "-");
        b.Append(CultureInfo.InvariantCulture, $"{ToolInfo.Name} {r.ToolVersion} - decision audit ({r.Scope})\n")
            .Append(CultureInfo.InvariantCulture, $"Target: {S(r.TargetPath)}\nConfig: {S(r.ConfigPath ?? "none")}\nInventory: {Inventory(r)}\n")
            .Append(Summary(r)).Append("\n\n");
        foreach (var e in r.Entries)
        {
            b.Append(CultureInfo.InvariantCulture, $"[{e.Kind}] {S(e.Rule)} -> {S(e.Decision)}\n")
                .Append(CultureInfo.InvariantCulture, $"  matches {Matches(e)} | expires {S(e.Expires)} | review by {S(e.ReviewBy)} | author {S(e.Author)} | source {S(e.Source)}\n");
            if (e.Reason is not null) b.Append("  reason: ").Append(S(e.Reason)).Append('\n');
            if (e.Reference is not null) b.Append("  reference: ").Append(S(e.Reference)).Append('\n');
            if (e.Flags.Count > 0) b.Append("  FLAGS: ").Append(string.Join(", ", e.Flags)).Append('\n');
            b.Append('\n');
        }
        foreach (var n in r.Notes) b.Append("Note: ").Append(n).Append('\n');
        return b.ToString();
    }

    private static string Markdown(DecisionAuditReport r)
    {
        var b = new StringBuilder();
        b.Append(CultureInfo.InvariantCulture, $"# Decision audit ({r.Scope})\n\n")
            .Append(CultureInfo.InvariantCulture, $"Target `{MdCode(r.TargetPath)}` · config `{MdCode(r.ConfigPath ?? "none")}` · inventory {Inventory(r)} · {Md(r.GeneratedAt)} · {ToolInfo.Name} {Md(r.ToolVersion)}\n\n")
            .Append(Summary(r)).Append(".\n\n");
        if (r.Entries.Count > 0)
        {
            b.Append("| Kind | Rule | Decision | Matches | Expires | Review by | Author | Reason | Reference | Source | Flags |\n")
                .Append("|---|---|---|---|---|---|---|---|---|---|---|\n");
            foreach (var e in r.Entries)
                b.Append(CultureInfo.InvariantCulture, $"| {e.Kind} | `{MdCode(e.Rule)}` | {Md(e.Decision)} | {Matches(e)} | {Md(e.Expires)} | {Md(e.ReviewBy)} | {Md(e.Author)} | {Md(e.Reason)} | {Md(e.Reference)} | {Md(e.Source)} | {(e.Flags.Count > 0 ? "**" + string.Join(", ", e.Flags) + "**" : "")} |\n");
            b.Append('\n');
        }
        foreach (var n in r.Notes) b.Append("> ").Append(Md(n)).Append("\n\n");
        return b.ToString();
    }

    private static string RenderHtml(DecisionAuditReport r)
    {
        var b = new StringBuilder();
        b.Append("<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>")
            .Append("<title>Tromba | Decision audit</title>").Append(Brand.FaviconLink).Append(HtmlUi.Styles)
            .Append("</head><body class='audit'><main><header><h1>").Append(Brand.HeaderIcon(32)).Append(" Decision audit</h1>")
            .Append(CultureInfo.InvariantCulture, $"<div>{Html(r.TargetPath)} · {Html(r.GeneratedAt)} · {Html(r.ToolVersion)}</div>")
            .Append(CultureInfo.InvariantCulture, $"<div>Config <code>{Html(r.ConfigPath ?? "none")}</code> · inventory {Html(Inventory(r))} · scope {Html(r.Scope)}</div></header><article>")
            .Append(CultureInfo.InvariantCulture, $"<p><strong>{Html(Summary(r))}</strong></p>");
        foreach (var n in r.Notes) b.Append("<p class='warning'>").Append(Html(n)).Append("</p>");
        foreach (var group in r.Entries.GroupBy(e => e.Kind))
        {
            b.Append(HtmlUi.Section($"{group.Key} ({group.Count()})", open: true))
                .Append("<table><thead><tr><th>Rule</th><th>Decision</th><th>Matches</th><th>Expires</th><th>Review by</th><th>Author</th><th>Reason and reference</th><th>Source</th><th>Flags</th></tr></thead><tbody>");
            foreach (var e in group)
                b.Append(CultureInfo.InvariantCulture, $"<tr><td><code>{Html(e.Rule)}</code></td><td>{Html(e.Decision)}</td><td>{Matches(e)}</td><td>{Html(e.Expires)}</td><td>{Html(e.ReviewBy)}</td><td>{Html(e.Author)}</td>")
                    .Append(CultureInfo.InvariantCulture, $"<td>{Html(e.Reason)}{(e.Reference is null ? "" : "<br><small>" + Html(e.Reference) + "</small>")}</td><td>{Html(e.Source)}</td><td><strong>{Html(string.Join(", ", e.Flags))}</strong></td></tr>");
            b.Append("</tbody></table>").Append(HtmlUi.End);
        }
        return b.Append("</article></main></body></html>\n").ToString();
    }

    private static string Json(DecisionAuditReport r) => JsonOut.Write(w =>
    {
        void Opt(string name, string? v) { if (v is not null) w.WriteString(name, v); }
        w.WriteStartObject();
        w.WriteString("toolVersion", r.ToolVersion);
        w.WriteString("generatedAt", r.GeneratedAt);
        w.WriteString("targetPath", r.TargetPath);
        Opt("configPath", r.ConfigPath);
        w.WriteString("scope", r.Scope);
        if (r.Packages is { } n) w.WriteNumber("packages", n); else w.WriteNull("packages");
        w.WriteStartObject("summary");
        w.WriteNumber("decisions", r.Entries.Count);
        foreach (var f in DecisionAudit.AllFlags) w.WriteNumber(f, r.Entries.Count(e => e.Flags.Contains(f)));
        w.WriteEndObject();
        w.WriteStartArray("entries");
        foreach (var e in r.Entries)
        {
            w.WriteStartObject();
            w.WriteString("kind", e.Kind);
            w.WriteString("rule", e.Rule);
            w.WriteString("decision", e.Decision);
            if (e.Matches is { } m) w.WriteNumber("matches", m); else w.WriteNull("matches");
            Opt("expires", e.Expires);
            Opt("reviewBy", e.ReviewBy);
            Opt("author", e.Author);
            Opt("reason", e.Reason);
            Opt("reference", e.Reference);
            Opt("source", e.Source);
            w.Strings("flags", e.Flags);
            w.WriteEndObject();
        }
        w.WriteEndArray();
        w.Strings("notes", r.Notes);
        w.WriteEndObject();
    });
}
