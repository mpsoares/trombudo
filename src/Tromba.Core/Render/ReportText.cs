using System.Globalization;
using System.Net;
using System.Text;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>Format-specific escaping for untrusted advisory/path text, plus shared formatting helpers.</summary>
public static class ReportText
{
    /// <summary>Plain text shared by the terminal, TUI and human-readable exports. Escape at the output boundary.</summary>
    public static IEnumerable<string> AssessmentLines(ReportMetadata m)
    {
        if (m.ReportView is { } view)
        {
            var label = view.Kind switch { "full" => "Full view", "split" => $"Split view ({view.SplitKey})", _ => "Filtered view" };
            yield return $"{label} · {view.Visible} of {view.Total} active findings"
                + (view.Filters.Count > 0 ? $" · {string.Join(", ", view.Filters)}" : "");
            if (view.Kind != "full") yield return "Coverage and baseline counts refer to the full scan.";
        }

        if (m.PolicyDecision is { } gate)
        {
            var scope = gate.Scope == "all-active" ? "all active findings" : "scan filters (" + string.Join(", ", gate.Filters) + ")";
            yield return $"Policy {gate.Status} · {scope} · {gate.BlockingFindings} blocking out of {gate.InputFindings} findings evaluated";
            foreach (var group in gate.Reasons.GroupBy(r => r.Effect))
            {
                var heading = group.Key switch { "block" => "Blocking rules", "exclude" => "Excluded by policy", _ => "Policy unavailable" };
                yield return heading + " · " + string.Join(", ", group.Select(r => $"{r.Description} ({r.Count})"));
            }
        }

        foreach (var p in m.Providers)
        {
            var cache = p.CacheHits == 0 ? "" : $" · {p.CacheHits} cache reads, oldest stored {p.OldestCachedAt ?? "unknown"}";
            yield return $"{p.Name} · {p.Status} · {p.CheckedAt}{cache}";
        }

        if (m.AssessmentId is not null) yield return $"Assessment ID {m.AssessmentId}";
        if (m.SourceRevision is not null) yield return $"Source revision {m.SourceRevision}";
    }

    /// <summary>Short reachability tag for human reports (" · REACHABLE", " · IN USE", " · UNREACHABLE"; unknown/none → "").</summary>
    public static string ReachTag(string? status) => status switch
    {
        ReachabilityStatuses.Reachable => " · REACHABLE",
        ReachabilityStatuses.PackageReachable => " · IN USE",
        ReachabilityStatuses.Unreachable => " · UNREACHABLE",
        _ => "",
    };

    /// <summary>Marks a finding shown below the severity display filter because it fails the policy gate.</summary>
    public static string GateTag(bool belowFilter) => belowFilter ? " · BELOW FILTER, FAILS GATE" : "";

    private const string MarkdownSpecials = "\\`*_[]<>|~#";

    /// <summary>Markdown prose/table text: terminal-sanitized, then Markdown and inline-HTML syntax backslash-escaped.</summary>
    public static string Md(string? s)
    {
        var clean = TerminalText.Sanitize(s);
        var sb = new StringBuilder(clean.Length + 8);
        foreach (var c in clean)
        {
            if (MarkdownSpecials.Contains(c, StringComparison.Ordinal))
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Inline code span content: backticks cannot be escaped inside a span, so they become apostrophes; pipes are
    /// escaped because GFM splits table cells on them even inside code spans.
    /// </summary>
    public static string MdCode(string? s) => TerminalText.Sanitize(s).Replace('`', '\'').Replace("|", "\\|", StringComparison.Ordinal);

    /// <summary>Strict HTML text/attribute escaping (&amp; &lt; &gt; &quot; &#39;) after terminal sanitization.</summary>
    public static string Html(string? s) => WebUtility.HtmlEncode(TerminalText.Sanitize(s));

    /// <summary>Only absolute http(s) URLs are ever emitted as links (no javascript:, data:, relative or malformed targets).</summary>
    public static string? SafeUrl(string? url)
    {
        var u = (url ?? "").Trim();
        return Uri.TryCreate(u, UriKind.Absolute, out var parsed) && (parsed.Scheme == Uri.UriSchemeHttps || parsed.Scheme == Uri.UriSchemeHttp)
               && !u.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '<' or '>' or '"' or '\'' or '`' or '(' or ')')
            ? u
            : null;
    }

    public static string Truncate(string s, int max)
    {
        if (max <= 0 || s.Length <= max) return s;
        return max <= 3 ? s[..max] : s[..(max - 3)] + "...";
    }

    public static string F1(double v) => v.ToString("0.0", CultureInfo.InvariantCulture);

    public static string Pct0(double probability) => (probability * 100).ToString("0", CultureInfo.InvariantCulture) + "%";

    public static string Pct1(double probability) => (probability * 100).ToString("0.0", CultureInfo.InvariantCulture) + "%";

    public static string Upper(string? s) => (s ?? "").ToUpperInvariant();

    /// <summary>"1 advisory" / "2 advisories": count plus singular or plural noun.</summary>
    public static string Plural(int n, string singular, string plural) => n.ToString(CultureInfo.InvariantCulture) + " " + (n == 1 ? singular : plural);

    public static string ContextBadge(string relationship, bool? isDev, bool? isOptional)
    {
        var parts = new List<string> { relationship };
        if (isDev == true) parts.Add("dev");
        if (isOptional == true) parts.Add("opt");
        return string.Join(',', parts);
    }

    /// <summary>"3C 1H" chips; "0" when empty (Vigil wording for Markdown/HTML).</summary>
    public static string Chips(SeverityCounts c) => Grouping.Chips(c) is "-" ? "0" : Grouping.Chips(c);

    public static int Eligible(CoverageSummary c) => c.Discovered - c.Excluded;

    public static string CoverageGaps(CoverageSummary c)
    {
        var parts = new List<string>();
        if (c.Failed > 0) parts.Add($"{c.Failed} failed");
        if (c.Unassessed > 0) parts.Add($"{c.Unassessed} unassessed");
        if (c.Unsupported > 0) parts.Add($"{c.Unsupported} unsupported");
        return string.Join(", ", parts);
    }

    /// <summary>Last path segment of the target for titles ("" for root-like paths).</summary>
    public static string ScopeTitle(string targetPath)
    {
        var clean = targetPath.Trim().Replace('\\', '/').TrimEnd('/');
        if (clean.Length == 0 || clean == ".")
        {
            return "";
        }

        var slash = clean.LastIndexOf('/');
        var b = slash >= 0 ? clean[(slash + 1)..] : clean;
        return b is "" or "." ? "" : b;
    }
}
