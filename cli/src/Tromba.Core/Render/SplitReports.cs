using System.Globalization;
using System.Text;
using Tromba.Engine;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>One generated work-item report file.</summary>
public sealed class SplitEntry
{
    public required string Key { get; init; }
    public required string FileName { get; init; }
    public required string FilePath { get; init; }
    public required string Priority { get; init; }
    public int FindingsCount { get; init; }
    public int PackagesCount { get; init; }
    public int QuickWins { get; init; }
    public int MajorUpgrades { get; init; }
    public bool HasKev { get; init; }
    public required SeverityCounts SeverityCounts { get; init; }
}

public sealed class SplitSummary
{
    public required string OutputDir { get; init; }
    public required string IndexPath { get; init; }
    public required IReadOnlyList<SplitEntry> Entries { get; init; }
}

/// <summary>
/// <c>--split-by service|package --output-dir DIR</c>: one focused work-item report per service (monorepo-aware owner key)
/// or per package version, plus an executive index (<c>index.md</c>, or <c>index.html</c> for html).
/// </summary>
public static class SplitReports
{
    public const string ByService = "service";
    public const string ByPackage = "package";

    private static readonly HashSet<string> MonorepoContainers = new(StringComparer.Ordinal)
    {
        "services", "apps", "packages", "nugetpackages", "src", "libs", "modules", "microservices",
    };

    /// <summary>
    /// Maps a relative project path to a team/service key: <c>Services/Billing/Billing.Api/x.csproj</c> → <c>Services/Billing</c>,
    /// <c>Connectors/Plugins/Foo/Foo.csproj</c> → <c>Connectors</c>, <c>App.csproj</c> → <c>root</c>.
    /// </summary>
    public static string DeriveServiceGroup(string projectPath)
    {
        var norm = projectPath.Replace('\\', '/');
        if (norm.StartsWith("./", StringComparison.Ordinal))
        {
            norm = norm[2..];
        }

        var segs = norm.Split('/');
        if (segs.Length <= 1)
        {
            return "root";
        }

        return MonorepoContainers.Contains(segs[0].ToLowerInvariant()) && segs.Length >= 3 ? segs[0] + "/" + segs[1] : segs[0];
    }

    /// <summary>File-name-safe slug: lowercase, <c>[a-z0-9._-]</c> only, trimmed of <c>-.</c>, at most 90 chars; empty → <c>item</c>.</summary>
    public static string SafeFileSlug(string key)
    {
        var sb = new StringBuilder();
        var lastDash = false;
        foreach (var ch in key.Trim().ToLowerInvariant())
        {
            var ok = ch is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '.' or '_' or '-';
            if (ok && ch != '-')
            {
                sb.Append(ch);
                lastDash = false;
            }
            else if (!lastDash)
            {
                sb.Append('-');
                lastDash = true;
            }
        }

        var s = sb.ToString().Trim('-', '.');
        if (s.Length > 90)
        {
            s = s[..90].TrimEnd('-', '.');
        }

        return s.Length == 0 ? "item" : s;
    }

    public static Dictionary<string, List<Finding>> Group(IReadOnlyList<Finding> findings, string splitBy)
    {
        var output = new Dictionary<string, List<Finding>>(StringComparer.Ordinal);
        void Add(string k, Finding f)
        {
            if (!output.TryGetValue(k, out var list))
            {
                output[k] = list = [];
            }

            list.Add(f);
        }

        foreach (var f in findings)
        {
            if (splitBy == ByPackage)
            {
                Add($"{f.Package.Ecosystem}/{f.Package.Name}@{f.Package.ResolvedVersion}", f);
                continue;
            }

            // service: one clone per owning service, holding only that service's locations.
            var bySvc = new Dictionary<string, List<FindingLocation>>(StringComparer.Ordinal);
            var order = new List<string>();
            foreach (var loc in f.Locations)
            {
                var svc = DeriveServiceGroup(loc.ProjectPath);
                if (!bySvc.TryGetValue(svc, out var locs))
                {
                    bySvc[svc] = locs = [];
                    order.Add(svc);
                }

                locs.Add(loc);
            }

            foreach (var svc in order)
            {
                var clone = f.ShallowClone();
                clone.Locations = bySvc[svc];
                clone.TestOnly = clone.Locations.Count > 0 && clone.Locations.All(l => l.IsTestProject);
                (clone.DependencyContext, clone.DependencyPath) = FindingEngine.SummarizeContext(clone.Locations);
                if (f.Reachability is { } reach)
                    clone.Reachability = Reachability.ReachabilityAnalyzer.Rollup(clone.Locations, reach.Symbols ?? []);
                Add(svc, clone);
            }
        }

        return output;
    }

    public static AssessmentReport Scoped(AssessmentReport baseReport, string scopeKey, List<Finding> findings)
    {
        var sub = ReportViews.Project(baseReport, findings, baseReport.Metrics.TotalFindings,
            baseReport.Metadata.ReportView?.Filters ?? [], scopeKey);
        sub.Metadata.TargetPath = scopeKey;
        return sub;
    }

    public static SplitSummary Write(AssessmentReport report, string splitBy, string format, string outDir, RenderSettings settings)
    {
        Directory.CreateDirectory(outDir);
        var ext = ReportFormats.FileExtension(format);
        var grouped = Group(report.Findings, splitBy);
        var keys = grouped.Keys.Order(StringComparer.Ordinal).ToList();

        // File names are compared case-insensitively (Windows/macOS) and "index" is reserved for the digest.
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "index" };
        var entries = new List<SplitEntry>(keys.Count);
        foreach (var key in keys)
        {
            var findings = grouped[key];
            var sub = Scoped(report, key, findings);
            var plan = ActionPlan.Build(sub, settings.Manifests);
            var data = ReportFormats.Render(sub, format, settings with { UseColor = false });

            var baseSlug = SafeFileSlug(key);
            var slug = baseSlug;
            for (var n = 2; !used.Add(slug); n++)
            {
                slug = $"{baseSlug}-{n.ToString(CultureInfo.InvariantCulture)}";
            }

            var fileName = slug + ext;
            var filePath = Path.Combine(outDir, fileName);
            AtomicFile.Write(filePath, data);

            var maxSev = Severities.Unknown;
            var hasKev = false;
            foreach (var f in findings)
            {
                if (Severities.Rank(f.Severity.Normalized) > Severities.Rank(maxSev))
                {
                    maxSev = f.Severity.Normalized;
                }

                hasKev |= f.ThreatIntel?.KnownExploited == true;
            }

            entries.Add(new SplitEntry
            {
                Key = key,
                FileName = fileName,
                FilePath = filePath,
                Priority = ActionPlan.PriorityTier(hasKev, maxSev),
                FindingsCount = findings.Count,
                PackagesCount = plan.TotalPackages,
                QuickWins = plan.QuickWins,
                MajorUpgrades = plan.MajorUpgrades,
                HasKev = hasKev,
                SeverityCounts = sub.Metrics.BySeverity,
            });
        }

        entries = entries
            .OrderBy(e => e.Priority, StringComparer.Ordinal)
            .ThenByDescending(e => e.HasKev)
            .ThenByDescending(e => e.SeverityCounts.Critical)
            .ThenByDescending(e => e.SeverityCounts.High)
            .ThenBy(e => e.Key, StringComparer.Ordinal)
            .ToList();

        var html = format == ReportFormats.Html;
        var indexPath = Path.Combine(outDir, html ? "index.html" : "index.md");
        var index = html ? IndexHtml(report, splitBy, entries) : IndexMarkdown(report, splitBy, entries);
        AtomicFile.Write(indexPath, FileUtil.Utf8NoBom.GetBytes(index));
        return new SplitSummary { OutputDir = outDir, IndexPath = indexPath, Entries = entries };
    }

    private static string I(int v) => v.ToString(CultureInfo.InvariantCulture);

    internal static string IndexMarkdown(AssessmentReport r, string splitBy, IReadOnlyList<SplitEntry> entries)
    {
        var b = new StringBuilder();
        b.Append(CultureInfo.InvariantCulture, $"# {ToolInfo.Name} Remediation Work-Item Index (split by {splitBy})\n\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Target:** `{ReportText.MdCode(r.Metadata.TargetPath)}`\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Timestamp (UTC):** `{ReportText.MdCode(r.Metadata.ScanTimestamp)}`\n");
        foreach (var line in ReportText.AssessmentLines(r.Metadata)) b.Append("- ").Append(ReportText.Md(line)).Append('\n');
        b.Append(CultureInfo.InvariantCulture, $"- **Work Items Generated:** `{I(entries.Count)}` (covering `{I(r.Findings.Count)}` findings across `{I(r.Metrics.AffectedPackageVersions)}` packages)\n\n");
        if (entries.Count == 0)
        {
            b.Append("No findings matched the active scope/filters; zero work items generated.\n");
            return b.ToString();
        }

        b.Append("| Priority | Work Item Scope | Crit | High | Med | Low | KEV | Quick Wins | Major | Report File |\n");
        b.Append("| --- | --- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | --- |\n");
        foreach (var e in entries)
        {
            var c = e.SeverityCounts;
            b.Append(CultureInfo.InvariantCulture,
                $"| **{e.Priority}** | `{ReportText.MdCode(e.Key)}` | {I(c.Critical)} | {I(c.High)} | {I(c.Medium)} | {I(c.Low)} | {(e.HasKev ? "**YES**" : "")} | {I(e.QuickWins)} | {I(e.MajorUpgrades)} | [{e.FileName}]({e.FileName}) |\n");
        }

        return b.ToString();
    }

    internal static string IndexHtml(AssessmentReport r, string splitBy, IReadOnlyList<SplitEntry> entries)
    {
        static string H(string? s) => ReportText.Html(s);
        var b = new StringBuilder();
        b.Append(CultureInfo.InvariantCulture, $"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{H(ToolInfo.Name)} Work-Item Digest</title>{Brand.FaviconLink}</head>");
        b.Append("<body style=\"margin:0;padding:20px;background:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1f2937;font-size:14px;\">");
        b.Append("<div style=\"max-width:960px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden;\">");
        b.Append(CultureInfo.InvariantCulture,
            $"<div style=\"background:#0f172a;color:#f8fafc;padding:18px 24px;\"><h1 style=\"margin:0;font-size:20px;display:flex;align-items:center;\">{Brand.HeaderIcon(32)}<span>{H(ToolInfo.Name)} Remediation Digest (split by {H(splitBy)})</span></h1><div style=\"font-size:13px;color:#cbd5e1;margin-top:4px;\">Target: <code>{H(r.Metadata.TargetPath)}</code> &nbsp;|&nbsp; {H(r.Metadata.ScanTimestamp)} &nbsp;|&nbsp; {I(entries.Count)} work items</div></div>");
        b.Append("<div style=\"padding:20px 24px;\">");
        foreach (var line in ReportText.AssessmentLines(r.Metadata)) b.Append("<div>").Append(H(line)).Append("</div>");
        if (entries.Count == 0)
        {
            b.Append("<p>No findings matched the active scope/filters; zero work items generated.</p>");
        }
        else
        {
            b.Append("<table width=\"100%\" cellpadding=\"8\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:13px;\">");
            b.Append("<tr style=\"background:#f8fafc;border-bottom:2px solid #cbd5e1;text-align:left;\"><th>Priority</th><th>Scope</th><th>Crit</th><th>High</th><th>KEV</th><th>Quick Wins</th><th>Major</th><th>Report</th></tr>");
            foreach (var e in entries)
            {
                var kev = e.HasKev ? "<span style=\"background:#7f1d1d;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px;font-weight:700;\">KEV</span>" : "";
                b.Append(CultureInfo.InvariantCulture,
                    $"<tr style=\"border-bottom:1px solid #e2e8f0;\"><td><strong>{H(e.Priority)}</strong></td><td><code>{H(e.Key)}</code></td><td>{I(e.SeverityCounts.Critical)}</td><td>{I(e.SeverityCounts.High)}</td><td>{kev}</td><td>{I(e.QuickWins)}</td><td>{I(e.MajorUpgrades)}</td><td><a href=\"{H(e.FileName)}\" style=\"color:#2563eb;text-decoration:none;font-weight:600;\">{H(e.FileName)}</a></td></tr>");
            }

            b.Append("</table>");
        }

        b.Append("</div></div></body></html>\n");
        return b.ToString();
    }
}
