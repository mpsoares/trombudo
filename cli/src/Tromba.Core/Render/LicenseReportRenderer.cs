using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tromba.Engine;
using Tromba.Model;
using static Tromba.Render.ReportText;

namespace Tromba.Render;

/// <summary>Input model for dedicated license audit &amp; compliance reports (<c>tromba licenses</c>).</summary>
public sealed class LicenseAuditReport
{
    public required string ToolVersion { get; init; }
    public required string ScanTimestamp { get; init; }
    public required string TargetPath { get; init; }
    public string? ConfigPath { get; init; }
    public required string AssessmentStatus { get; init; }
    public required string PolicyStatus { get; init; }
    public List<string> MetadataSources { get; init; } = [];
    public List<InventoryFile> AssessedFiles { get; init; } = [];
    public required CoverageSummary Coverage { get; init; }
    public required LicenseSummary Summary { get; init; }
    public List<OperationalError> OperationalErrors { get; init; } = [];
    public bool ProdOnly { get; init; }
    public bool ExcludeTestProjects { get; init; }
    public bool DirectOnly { get; init; }
    public List<string> FailOnLicense { get; init; } = [];
    public List<string> DenyLicenses { get; init; } = [];
    public List<string> AllowLicenses { get; init; } = [];
}

public sealed class LicenseRenderOptions
{
    public bool HtmlInteractive { get; init; }
    public bool UseColor { get; init; }
    public bool IncludeLicenseTexts { get; init; }
}

/// <summary>
/// Dedicated license management &amp; compliance renderers: <c>table</c>, <c>html</c>, <c>markdown</c>, <c>csv</c>,
/// <c>json</c> (<c>tromba-licenses/1</c>) and <c>notices</c> (third-party attribution file).
/// </summary>
public static class LicenseReportRenderer
{
    private const string Reset = "\u001b[0m";
    private const string Mono = "font-family:Consolas,Monaco,monospace;";

    public static bool IsValidFormat(string? fmt) => NormalizeFormat(fmt) is not null;

    public static string? NormalizeFormat(string? fmt) => (fmt ?? "").Trim().ToLowerInvariant() switch
    {
        "table" => "table",
        "html" => "html",
        "markdown" or "md" => "markdown",
        "csv" => "csv",
        "json" => "json",
        "notices" or "notice" => "notices",
        _ => null,
    };

    public static string Render(LicenseAuditReport r, string format, LicenseRenderOptions? opts = null)
    {
        var o = opts ?? new LicenseRenderOptions();
        return NormalizeFormat(format) switch
        {
            "html" => RenderHtml(r, o.HtmlInteractive),
            "markdown" => RenderMarkdown(r),
            "csv" => RenderCsv(r),
            "json" => RenderJson(r, o.IncludeLicenseTexts),
            "notices" => RenderNotices(r),
            _ => RenderTable(r, o.UseColor),
        };
    }

    // ------------------------------------------------------------------ shared aggregation

    private sealed record LicenseDistItem(string License, string Tier, int Count, double Percent);

    private static List<LicenseDistItem> Distribution(LicenseSummary s)
    {
        var total = Math.Max(1, s.TotalPackages);
        return s.Packages
            .GroupBy(p => (p.License, p.Tier))
            .Select(g => new LicenseDistItem(g.Key.License, g.Key.Tier, g.Count(), Math.Round(g.Count() * 100.0 / total, 1)))
            .OrderByDescending(x => x.Count)
            .ThenByDescending(x => LicenseTiers.RestrictiveRank(x.Tier))
            .ThenBy(x => x.License, StringComparer.Ordinal)
            .ToList();
    }

    private static List<(string Obligation, int Count)> ObligationCounts(LicenseSummary s) =>
        LicenseObligations.All
            .Select(ob => (Obligation: ob, Count: s.Packages.Count(p => p.Obligations?.Contains(ob, StringComparer.Ordinal) == true)))
            .Where(x => x.Count > 0)
            .ToList();

    private static List<(string Source, int Count)> SourceCounts(LicenseSummary s) =>
        s.Packages
            .GroupBy(p => p.LicenseSource ?? "unresolved")
            .Select(g => (Source: g.Key, Count: g.Count()))
            .OrderByDescending(x => x.Count)
            .ThenBy(x => x.Source, StringComparer.Ordinal)
            .ToList();

    private static Dictionary<(string Eco, string Name, string Ver), LicenseViolation> ViolationIndex(LicenseSummary s)
    {
        var map = new Dictionary<(string, string, string), LicenseViolation>();
        foreach (var v in s.PolicyViolations ?? [])
        {
            map.TryAdd((v.Ecosystem, v.Package, v.ResolvedVersion), v);
        }

        return map;
    }

    private static string PolicyStatusOf(LicenseInventoryItem p, Dictionary<(string, string, string), LicenseViolation> viols, bool policyActive)
    {
        if (viols.ContainsKey((p.Ecosystem, p.Name, p.ResolvedVersion))) return "violation";
        if (p.Allowed) return "excepted";
        if (p.PolicyExcluded) return "excluded";
        return policyActive ? "compliant" : "informational";
    }

    public static string AuditText(LicenseInventoryItem p)
    {
        if (p.Curation is not { } c) return "";
        return $"{c.Status} | detected {c.DetectedLicense} ({c.DetectedSource ?? "unresolved"}) | effective {p.License} ({p.LicenseSource ?? "unresolved"})"
            + (c.Package is null ? "" : $" | {c.Catalog ?? "inline"} rule {c.Package}@{c.Version ?? "*"} -> {c.Replacement} ({c.When})")
            + $" | reason {c.Reason} | author {c.Author ?? "missing"}"
            + (c.Reference is null ? "" : $" | reference {c.Reference}")
            + (c.ReviewBy is null ? "" : $" | review by {c.ReviewBy}")
            + (c.Expires is null ? "" : $" | expires {c.Expires}");
    }

    private static string AuditDetails(LicenseInventoryItem p)
    {
        if (p.Curation is not { } c) return "";
        var b = new StringBuilder($"<details class='curation'><summary>{Html(c.Status)}</summary><dl>");
        void Field(string name, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value)) b.Append($"<dt>{name}</dt><dd>{Html(value)}</dd>");
        }
        Field("Detected", $"{c.DetectedLicense} ({c.DetectedSource ?? "unresolved"})");
        Field("Effective", $"{p.License} ({p.LicenseSource ?? "unresolved"})");
        if (c.Package is not null)
        {
            Field("Rule", $"{c.Package}@{c.Version ?? "*"} ({c.When})");
            Field("Proposed", c.Replacement);
            Field("Catalog", c.Catalog ?? "inline");
        }
        Field("Reason", c.Reason);
        Field("Author", string.IsNullOrWhiteSpace(c.Author) ? "missing" : c.Author);
        Field("Reference", c.Reference);
        Field("Review by", c.ReviewBy);
        Field("Expires", c.Expires);
        return b.Append("</dl></details>").ToString();
    }

    private static string Decision(LicenseInventoryItem p) =>
        p.Curation?.Status ?? (LicenseTiers.IsUnknownMarker(p.License) ? "unresolved" : "detected");

    private static bool IsPolicyActive(LicenseAuditReport r) =>
        r.FailOnLicense.Count > 0 || r.DenyLicenses.Count > 0 || (r.Summary.PolicyViolations?.Count ?? 0) > 0;

    private static string ScopeTag(LicenseInventoryItem p)
    {
        var parts = new List<string> { p.Relationship };
        if (p.IsDev == true) parts.Add("dev");
        if (p.IsOptional == true) parts.Add("optional");
        if (p.IsTestOnly) parts.Add("test");
        return string.Join(", ", parts);
    }

    private static string ScopeFilterSummary(LicenseAuditReport r)
    {
        var parts = new List<string>();
        if (r.ProdOnly) parts.Add("prod-only");
        if (r.ExcludeTestProjects) parts.Add("no-tests");
        if (r.DirectOnly) parts.Add("direct-only");
        return parts.Count == 0 ? "all resolved packages" : string.Join(", ", parts);
    }

    private static double IdentifiedPercent(LicenseSummary s) =>
        s.TotalPackages == 0 ? 100.0 : Math.Round((s.TotalPackages - s.ByTier.Unknown) * 100.0 / s.TotalPackages, 1);

    private static string BestPackageUrl(LicenseInventoryItem p) =>
        p.ProjectUrl ?? p.RepositoryUrl ?? DefaultRegistryUrl(p);

    private static string DefaultRegistryUrl(LicenseInventoryItem p) => p.Ecosystem == Ecosystems.NuGet
        ? $"https://www.nuget.org/packages/{Uri.EscapeDataString(p.Name)}/{Uri.EscapeDataString(p.ResolvedVersion)}"
        : $"https://www.npmjs.com/package/{p.Name}/v/{Uri.EscapeDataString(p.ResolvedVersion)}";

    private static string? CanonicalLicenseUrl(LicenseInventoryItem p)
    {
        if (p.LicenseUrl is { Length: > 0 } u) return u;
        if (LicenseTiers.IsKnownSpdxId(p.License)) return $"https://spdx.org/licenses/{Uri.EscapeDataString(p.License)}.html";
        return null;
    }

    // ------------------------------------------------------------------ table

    public static string RenderTable(LicenseAuditReport r, bool color)
    {
        string C(string text, string code) => color ? $"\u001b[{code}m{text}{Reset}" : text;
        string S(string? s) => TerminalText.Sanitize(s);
        string TierColor(string tier) => tier switch
        {
            LicenseTiers.StrongCopyleft => C(tier, "1;31"),
            LicenseTiers.WeakCopyleft => C(tier, "33"),
            LicenseTiers.Unknown => C(tier, "2"),
            _ => C(tier, "32"),
        };

        var sb = new StringBuilder();
        var s = r.Summary;
        var viols = ViolationIndex(s);
        var policyActive = IsPolicyActive(r);

        sb.Append(CultureInfo.InvariantCulture, $"{ToolInfo.Name} {r.ToolVersion} - third-party license compliance report\n");
        sb.Append(CultureInfo.InvariantCulture, $"Target:    {S(r.TargetPath)}\n");
        sb.Append(CultureInfo.InvariantCulture, $"Scanned:   {r.ScanTimestamp}\n");
        sb.Append(CultureInfo.InvariantCulture, $"Scope:     {ScopeFilterSummary(r)}  (coverage {r.Coverage.Assessed}/{Eligible(r.Coverage)}, {F1(r.Coverage.CoveragePercent)}%)\n");
        if (r.MetadataSources.Count > 0)
        {
            sb.Append(CultureInfo.InvariantCulture, $"Metadata:  {S(string.Join(", ", r.MetadataSources))}\n");
        }

        var policyCol = r.PolicyStatus == PolicyStatuses.Pass ? C(r.PolicyStatus, "32") : r.PolicyStatus == PolicyStatuses.Fail ? C(r.PolicyStatus, "1;31") : C(r.PolicyStatus, "2");
        sb.Append(CultureInfo.InvariantCulture, $"Status:    assessment={r.AssessmentStatus}  policy={policyCol}\n");
        sb.Append(CultureInfo.InvariantCulture,
            $"Summary:   {s.TotalPackages} packages ({F1(IdentifiedPercent(s))}% identified) · permissive {s.ByTier.Permissive} · weak-copyleft {s.ByTier.WeakCopyleft} · strong-copyleft {s.ByTier.StrongCopyleft} · proprietary {s.ByTier.Proprietary} · unknown {s.ByTier.Unknown}\n");

        var obligations = ObligationCounts(s);
        if (obligations.Count > 0)
        {
            sb.Append("Obligations: ")
                .Append(string.Join(" · ", obligations.Select(o => $"{o.Obligation} {o.Count}")))
                .Append('\n');
        }

        if (s.PolicyViolations is { Count: > 0 } pvs)
        {
            sb.Append('\n').Append(C($"Policy violations ({pvs.Count}):", "1;31")).Append('\n');
            foreach (var v in pvs)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  [{Upper(v.Tier)}] {S(v.Package)}@{S(v.ResolvedVersion)} ({S(v.Ecosystem)}) — {S(v.License)}: {S(v.Reason)}\n");
            }
        }

        if (s.ExpiredExceptions is { Count: > 0 } exp)
        {
            sb.Append('\n').Append(C($"Expired license exceptions ({exp.Count}):", "33")).Append('\n');
            foreach (var e in exp)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  [EXPIRED {S(e.Expires)}] {S(e.Package)}{(e.Reason is null ? "" : " — " + S(e.Reason))}\n");
            }
        }

        var dist = Distribution(s);
        if (dist.Count > 0)
        {
            sb.Append('\n').Append(C("License distribution:", "1")).Append('\n');
            foreach (var d in dist)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {d.Count,4} ({F1(d.Percent),5}%)  {TierColor(d.Tier.PadRight(15))}  {S(d.License)}\n");
            }
        }

        sb.Append('\n').Append(C($"Package inventory ({s.TotalPackages}):", "1")).Append('\n');
        sb.Append(CultureInfo.InvariantCulture, $"  {"TIER",-15} {"STATUS",-10} {"LICENSE",-24} {"PACKAGE",-38} {"SCOPE",-16} {"SOURCE",-12} AUTHORS\n");
        foreach (var p in s.Packages)
        {
            var status = PolicyStatusOf(p, viols, policyActive);
            var statusText = status switch
            {
                "violation" => C(status.PadRight(10), "1;31"),
                "excepted" => C(status.PadRight(10), "33"),
                "excluded" => C(status.PadRight(10), "2"),
                "compliant" => C(status.PadRight(10), "32"),
                _ => C("-".PadRight(10), "2"),
            };
            var pkgLabel = Truncate($"{S(p.Name)}@{S(p.ResolvedVersion)}", 38);
            var licLabel = Truncate(S(p.License), 24);
            var scopeLabel = Truncate(ScopeTag(p), 16);
            var srcLabel = Truncate(S(p.LicenseSource ?? "-"), 12);
            var authors = Truncate(S(p.Authors ?? p.Copyright ?? "-"), 36);
            sb.Append(CultureInfo.InvariantCulture, $"  {TierColor(p.Tier.PadRight(15))} {statusText} {licLabel,-24} {pkgLabel,-38} {scopeLabel,-16} {srcLabel,-12} {authors}\n");
            if (p.Curation is not null) sb.Append("    ").Append(S(AuditText(p))).Append('\n');
        }

        return sb.ToString();
    }

    // ------------------------------------------------------------------ HTML (auditor dashboard)

    public static string RenderHtml(LicenseAuditReport r, bool interactive = false)
    {
        var b = new StringBuilder();
        var s = r.Summary;
        var viols = ViolationIndex(s);
        var policyActive = IsPolicyActive(r);
        var title = $"{ToolInfo.Name} Third-Party License Compliance Report" + (ScopeTitle(r.TargetPath) is { Length: > 0 } t ? " — " + t : "");

        b.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta charset=\"utf-8\">\n")
            .Append($"<title>{Html(title)}</title>\n").Append(Brand.FaviconLink).Append(HtmlUi.Styles).Append("</head>\n")
            .Append("<body style=\"margin:0;padding:20px;background-color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5;\">\n")
            .Append("<div style=\"max-width:1180px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:8px;overflow:hidden;\" class=\"report\">\n");

        // Header
        var policyBadge = HtmlUi.PolicyPill(r.PolicyStatus);
        b.Append("<div class=\"report-head\" style=\"background:#0f172a;color:#f8fafc;padding:20px 24px;\">")
            .Append($"<h1 style=\"margin:0 0 6px 0;font-size:20px;font-weight:700;display:flex;align-items:center;\">{Brand.HeaderIcon(32)}<span>{Html(title)}</span></h1>")
            .Append($"<div style=\"font-size:13px;color:#cbd5e1;\">Scope: <code style=\"background:#1e293b;padding:2px 6px;border-radius:4px;color:#f1f5f9;\">{Html(r.TargetPath)}</code> &nbsp;|&nbsp; Generated: {Html(r.ScanTimestamp)} &nbsp;|&nbsp; Filter: {Html(ScopeFilterSummary(r))} &nbsp;|&nbsp; {Html(ToolInfo.Name + " " + r.ToolVersion)}</div>")
            .Append($"<div style=\"font-size:12px;color:#94a3b8;margin-top:6px;\">{policyBadge} &nbsp;|&nbsp; Assessment: <strong>{Html(r.AssessmentStatus)}</strong> &nbsp;|&nbsp; Metadata: {Html(string.Join(", ", r.MetadataSources))}</div>")
            .Append("</div><div style=\"padding:20px 24px;\">");

        // Partial coverage warning
        var eligible = Eligible(r.Coverage);
        if (eligible > 0 && r.Coverage.Assessed < eligible)
        {
            b.Append($"<div style=\"background:#fffbeb;border-left:4px solid #d97706;padding:12px 16px;margin-bottom:16px;border-radius:4px;color:#92400e;\"><strong>Partial Coverage Warning:</strong> {r.Coverage.Assessed} of {eligible} eligible projects assessed ({F1(r.Coverage.CoveragePercent)}%) &mdash; {Html(CoverageGaps(r.Coverage))}.{HtmlUi.CoverageGapList(r.Coverage)}</div>");
        }

        // KPI strip
        var exceptionsCount = s.Packages.Count(p => p.Allowed);
        var violCount = s.PolicyViolations?.Count ?? 0;
        b.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"8\" style=\"border-collapse:separate;margin:0 -8px 18px -8px;\"><tr>");
        Kpi(b, "Packages", s.TotalPackages.ToString(CultureInfo.InvariantCulture), "#0f172a", "#f8fafc");
        Kpi(b, "Identified", F1(IdentifiedPercent(s)) + "%", "#1d4ed8", "#eff6ff");
        Kpi(b, "Permissive", s.ByTier.Permissive.ToString(CultureInfo.InvariantCulture), "#15803d", "#f0fdf4");
        Kpi(b, "Weak Copyleft", s.ByTier.WeakCopyleft.ToString(CultureInfo.InvariantCulture), "#b45309", "#fffbeb");
        Kpi(b, "Strong Copyleft", s.ByTier.StrongCopyleft.ToString(CultureInfo.InvariantCulture), "#dc2626", "#fef2f2");
        Kpi(b, "Proprietary", s.ByTier.Proprietary.ToString(CultureInfo.InvariantCulture), "#4338ca", "#eef2ff");
        Kpi(b, "Unknown", s.ByTier.Unknown.ToString(CultureInfo.InvariantCulture), "#475569", "#f1f5f9");
        Kpi(b, "Violations", violCount.ToString(CultureInfo.InvariantCulture), violCount > 0 ? "#dc2626" : "#15803d", violCount > 0 ? "#fef2f2" : "#f0fdf4");
        Kpi(b, "Exceptions", exceptionsCount.ToString(CultureInfo.InvariantCulture), "#6b21a8", "#faf5ff");
        b.Append("</tr></table>");

        if (s.Packages.Any(p => p.Curation is not null || Decision(p) == "unresolved"))
        {
            b.Append("<table role='presentation' width='100%' cellspacing='8'><tr>");
            Kpi(b, "Unresolved", s.Packages.Count(p => LicenseTiers.IsUnknownMarker(p.License)).ToString(CultureInfo.InvariantCulture), "#334155", "#f8fafc");
            foreach (var (label, key) in new[] { ("Curated", "curated"), ("Curation conflicts", "conflict"), ("Review overdue", "overdue"), ("Expired overrides", "expired") })
                Kpi(b, label, s.Packages.Count(p => Decision(p) == key).ToString(CultureInfo.InvariantCulture), "#334155", "#f8fafc");
            b.Append("</tr></table>");
        }
        if (interactive) b.Append(HtmlUi.Controls("packages"));
        var keys = s.Packages.Select((p, index) => (p, index))
            .ToDictionary(x => (x.p.Ecosystem, x.p.Name, x.p.ResolvedVersion), x => x.index);

        // Policy violations
        if (s.PolicyViolations is { Count: > 0 } pvs)
        {
            b.Append(HtmlUi.Section($"License Policy Violations ({pvs.Count})", open: true))
                .Append("<table data-grid width=\"100%\" cellpadding=\"6\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:13px;\">")
                .Append("<thead><tr style=\"text-align:left;border-bottom:1px solid #fecaca;color:#7f1d1d;\"><th>Tier</th><th>Package</th><th>License</th><th>Rule</th><th>Reason</th></tr></thead><tbody>");
            foreach (var v in pvs)
            {
                b.Append($"<tr data-mirror='{keys[(v.Ecosystem, v.Package, v.ResolvedVersion)]}' style=\"border-bottom:1px solid #fee2e2;\">")
                    .Append($"<td>{TierBadge(v.Tier)}</td>")
                    .Append($"<td><code style=\"{Mono}\">{Html(v.Package)}@{Html(v.ResolvedVersion)}</code> <span style=\"color:#6b7280;\">({Html(v.Ecosystem)})</span></td>")
                    .Append($"<td><code style=\"{Mono}\">{Html(v.License)}</code></td>")
                    .Append($"<td><code style=\"{Mono}\">{Html(v.Rule)}</code></td>")
                    .Append($"<td>{Html(v.Reason)}</td></tr>");
            }

            b.Append("</tbody></table>").Append(HtmlUi.End);
        }

        // Expired exceptions
        if (s.ExpiredExceptions is { Count: > 0 } exp)
        {
            b.Append(HtmlUi.Section($"Expired License Exceptions ({exp.Count})", open: true)).Append("<ul style=\"margin:0;padding-left:18px;font-size:13px;\">");
            foreach (var e in exp)
            {
                b.Append($"<li><strong>Expired {Html(e.Expires)}</strong> &mdash; <code style=\"{Mono}\">{Html(e.Package)}</code>{(e.Reason is null ? "" : ": " + Html(e.Reason))}{(e.Author is null ? "" : " <em>(" + Html(e.Author) + ")</em>")}</li>");
            }

            b.Append("</ul>").Append(HtmlUi.End);
        }

        // Obligations summary
        var obligations = ObligationCounts(s);
        if (obligations.Count > 0)
        {
            b.Append(HtmlUi.Section("Compliance Obligations Summary"))
                .Append("<table data-grid width=\"100%\" cellpadding=\"7\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:13px;border:1px solid #e5e7eb;margin-bottom:18px;\">")
                .Append("<thead><tr style=\"background:#f8fafc;text-align:left;border-bottom:1px solid #e5e7eb;\"><th>Obligation</th><th>Packages</th><th>Audit Requirement</th></tr></thead><tbody>");
            foreach (var (ob, count) in obligations)
            {
                b.Append($"<tr style=\"border-bottom:1px solid #f1f5f9;\"><td><code style=\"{Mono}font-weight:600;\">{Html(ob)}</code></td><td><strong>{count}</strong></td><td>{Html(LicenseObligations.Describe(ob))}</td></tr>");
            }

            b.Append("</tbody></table>").Append(HtmlUi.End);
        }

        // Diagnostics explain how declarations were evaluated: reference material, so collapsed and bounded.
        if (s.CurationDiagnostics is { Count: > 0 } diagnostics)
        {
            b.Append(HtmlUi.Section($"License declaration diagnostics ({diagnostics.Count})")).Append("<ul style=\"margin:0;padding-left:18px;font-size:12px;\">");
            foreach (var warning in diagnostics.Take(50)) b.Append($"<li>{Html(warning)}</li>");
            if (diagnostics.Count > 50) b.Append($"<li>...and {diagnostics.Count - 50} more (see the JSON report)</li>");
            b.Append("</ul>").Append(HtmlUi.End);
        }

        // License distribution
        var dist = Distribution(s);
        if (dist.Count > 0)
        {
            b.Append(HtmlUi.Section("License Distribution"))
                .Append("<table data-grid width=\"100%\" cellpadding=\"7\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:13px;border:1px solid #e5e7eb;margin-bottom:18px;\">")
                .Append("<thead><tr style=\"background:#f8fafc;text-align:left;border-bottom:1px solid #e5e7eb;\"><th>License</th><th>Tier</th><th>Packages</th><th>Share</th></tr></thead><tbody>");
            foreach (var d in dist)
            {
                var barW = Math.Max(2, (int)Math.Round(d.Percent));
                b.Append("<tr style=\"border-bottom:1px solid #f1f5f9;\">")
                    .Append($"<td><code style=\"{Mono}\">{Html(d.License)}</code></td>")
                    .Append($"<td>{TierBadge(d.Tier)}</td>")
                    .Append($"<td><strong>{d.Count}</strong></td>")
                    .Append($"<td style=\"width:220px;\"><div style=\"display:flex;align-items:center;gap:8px;\"><div style=\"flex:1;background:#e5e7eb;height:8px;border-radius:4px;overflow:hidden;\"><div style=\"width:{barW}%;background:{TierBarColor(d.Tier)};height:100%;\"></div></div><span style=\"width:44px;text-align:right;color:#475569;\">{F1(d.Percent)}%</span></div></td></tr>");
            }

            b.Append("</tbody></table>").Append(HtmlUi.End);
        }

        // Approved exceptions
        var approved = s.Packages.Where(p => p.Allowed).ToList();
        if (approved.Count > 0)
        {
            b.Append(HtmlUi.Section($"Approved License Exceptions ({approved.Count})"))
                .Append("<table data-grid width=\"100%\" cellpadding=\"7\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:13px;border:1px solid #e5e7eb;margin-bottom:18px;\">")
                .Append("<thead><tr style=\"background:#f8fafc;text-align:left;border-bottom:1px solid #e5e7eb;\"><th>Package</th><th>License</th><th>Reason</th><th>Author</th><th>Expires</th></tr></thead><tbody>");
            foreach (var p in approved)
            {
                b.Append($"<tr data-mirror='{keys[(p.Ecosystem, p.Name, p.ResolvedVersion)]}' style=\"border-bottom:1px solid #f1f5f9;\">")
                    .Append($"<td><code style=\"{Mono}\">{Html(p.Name)}@{Html(p.ResolvedVersion)}</code> ({Html(p.Ecosystem)})</td>")
                    .Append($"<td><code style=\"{Mono}\">{Html(p.License)}</code></td>")
                    .Append($"<td>{Html(p.AllowReason ?? "-")}</td>")
                    .Append($"<td>{Html(p.AllowAuthor ?? "-")}</td>")
                    .Append($"<td>{Html(p.AllowExpires ?? "no expiry")}</td></tr>");
            }

            b.Append("</tbody></table>").Append(HtmlUi.End);
        }

        // Full Third-Party Package Inventory
        b.Append(HtmlUi.Section($"Complete Third-Party Package Inventory ({s.TotalPackages})"))
            .Append("<table data-grid width=\"100%\" cellpadding=\"6\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:12px;border:1px solid #e5e7eb;margin-bottom:18px;\">")
            .Append("<thead><tr style=\"background:#f8fafc;text-align:left;border-bottom:1px solid #e5e7eb;\"><th>Package</th><th>License</th><th>Tier</th><th>Status</th><th>Scope</th><th>Obligations</th><th>Author / Copyright</th><th>Source</th><th>Projects</th></tr></thead><tbody>");
        foreach (var p in s.Packages)
        {
            var status = PolicyStatusOf(p, viols, policyActive);
            var pkgUrl = SafeUrl(BestPackageUrl(p));
            var pkgCell = pkgUrl is not null
                ? $"<a href=\"{Html(pkgUrl)}\" style=\"color:#1d4ed8;text-decoration:none;font-weight:600;\">{Html(p.Name)}</a> <code style=\"{Mono}color:#475569;\">{Html(p.ResolvedVersion)}</code>"
                : $"<strong>{Html(p.Name)}</strong> <code style=\"{Mono}color:#475569;\">{Html(p.ResolvedVersion)}</code>";
            var licUrl = SafeUrl(CanonicalLicenseUrl(p));
            var licCell = licUrl is not null
                ? $"<a href=\"{Html(licUrl)}\" style=\"color:#0f172a;\"><code style=\"{Mono}\">{Html(p.License)}</code></a>"
                : $"<code style=\"{Mono}\">{Html(p.License)}</code>";
            var authorParts = new List<string>();
            if (!string.IsNullOrWhiteSpace(p.Authors)) authorParts.Add(Html(p.Authors));
            if (!string.IsNullOrWhiteSpace(p.Copyright)) authorParts.Add($"<span style=\"color:#64748b;\">{Html(p.Copyright)}</span>");
            var authorCell = authorParts.Count > 0 ? string.Join("<br>", authorParts) : "<span style=\"color:#94a3b8;\">—</span>";
            var obCell = p.Obligations is { Count: > 0 } obs ? Html(string.Join(", ", obs)) : "<span style=\"color:#94a3b8;\">none</span>";
            var projCell = p.Locations.Count > 0
                ? string.Join("<br>", p.Locations.Select(l => $"{Html(l.Project)} · {Html(l.Relationship)} · {HtmlUi.Scope(l.Dev, l.Test)}"))
                : p.Projects is { Count: > 0 } ps ? Html(string.Join(", ", ps)) : "—";

            b.Append($"<tr data-item data-key='{keys[(p.Ecosystem, p.Name, p.ResolvedVersion)]}' style='border-bottom:1px solid #f1f5f9;vertical-align:top'><td>");
            if (interactive)
            {
                var identified = p.Tier == LicenseTiers.Unknown ? "Unknown" : "Identified";
                var curator = p.Curation is null ? "n/a" : string.IsNullOrWhiteSpace(p.Curation.Author) ? "missing" : "present";
                var resolution = LicenseTiers.IsUnknownMarker(p.License) ? "unresolved" : "declared or curated";
                var common = $"data-resolution='{resolution}' data-source='{Html(p.LicenseSource ?? "unresolved")}' data-curation='{Decision(p)}' data-curator='{curator}' "
                    + $"data-review='{Html(p.Curation?.ReviewBy ?? "none")}' data-search='{Html($"{p.Name} {p.ResolvedVersion} {p.Authors} {p.AllowReason} {AuditText(p)}")}' data-license='{Html(p.License)}' "
                    + $"data-tier='{Html(p.Tier)}' data-status='{status}' data-identified='{identified}' data-ecosystem='{Html(p.Ecosystem)}'";
                IEnumerable<LicenseLocation> locations = p.Locations.Count > 0 ? p.Locations
                    : (p.Projects ?? []).DefaultIfEmpty("").Select(project => new LicenseLocation(project, p.Relationship, p.IsDev, p.IsTestOnly));
                foreach (var loc in locations)
                {
                    b.Append($"<span hidden data-fact {common} data-project='{Html(loc.Project)}' data-relationship='{Html(loc.Relationship)}' data-environment='{HtmlUi.Scope(loc.Dev, loc.Test)}'></span>");
                }
            }

            b.Append($"{pkgCell}<div style=\"color:#64748b;font-size:11px;\">{Html(p.Ecosystem)}</div></td>")
                .Append($"<td>{licCell}")
                .Append(AuditDetails(p))
                .Append("</td>")
                .Append($"<td data-sort='{LicenseTiers.RestrictiveRank(p.Tier)}'>{TierBadge(p.Tier)}</td>")
                .Append($"<td>{StatusBadge(status)}</td>")
                .Append($"<td>{Html(ScopeTag(p))}</td>")
                .Append($"<td>{obCell}</td>")
                .Append($"<td>{authorCell}</td>")
                .Append($"<td><code style=\"{Mono}color:#475569;\">{Html(p.LicenseSource ?? "—")}</code></td>")
                .Append($"<td>{projCell}</td></tr>");
        }

        b.Append("</tbody></table>").Append(HtmlUi.End);

        // Assessed inventories (audit trail with SHA-256)
        if (r.AssessedFiles.Count > 0)
        {
            b.Append(HtmlUi.Section($"Assessed Dependency Inventories ({r.AssessedFiles.Count})"))
                .Append("<table data-grid width=\"100%\" cellpadding=\"5\" cellspacing=\"0\" style=\"border-collapse:collapse;font-size:12px;border:1px solid #e5e7eb;\">")
                .Append("<thead><tr style=\"background:#f8fafc;text-align:left;border-bottom:1px solid #e5e7eb;\"><th>File</th><th>Kind</th><th>Ecosystem</th><th>SHA-256</th></tr></thead><tbody>");
            foreach (var f in r.AssessedFiles)
            {
                b.Append($"<tr style=\"border-bottom:1px solid #f1f5f9;\"><td><code style=\"{Mono}\">{Html(f.Path)}</code></td><td>{Html(f.Kind)}</td><td>{Html(f.Ecosystem)}</td><td><code style=\"{Mono}font-size:11px;color:#475569;\">{Html(f.Sha256)}</code></td></tr>");
            }

            b.Append("</tbody></table>").Append(HtmlUi.End);
        }

        b.Append("<div style=\"margin-top:18px;padding-top:12px;border-top:1px solid #e5e7eb;font-size:12px;color:#64748b;\">")
            .Append("Generated by ").Append(Html(ToolInfo.Name)).Append(' ').Append(Html(r.ToolVersion))
            .Append(". License data is derived from assessed lockfiles, local package metadata (.nuspec / node_modules / packaged LICENSE files), and optional registry lookups. This report assists software compliance review and does not constitute legal advice.")
            .Append("</div></div></div>");
        if (interactive) b.Append(HtmlUi.Script);
        b.Append("</body></html>\n");
        return b.ToString();
    }

    // ------------------------------------------------------------------ Markdown

    public static string RenderMarkdown(LicenseAuditReport r)
    {
        var b = new StringBuilder();
        var s = r.Summary;
        var viols = ViolationIndex(s);
        var policyActive = IsPolicyActive(r);

        b.Append(CultureInfo.InvariantCulture, $"# Third-Party License Compliance Report\n\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Target:** `{MdCode(r.TargetPath)}`\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Generated:** {Md(r.ScanTimestamp)} (`{ToolInfo.Name} {r.ToolVersion}`)\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Scope:** {ScopeFilterSummary(r)} ({r.Coverage.Assessed}/{Eligible(r.Coverage)} projects assessed, {F1(r.Coverage.CoveragePercent)}%)\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Status:** assessment `{r.AssessmentStatus}` · policy **{Upper(r.PolicyStatus)}**\n");
        b.Append(CultureInfo.InvariantCulture, $"- **Packages:** **{s.TotalPackages}** ({F1(IdentifiedPercent(s))}% identified) — permissive `{s.ByTier.Permissive}`, weak-copyleft `{s.ByTier.WeakCopyleft}`, strong-copyleft `{s.ByTier.StrongCopyleft}`, proprietary `{s.ByTier.Proprietary}`, unknown `{s.ByTier.Unknown}`\n\n");

        if (s.PolicyViolations is { Count: > 0 } pvs)
        {
            b.Append(CultureInfo.InvariantCulture, $"## Policy Violations ({pvs.Count})\n\n");
            b.Append("| Tier | Ecosystem | Package | Version | License | Rule | Reason |\n| --- | --- | --- | --- | --- | --- | --- |\n");
            foreach (var v in pvs)
            {
                b.Append(CultureInfo.InvariantCulture, $"| **{Upper(v.Tier)}** | {Md(v.Ecosystem)} | `{MdCode(v.Package)}` | `{MdCode(v.ResolvedVersion)}` | `{MdCode(v.License)}` | `{MdCode(v.Rule)}` | {Md(v.Reason)} |\n");
            }

            b.Append('\n');
        }

        if (s.ExpiredExceptions is { Count: > 0 } exp)
        {
            b.Append(CultureInfo.InvariantCulture, $"## Expired Exceptions ({exp.Count})\n\n");
            foreach (var e in exp)
            {
                b.Append(CultureInfo.InvariantCulture, $"- **Expired {Md(e.Expires)}** `{MdCode(e.Package)}`{(e.Reason is null ? "" : " — " + Md(e.Reason))}{(e.Author is null ? "" : $" _(author: {Md(e.Author)})_")}\n");
            }

            b.Append('\n');
        }

        var obligations = ObligationCounts(s);
        if (obligations.Count > 0)
        {
            b.Append("## Compliance Obligations\n\n| Obligation | Packages | Requirement |\n| --- | ---: | --- |\n");
            foreach (var (ob, count) in obligations)
            {
                b.Append(CultureInfo.InvariantCulture, $"| `{ob}` | {count} | {Md(LicenseObligations.Describe(ob))} |\n");
            }

            b.Append('\n');
        }

        var dist = Distribution(s);
        if (dist.Count > 0)
        {
            b.Append("## License Distribution\n\n| License | Tier | Packages | Share |\n| --- | --- | ---: | ---: |\n");
            foreach (var d in dist)
            {
                b.Append(CultureInfo.InvariantCulture, $"| `{MdCode(d.License)}` | {Md(d.Tier)} | {d.Count} | {F1(d.Percent)}% |\n");
            }

            b.Append('\n');
        }

        var approved = s.Packages.Where(p => p.Allowed).ToList();
        if (approved.Count > 0)
        {
            b.Append(CultureInfo.InvariantCulture, $"## Approved Exceptions ({approved.Count})\n\n| Package | License | Reason | Author | Expires |\n| --- | --- | --- | --- | --- |\n");
            foreach (var p in approved)
            {
                b.Append(CultureInfo.InvariantCulture, $"| `{MdCode(p.Name)}@{MdCode(p.ResolvedVersion)}` ({Md(p.Ecosystem)}) | `{MdCode(p.License)}` | {Md(p.AllowReason ?? "-")} | {Md(p.AllowAuthor ?? "-")} | {Md(p.AllowExpires ?? "no expiry")} |\n");
            }

            b.Append('\n');
        }

        b.Append(CultureInfo.InvariantCulture, $"## Package Inventory ({s.TotalPackages})\n\n");
        foreach (var warning in s.CurationDiagnostics ?? []) b.Append($"- {Md(warning)}\n");
        foreach (var item in s.Packages.Where(item => item.Curation is not null))
            b.Append($"- {Md(item.Ecosystem)} {Md(item.Name)} {Md(item.ResolvedVersion)} — {Md(AuditText(item))}\n");
        b.Append('\n');
        b.Append("| Ecosystem | Package | Version | License | Tier | Status | Scope | Obligations | Authors / Copyright | Source | Projects |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        foreach (var p in s.Packages)
        {
            var status = PolicyStatusOf(p, viols, policyActive);
            var obs = p.Obligations is { Count: > 0 } o ? string.Join(", ", o) : "-";
            var author = !string.IsNullOrWhiteSpace(p.Authors) && !string.IsNullOrWhiteSpace(p.Copyright)
                ? $"{p.Authors} ({p.Copyright})"
                : p.Authors ?? p.Copyright ?? "-";
            var projs = p.Projects is { Count: > 0 } ps ? string.Join(", ", ps) : "-";
            b.Append(CultureInfo.InvariantCulture,
                $"| {Md(p.Ecosystem)} | `{MdCode(p.Name)}` | `{MdCode(p.ResolvedVersion)}` | `{MdCode(p.License)}` | {Md(p.Tier)} | {status} | {Md(ScopeTag(p))} | {Md(obs)} | {Md(author)} | {Md(p.LicenseSource ?? "-")} | {Md(projs)} |\n");
        }

        if (r.AssessedFiles.Count > 0)
        {
            b.Append(CultureInfo.InvariantCulture, $"\n## Assessed Inventories ({r.AssessedFiles.Count})\n\n| File | Kind | SHA-256 |\n| --- | --- | --- |\n");
            foreach (var f in r.AssessedFiles)
            {
                b.Append(CultureInfo.InvariantCulture, $"| `{MdCode(f.Path)}` | {Md(f.Kind)} | `{f.Sha256}` |\n");
            }
        }

        return b.ToString();
    }

    // ------------------------------------------------------------------ CSV (all packages, RFC 4180 CRLF)

    public static string RenderCsv(LicenseAuditReport r)
    {
        var sb = new StringBuilder();
        var s = r.Summary;
        var viols = ViolationIndex(s);
        var policyActive = IsPolicyActive(r);

        void Row(params string[] cols) =>
            sb.Append(string.Join(',', cols.Select(CsvRenderer.Field))).Append("\r\n");

        Row("ecosystem", "package", "version", "license", "tier", "policy_status", "policy_rule", "policy_reason",
            "obligations", "relationship", "is_dev", "is_optional", "is_test_only", "authors", "copyright",
            "project_url", "repository_url", "license_url", "license_source", "allow_reason", "allow_author", "allow_expires", "projects",
            "detected_license", "detected_source", "curation_status", "override_package", "override_version", "override_catalog",
            "override_reason", "override_author", "override_reference", "review_by", "override_expires", "override_when", "override_license");

        foreach (var p in s.Packages)
        {
            viols.TryGetValue((p.Ecosystem, p.Name, p.ResolvedVersion), out var v);
            Row(
                p.Ecosystem,
                p.Name,
                p.ResolvedVersion,
                p.License,
                p.Tier,
                PolicyStatusOf(p, viols, policyActive),
                v?.Rule ?? "",
                v?.Reason ?? "",
                p.Obligations is { Count: > 0 } obs ? string.Join(';', obs) : "",
                p.Relationship,
                p.IsDev is { } d ? (d ? "true" : "false") : "",
                p.IsOptional is { } opt ? (opt ? "true" : "false") : "",
                p.IsTestOnly ? "true" : "false",
                p.Authors ?? "",
                p.Copyright ?? "",
                p.ProjectUrl ?? "",
                p.RepositoryUrl ?? "",
                p.LicenseUrl ?? "",
                p.LicenseSource ?? "",
                p.AllowReason ?? "",
                p.AllowAuthor ?? "",
                p.AllowExpires ?? "",
                p.Projects is { Count: > 0 } ps ? string.Join(';', ps) : "",
                p.Curation?.DetectedLicense ?? p.License, (p.Curation is null ? p.LicenseSource : p.Curation.DetectedSource) ?? "",
                Decision(p), p.Curation?.Package ?? "", p.Curation?.Version ?? "", p.Curation?.Catalog ?? "",
                p.Curation?.Reason ?? "", p.Curation?.Author ?? "", p.Curation?.Reference ?? "", p.Curation?.ReviewBy ?? "",
                p.Curation?.Expires ?? "", p.Curation?.When ?? "", p.Curation?.Replacement ?? "");
        }

        return sb.ToString();
    }

    // ------------------------------------------------------------------ THIRD-PARTY-NOTICES

    public static string RenderNotices(LicenseAuditReport r)
    {
        var b = new StringBuilder();
        var s = r.Summary;
        var scopeTitle = ScopeTitle(r.TargetPath) is { Length: > 0 } t ? t : r.TargetPath;

        b.Append("THIRD-PARTY SOFTWARE NOTICES AND INFORMATION\n");
        b.Append("============================================\n\n");
        b.Append(CultureInfo.InvariantCulture, $"Project:   {TerminalText.Sanitize(scopeTitle)}\n");
        b.Append(CultureInfo.InvariantCulture, $"Generated: {r.ScanTimestamp} ({ToolInfo.Name} {r.ToolVersion})\n");
        b.Append(CultureInfo.InvariantCulture, $"Scope:     {ScopeFilterSummary(r)} ({s.TotalPackages} third-party packages)\n\n");
        b.Append("This software incorporates components from the third-party packages listed below.\n\n");

        // Deduplicate full license texts by SHA-256 into a clean appendix.
        var appendixByHash = new Dictionary<(string License, string Hash), int>();
        var appendixTexts = new List<(int Index, string License, string Text)>();
        int RegisterText(string license, string rawText)
        {
            var normalized = rawText.Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
            if (!appendixByHash.TryGetValue((license, hash), out var idx))
            {
                idx = appendixTexts.Count + 1;
                appendixByHash[(license, hash)] = idx;
                appendixTexts.Add((idx, license, normalized));
            }

            return idx;
        }

        void AppendEvidence(string license, string? text, string? notice)
        {
            if (!string.IsNullOrWhiteSpace(text))
            {
                var idx = RegisterText(license, text);
                b.Append(CultureInfo.InvariantCulture, $"LicenseText: See Appendix License Text #{idx}\n");
            }
            if (!string.IsNullOrWhiteSpace(notice))
            {
                b.Append("\n--- Upstream NOTICE ---\n");
                b.Append(notice.Replace("\r\n", "\n", StringComparison.Ordinal).Trim()).Append('\n');
                b.Append("--- End NOTICE ---\n");
            }
        }

        // Order alphabetically by package name for easy legal review.
        var ordered = s.Packages
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Name, StringComparer.Ordinal)
            .ThenBy(p => p.ResolvedVersion, StringComparer.Ordinal)
            .ThenBy(p => p.Ecosystem, StringComparer.Ordinal)
            .ToList();

        b.Append("COMPONENT SUMMARY\n");
        b.Append("-----------------\n");
        foreach (var p in ordered)
        {
            var url = BestPackageUrl(p);
            var attribution = p.Copyright ?? p.Authors;
            b.Append(CultureInfo.InvariantCulture, $"- {TerminalText.Sanitize(p.Name)} {TerminalText.Sanitize(p.ResolvedVersion)} ({p.Ecosystem}) — {TerminalText.Sanitize(p.License)}");
            if (!string.IsNullOrWhiteSpace(attribution))
            {
                b.Append(CultureInfo.InvariantCulture, $" — {TerminalText.Sanitize(attribution)}");
            }

            b.Append(CultureInfo.InvariantCulture, $" — {url}\n");
        }

        b.Append("\nCOMPONENT DETAILS\n");
        b.Append("-----------------\n");
        foreach (var p in ordered)
        {
            b.Append('\n');
            b.Append(CultureInfo.InvariantCulture, $"Package:    {TerminalText.Sanitize(p.Name)} {TerminalText.Sanitize(p.ResolvedVersion)} ({p.Ecosystem})\n");
            b.Append(CultureInfo.InvariantCulture, $"License:    {TerminalText.Sanitize(p.License)}\n");
            if (p.LicenseSource == "config" && p.Curation is not null)
                b.Append($"Source:     config (detected {TerminalText.Sanitize(p.Curation.DetectedLicense)})\n");
            if (!string.IsNullOrWhiteSpace(p.Authors)) b.Append(CultureInfo.InvariantCulture, $"Author(s):  {TerminalText.Sanitize(p.Authors)}\n");
            if (!string.IsNullOrWhiteSpace(p.Copyright)) b.Append(CultureInfo.InvariantCulture, $"Copyright:  {TerminalText.Sanitize(p.Copyright)}\n");
            b.Append(CultureInfo.InvariantCulture, $"URL:        {BestPackageUrl(p)}\n");
            if (CanonicalLicenseUrl(p) is { } lu) b.Append(CultureInfo.InvariantCulture, $"LicenseURL: {lu}\n");
            if (p.Obligations is { Count: > 0 } obs) b.Append(CultureInfo.InvariantCulture, $"Obligations: {string.Join(", ", obs)}\n");

            if (p.AdditionalEvidence.Count > 0)
                b.Append("WARNING: Conflicting declarations. Review each set of upstream terms below.\n");
            AppendEvidence(p.License, p.LicenseText, p.NoticeText);
            foreach (var other in p.AdditionalEvidence)
            {
                b.Append($"Additional declaration: {TerminalText.Sanitize(other.License)}\n");
                AppendEvidence(other.License, other.LicenseText, other.NoticeText);
            }
        }

        if (appendixTexts.Count > 0)
        {
            b.Append("\n============================================\n");
            b.Append("APPENDIX: LICENSE TEXTS\n");
            b.Append("============================================\n");
            foreach (var (idx, lic, text) in appendixTexts)
            {
                b.Append(CultureInfo.InvariantCulture, $"\n--- License Text #{idx} ({TerminalText.Sanitize(lic)}) ---\n\n");
                b.Append(text).Append('\n');
            }
        }

        // For packages whose local LICENSE file was not on disk (e.g. lockfile-only / --fetch-metadata scans),
        // group their canonical SPDX license URLs in an audit reference appendix.
        var spdxRefs = ordered
            .Where(p => string.IsNullOrWhiteSpace(p.LicenseText) && CanonicalLicenseUrl(p) is not null)
            .GroupBy(p => (License: p.License, Url: CanonicalLicenseUrl(p)!))
            .OrderBy(g => g.Key.License, StringComparer.Ordinal)
            .ToList();
        if (spdxRefs.Count > 0)
        {
            b.Append("\n============================================\n");
            b.Append("APPENDIX: STANDARD LICENSE REFERENCES\n");
            b.Append("============================================\n");
            b.Append("Full license texts were not present on disk for the following packages (run 'npm install' / 'dotnet restore' before generating notices to embed upstream LICENSE files verbatim):\n\n");
            foreach (var grp in spdxRefs)
            {
                var names = string.Join(", ", grp.Select(p => $"{TerminalText.Sanitize(p.Name)}@{TerminalText.Sanitize(p.ResolvedVersion)}"));
                b.Append(CultureInfo.InvariantCulture, $"- {TerminalText.Sanitize(grp.Key.License)}: {grp.Key.Url}\n  Packages ({grp.Count()}): {names}\n");
            }
        }

        return b.ToString();
    }

    // ------------------------------------------------------------------ JSON (tromba-licenses/1)

    public static string RenderJson(LicenseAuditReport r, bool includeLicenseTexts) => JsonOut.Write(w =>
    {
        var s = r.Summary;
        var viols = ViolationIndex(s);
        var policyActive = IsPolicyActive(r);

        w.WriteStartObject();
        w.WriteString("schema", "tromba-licenses/1");
        w.WriteStartObject("metadata");
        w.WriteString("toolVersion", r.ToolVersion);
        w.WriteString("scanTimestamp", r.ScanTimestamp);
        w.WriteString("targetPath", r.TargetPath);
        if (r.ConfigPath is not null) w.WriteString("configPath", r.ConfigPath);
        w.Strings("metadataSources", r.MetadataSources);
        w.WriteBoolean("prodOnly", r.ProdOnly);
        w.WriteBoolean("excludeTestProjects", r.ExcludeTestProjects);
        w.WriteBoolean("directOnly", r.DirectOnly);
        w.WriteStartArray("assessedFiles");
        foreach (var f in r.AssessedFiles)
        {
            w.WriteStartObject();
            w.WriteString("path", f.Path);
            w.WriteString("sha256", f.Sha256);
            w.WriteString("kind", f.Kind);
            w.WriteString("ecosystem", f.Ecosystem);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();

        w.WriteString("assessmentStatus", r.AssessmentStatus);
        w.WriteString("policyStatus", r.PolicyStatus);

        w.WriteStartObject("summary");
        w.WriteNumber("totalPackages", s.TotalPackages);
        if (s.CurationDiagnostics is { } warnings) w.Strings("curationDiagnostics", warnings);
        w.WriteNumber("identifiedPackages", s.TotalPackages - s.ByTier.Unknown);
        w.WriteNumber("identifiedPercent", IdentifiedPercent(s));
        w.WriteStartObject("byTier");
        w.WriteNumber("permissive", s.ByTier.Permissive);
        w.WriteNumber("weakCopyleft", s.ByTier.WeakCopyleft);
        w.WriteNumber("strongCopyleft", s.ByTier.StrongCopyleft);
        w.WriteNumber("proprietary", s.ByTier.Proprietary);
        w.WriteNumber("unknown", s.ByTier.Unknown);
        w.WriteEndObject();

        w.WriteStartArray("byLicense");
        foreach (var d in Distribution(s))
        {
            w.WriteStartObject();
            w.WriteString("license", d.License);
            w.WriteString("tier", d.Tier);
            w.WriteNumber("count", d.Count);
            w.WriteNumber("percent", d.Percent);
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("byObligation");
        foreach (var (ob, count) in ObligationCounts(s))
        {
            w.WriteStartObject();
            w.WriteString("obligation", ob);
            w.WriteNumber("count", count);
            w.WriteString("description", LicenseObligations.Describe(ob));
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("bySource");
        foreach (var (src, count) in SourceCounts(s))
        {
            w.WriteNumber(src, count);
        }

        w.WriteEndObject();
        w.WriteEndObject();

        if (s.PolicyViolations is { Count: > 0 } pvs)
        {
            w.WriteStartArray("policyViolations");
            foreach (var v in pvs)
            {
                w.WriteStartObject();
                w.WriteString("ecosystem", v.Ecosystem);
                w.WriteString("package", v.Package);
                w.WriteString("resolvedVersion", v.ResolvedVersion);
                w.WriteString("license", v.License);
                w.WriteString("tier", v.Tier);
                w.WriteString("rule", v.Rule);
                if (v.MatchedLicense is not null) w.WriteString("matchedLicense", v.MatchedLicense);
                w.WriteString("reason", v.Reason);
                if (v.Projects is { Count: > 0 } vp) w.Strings("projects", vp);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        if (s.ExpiredExceptions is { Count: > 0 } exp)
        {
            w.WriteStartArray("expiredExceptions");
            foreach (var e in exp)
            {
                w.WriteStartObject();
                w.WriteString("package", e.Package);
                if (e.Reason is not null) w.WriteString("reason", e.Reason);
                if (e.Author is not null) w.WriteString("author", e.Author);
                w.WriteString("expires", e.Expires);
                w.WriteString("message", e.Message);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        w.WriteStartArray("packages");
        foreach (var p in s.Packages)
        {
            w.WriteStartObject();
            w.WriteString("ecosystem", p.Ecosystem);
            w.WriteString("name", p.Name);
            w.WriteString("resolvedVersion", p.ResolvedVersion);
            w.WriteString("license", p.License);
            w.WriteString("tier", p.Tier);
            w.WriteString("policyStatus", PolicyStatusOf(p, viols, policyActive));
            w.WriteString("relationship", p.Relationship);
            if (p.IsDev is { } dev) w.WriteBoolean("isDev", dev);
            if (p.IsOptional is { } opt) w.WriteBoolean("isOptional", opt);
            if (p.IsTestOnly) w.WriteBoolean("isTestOnly", true);
            if (p.Authors is not null) w.WriteString("authors", p.Authors);
            if (p.Copyright is not null) w.WriteString("copyright", p.Copyright);
            if (p.ProjectUrl is not null) w.WriteString("projectUrl", p.ProjectUrl);
            if (p.RepositoryUrl is not null) w.WriteString("repositoryUrl", p.RepositoryUrl);
            if (p.Curation is { } curation)
            {
                w.WritePropertyName("curation");
                JsonSerializer.Serialize(w, curation, ReportJsonContext.Default.LicenseCuration);
            }
            if (p.LicenseUrl is not null) w.WriteString("licenseUrl", p.LicenseUrl);
            if (p.LicenseSource is not null) w.WriteString("licenseSource", p.LicenseSource);
            if (p.Obligations is { Count: > 0 } obs) w.Strings("obligations", obs);
            if (p.Allowed)
            {
                w.WriteBoolean("allowed", true);
                if (p.AllowReason is not null) w.WriteString("allowReason", p.AllowReason);
                if (p.AllowAuthor is not null) w.WriteString("allowAuthor", p.AllowAuthor);
                if (p.AllowExpires is not null) w.WriteString("allowExpires", p.AllowExpires);
            }

            if (p.Projects is { Count: > 0 } ps) w.Strings("projects", ps);
            if (includeLicenseTexts)
            {
                if (p.LicenseText is not null) w.WriteString("licenseText", p.LicenseText);
                if (p.NoticeText is not null) w.WriteString("noticeText", p.NoticeText);
                if (p.AdditionalEvidence.Count > 0)
                {
                    w.WriteStartArray("additionalEvidence");
                    foreach (var other in p.AdditionalEvidence)
                    {
                        w.WriteStartObject();
                        w.WriteString("license", other.License);
                        if (other.LicenseText is not null) w.WriteString("licenseText", other.LicenseText);
                        if (other.NoticeText is not null) w.WriteString("noticeText", other.NoticeText);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                }
            }

            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("coverage");
        w.WriteNumber("discovered", r.Coverage.Discovered);
        w.WriteNumber("assessed", r.Coverage.Assessed);
        w.WriteNumber("unassessed", r.Coverage.Unassessed);
        w.WriteNumber("excluded", r.Coverage.Excluded);
        w.WriteNumber("unsupported", r.Coverage.Unsupported);
        w.WriteNumber("failed", r.Coverage.Failed);
        w.WriteNumber("coveragePercent", r.Coverage.CoveragePercent);
        w.WriteEndObject();

        if (r.OperationalErrors.Count > 0)
        {
            w.WriteStartArray("operationalErrors");
            foreach (var e in r.OperationalErrors)
            {
                w.WriteStartObject();
                w.WriteString("code", e.Code);
                if (e.Scope is not null) w.WriteString("scope", e.Scope);
                w.WriteString("message", e.Message);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        w.WriteEndObject();
    });

    // ------------------------------------------------------------------ HTML helpers

    private static void Kpi(StringBuilder b, string label, string value, string fg, string bg) =>
        b.Append($"<td {HtmlUi.Card(label)} style=\"background:{bg};border:1px solid #e5e7eb;border-radius:6px;padding:10px 8px;text-align:center;\"><div style=\"font-size:18px;font-weight:700;color:{fg};\">{Html(value)}</div><div style=\"font-size:11px;color:#64748b;margin-top:2px;\">{Html(label)}</div></td>");

    private static string TierBadge(string tier) => tier switch
    {
        LicenseTiers.Proprietary => "<span style='background:#eef2ff;color:#4338ca;padding:2px 6px;font-weight:600'>proprietary</span>",
        LicenseTiers.StrongCopyleft => "<span style=\"background:#fee2e2;color:#991b1b;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;white-space:nowrap;\">strong-copyleft</span>",
        LicenseTiers.WeakCopyleft => "<span style=\"background:#fef3c7;color:#92400e;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;white-space:nowrap;\">weak-copyleft</span>",
        LicenseTiers.Permissive => "<span style=\"background:#dcfce7;color:#166534;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;white-space:nowrap;\">permissive</span>",
        _ => "<span style=\"background:#f1f5f9;color:#475569;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;white-space:nowrap;\">unknown</span>",
    };

    private static string TierBarColor(string tier) => tier switch
    {
        LicenseTiers.Proprietary => "#4338ca",
        LicenseTiers.StrongCopyleft => "#dc2626",
        LicenseTiers.WeakCopyleft => "#d97706",
        LicenseTiers.Permissive => "#16a34a",
        _ => "#64748b",
    };

    private static string StatusBadge(string status) => status switch
    {
        "violation" => "<span style=\"background:#dc2626;color:#fff;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;\">violation</span>",
        "excepted" => "<span style=\"background:#f3e8ff;color:#6b21a8;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;\">excepted</span>",
        "compliant" => "<span style=\"background:#dcfce7;color:#166534;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;\">compliant</span>",
        "excluded" => "<span style=\"background:#f1f5f9;color:#475569;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;\">excluded (dev)</span>",
        _ => "<span style=\"color:#94a3b8;\">—</span>",
    };

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..(max - 1)] + "…";
}
