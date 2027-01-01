using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// Self-contained, offline interactive HTML report renderer for Technical &amp; Vulnerabilities,
/// Executive Summary, and License &amp; Compliance (<c>REP-09</c>).
/// Uses a deduplicated JSON data island with string tables so multi-project org reports stay compact
/// and fast, and renders all untrusted strings via DOM <c>textContent</c> (zero <c>innerHTML</c>).
/// </summary>
public static class InteractiveReportRenderer
{
    private static readonly JsonSerializerOptions CompactJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string Render(ReportModel model, TrombaPortal.Infrastructure.RegionalDefaults? locale = null)
    {
        locale ??= TrombaPortal.Infrastructure.RegionalDefaults.Default;
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var m = model.Metadata;
        var payload = BuildPayload(model, locale);
        var json = EscapeJsonForScript(JsonSerializer.Serialize(payload, CompactJson));

        var sb = new StringBuilder(32768);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine($"<html lang=\"{locale.Text("en", "pt-PT")}\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\"/>");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>");
        sb.AppendLine($"<title>{H(m.Title)} — {locale.Text("Interactive Report", "Relatório interativo")}</title>");
        sb.AppendLine(Styles);
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<div class=\"report\">");

        sb.AppendLine("<header class=\"report-head\">");
        sb.AppendLine($"<div class=\"brand-row\">{ReportBrand.LogoOnDark}<span class=\"mode-pill\">{locale.Text("Interactive Report", "Relatório interativo")}</span></div>");
        sb.AppendLine($"<h1>{H(m.Title)}</h1>");
        sb.AppendLine("<div class=\"meta\">");
        sb.AppendLine($"<span>{locale.Text("Scope", "Âmbito")}: <strong>{H(m.ScopeLabel)}</strong></span>");
        sb.AppendLine($"<span>{locale.Text("Generated", "Gerado")}: {H(locale.Timestamp(m.GeneratedAtUtc))}</span>");
        sb.AppendLine($"<span>{locale.Text("Requested by", "Pedido por")}: {H(m.GeneratedBy)}</span>");
        if (!string.IsNullOrWhiteSpace(m.Branch)) sb.AppendLine($"<span>Branch: <code>{H(m.Branch)}</code></span>");
        if (!string.IsNullOrWhiteSpace(m.SourceRevision)) sb.AppendLine($"<span>Revision: <code>{H(m.SourceRevision)}</code></span>");
        if (!string.IsNullOrWhiteSpace(m.AssessmentId)) sb.AppendLine($"<span>Assessment: <code>{H(m.AssessmentId)}</code></span>");
        if (!string.IsNullOrWhiteSpace(m.AssessmentStatus)) sb.AppendLine($"<span>Status: <strong>{H(m.AssessmentStatus)}</strong></span>");
        if (m.FilterLine is { } filterLine) sb.AppendLine($"<span>{H(filterLine)}</span>");
        sb.AppendLine("</div>");
        sb.AppendLine("</header>");

        sb.AppendLine("<main class=\"report-body\">");
        sb.AppendLine("<noscript><div class=\"noscript\">This Interactive Report requires JavaScript in a web browser for filtering, sorting, and expandable views. For script-free viewers or email attachments, export the standard <strong>HTML</strong> or <strong>PDF</strong> format from Tromba Portal.</div></noscript>");
        sb.AppendLine("<div id=\"app\"></div>");
        sb.AppendLine("</main>");
        sb.AppendLine("</div>");
        sb.Append("<script id=\"tromba-report-data\" type=\"application/json\">");
        sb.Append(json);
        sb.AppendLine("</script>");
        sb.AppendLine("<script>");
        sb.AppendLine(ClientScript);
        sb.AppendLine("</script>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    /// <summary>Escapes sequences that could prematurely close or corrupt an inline JSON script element.</summary>
    internal static string EscapeJsonForScript(string json) => json
        .Replace("</", "<\\/", StringComparison.Ordinal)
        .Replace("<!--", "<\\!--", StringComparison.Ordinal)
        .Replace("\u2028", "\\u2028", StringComparison.Ordinal)
        .Replace("\u2029", "\\u2029", StringComparison.Ordinal);

    private static object BuildPayload(ReportModel model, TrombaPortal.Infrastructure.RegionalDefaults locale)
    {
        var projects = new StringTable();
        var components = new StringTable();

        var common = new
        {
            reportType = model.Metadata.ReportType,
            title = model.Metadata.Title,
            scopeLabel = model.Metadata.ScopeLabel,
            generatedAt = locale.Timestamp(model.Metadata.GeneratedAtUtc),
            generatedBy = model.Metadata.GeneratedBy,
            branch = model.Metadata.Branch,
            sourceRevision = model.Metadata.SourceRevision,
            assessmentId = model.Metadata.AssessmentId,
            assessmentStatus = model.Metadata.AssessmentStatus,
            filterLine = model.Metadata.FilterLine,
            gradeNote = ReportMetadata.GradeNote,
            healthLabel = PostureCalculator.FormatHealth(model.Summary.HealthGrade, model.Summary.HealthScore),
            summary = model.Summary
        };

        if (model.Metadata.ReportType == ReportTypes.Technical)
        {
            var plan = RemediationPlanBuilder.Build(model.TechnicalFindings);
            var licenseViolations = model.LicenseInventory
                .Where(l => l.PolicyDecision is "Denied" or "ReviewRequired")
                .Take(250)
                .Select(l => new
                {
                    p = projects.Intern(l.ProjectSlug),
                    eco = l.Ecosystem,
                    pkg = l.PackageName,
                    ver = l.PackageVersion,
                    lic = l.License,
                    links = ReferenceLinks.ForLicense(l.License),
                    pol = l.PolicyDecision,
                    ob = l.Obligations
                })
                .ToList();

            var items = plan.Items.Select(item => new
            {
                rank = item.Rank,
                pri = item.Priority,
                eco = item.Ecosystem,
                pkg = item.PackageName,
                ver = item.PackageVersion,
                lic = item.PackageLicense,
                sev = item.MaxSeverity,
                cvss = item.MaxCvssScore,
                epss = item.MaxEpssScore,
                kev = item.HasKev,
                reach = item.Reachability,
                direct = item.IsDirect,
                scope = item.DependencyScope,
                fix = item.TargetFix,
                upType = item.UpgradeType,
                upLabel = item.UpgradeLabel,
                fixKind = item.FixKind,
                sla = item.SlaStatus,
                slaDue = item.EarliestSlaDueAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                advCount = item.AdvisoryCount,
                counts = new { c = item.CriticalCount, h = item.HighCount, m = item.MediumCount, l = item.LowCount, u = item.UnknownCount },
                projs = item.ProjectSlugs.Select(projects.Intern).ToArray(),
                locs = item.Locations.Select(l => new
                {
                    p = projects.Intern(l.ProjectSlug),
                    c = components.Intern(string.IsNullOrWhiteSpace(l.Path) ? "(unattributed)" : l.Path),
                    cls = l.Classification,
                    dir = l.IsDirect,
                    dp = l.DependencyPath
                }).ToArray(),
                health = item.HealthSignals,
                paths = item.DependencyPaths,
                guidance = item.Guidance,
                cmds = item.FixCommands,
                advs = item.Advisories.Select(a => new
                {
                    p = projects.Intern(a.ProjectSlug),
                    id = a.ExternalId,
                    al = a.Aliases,
                    links = a.Links,
                    sev = a.Severity,
                    src = a.SeveritySource,
                    cvss = a.CvssScore,
                    epss = a.EpssScore,
                    kev = a.IsKev,
                    sum = a.Summary,
                    fix = a.FixedVersion,
                    st = a.Status,
                    reach = a.Reachability,
                    rEv = a.ReachabilityEvidence,
                    vex = a.VexKind,
                    vexJust = a.VexJustification,
                    vexExp = a.VexExpiresAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    sla = a.SlaStatus,
                    slaDue = a.SlaDueAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    wi = a.WorkItemId,
                    locs = a.Locations.Select(l => new
                    {
                        p = projects.Intern(l.ProjectSlug),
                        c = components.Intern(string.IsNullOrWhiteSpace(l.Path) ? "(unattributed)" : l.Path),
                        cls = l.Classification,
                        dir = l.IsDirect
                    }).ToArray()
                }).ToArray()
            }).ToList();

            var healthItems = (model.PackageHealth ?? []).Select(h => new
            {
                p = projects.Intern(h.ProjectSlug),
                eco = h.Ecosystem,
                pkg = h.PackageName,
                ver = h.PackageVersion,
                sigs = h.Signals,
                msg = h.DeprecationMessage,
                alt = h.AlternatePackage,
                typo = h.TyposquatTarget,
                lastRel = h.LastReleaseAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            }).ToList();

            var suppressions = model.Suppressions.Select(s => new
            {
                scope = s.Scope,
                tType = s.TargetType,
                tVal = s.TargetValue,
                vex = s.VexKind,
                st = s.Status,
                exp = s.ExpiresAt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                just = s.Justification,
                req = s.RequestedBy,
                rev = s.ReviewedBy
            }).ToList();

            return new
            {
                meta = common,
                projects = projects.Values,
                components = components.Values,
                nvdNotice = plan.HasNvdRatings ? ReferenceLinks.NvdNotice : null,
                technical = new
                {
                    planSummary = plan.Summary,
                    items,
                    licenseStats = new
                    {
                        total = model.LicenseInventory.Count,
                        denied = model.LicenseInventory.Count(l => l.PolicyDecision == "Denied"),
                        review = model.LicenseInventory.Count(l => l.PolicyDecision == "ReviewRequired"),
                        approved = model.LicenseInventory.Count(l => l.PolicyDecision == "Approved"),
                        unclassified = model.LicenseInventory.Count(l => l.PolicyDecision == "Unclassified"),
                        issues = licenseViolations
                    },
                    health = healthItems,
                    suppressions
                }
            };
        }

        if (model.Metadata.ReportType == ReportTypes.Executive && model.Executive is { } exec)
        {
            var hotspots = exec.TopRisks.Select(h => new
            {
                id = h.ExternalId,
                al = h.Aliases,
                links = ReferenceLinks.ForAdvisory(h.ExternalId, h.Aliases),
                sev = h.Severity,
                kev = h.IsKev,
                cvss = h.MaxCvssScore,
                epss = h.MaxEpssScore,
                sum = h.Summary,
                projCount = h.AffectedProjectsCount,
                open = h.OpenFindingCount,
                pkgs = h.PackageNames,
                projs = h.ProjectSlugs
            }).ToList();

            return new
            {
                meta = common,
                projects = projects.Values,
                components = components.Values,
                executive = new
                {
                    windowDays = exec.WindowDays,
                    fixableOpenCount = exec.FixableOpenCount,
                    trend = exec.Trend,
                    topRisks = hotspots,
                    quickWins = exec.QuickWins,
                    byGroup = exec.ByGroup.Select(g => new
                    {
                        g.Name,
                        g.ProjectCount,
                        g.HealthScore,
                        g.HealthGrade,
                        healthLabel = PostureCalculator.FormatHealth(g.HealthGrade, g.HealthScore),
                        g.OpenCritical,
                        g.OpenHigh,
                        g.OverdueSlaCount
                    }).ToList(),
                    staleProjects = exec.StaleProjects.Select(p => new
                    {
                        p.Slug,
                        p.Name,
                        p.CriticalityTier,
                        owner = p.OwnerTeam ?? "Unassigned",
                        lastScan = p.LastScanText,
                        p.DaysSinceLastScan
                    }).ToList()
                }
            };
        }

        // License & Compliance
        var licItems = model.LicenseInventory.Select(l => new
        {
            p = projects.Intern(l.ProjectSlug),
            comps = (l.ComponentPaths ?? []).Select(components.Intern).ToArray(),
            eco = l.Ecosystem,
            pkg = l.PackageName,
            ver = l.PackageVersion,
            lic = l.License,
            links = ReferenceLinks.ForLicense(l.License),
            src = l.LicenseSource ?? "Unknown",
            pol = l.PolicyDecision,
            ob = l.Obligations,
            cur = l.CurationStatus ?? "None",
            curRev = l.CurationReviewBy?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            curExp = l.CurationExpires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            rel = l.IsTransitive ? "Transitive" : "Direct",
            scope = l.DependencyScope,
            licTxt = l.LicenseText,
            notTxt = l.NoticeText
        }).ToList();

        var licSuppressions = model.Suppressions.Select(s => new
        {
            scope = s.Scope,
            tType = s.TargetType,
            tVal = s.TargetValue,
            vex = s.VexKind,
            st = s.Status,
            exp = s.ExpiresAt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            just = s.Justification,
            req = s.RequestedBy,
            rev = s.ReviewedBy
        }).ToList();

        return new
        {
            meta = common,
            projects = projects.Values,
            components = components.Values,
            license = new
            {
                items = licItems,
                suppressions = licSuppressions
            }
        };
    }

    private sealed class StringTable
    {
        private readonly Dictionary<string, int> _index = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _values = [];

        public IReadOnlyList<string> Values => _values;

        public int Intern(string value)
        {
            if (_index.TryGetValue(value, out var idx)) return idx;
            idx = _values.Count;
            _values.Add(value);
            _index[value] = idx;
            return idx;
        }
    }

    private const string Styles = """
<style>
  :root {
    --ink:#0f172a; --muted:#475569; --subtle:#64748b; --border:#dbe3ee; --bg:#f4f6f9;
    --card:#ffffff; --head:#0f172a; --accent:#1d4ed8; --accent-soft:#eff6ff;
  }
  * { box-sizing:border-box; }
  body { margin:0; padding:20px; background:var(--bg); color:var(--ink); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif; font-size:13.5px; line-height:1.5; overflow-wrap:anywhere; }
  .report { max-width:1240px; margin:0 auto; background:var(--card); border:1px solid #cbd5e1; border-radius:10px; overflow:hidden; box-shadow:0 1px 3px rgba(15,23,42,.06); }
  .report-head { background:var(--head); color:#f8fafc; padding:20px 24px; }
  .brand-row { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:10px; }
  .report-head svg { display:block; height:32px; width:auto; }
  .mode-pill { background:#14b8a6; color:#042f2e; font-weight:700; font-size:11px; text-transform:uppercase; letter-spacing:.05em; padding:3px 9px; border-radius:999px; }
  .report-head h1 { margin:0 0 6px; font-size:20px; font-weight:700; }
  .meta { font-size:12px; color:#cbd5e1; display:flex; flex-wrap:wrap; gap:12px; }
  .meta code { background:#1e293b; color:#f1f5f9; padding:1px 6px; border-radius:4px; }
  .report-body { padding:20px 24px; }
  .noscript { background:#fffbeb; border:1px solid #fde68a; border-left:4px solid #d97706; padding:12px 16px; border-radius:6px; color:#92400e; margin-bottom:16px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:8px; margin-bottom:12px; }
  .kpi { border:1px solid var(--border); background:#f8fafc; border-radius:8px; padding:10px 12px; text-align:center; cursor:default; transition:border-color .15s, box-shadow .15s; }
  .kpi.clickable { cursor:pointer; }
  .kpi.clickable:hover { border-color:#93c5fd; background:#f1f7ff; }
  .kpi.active { border-color:var(--accent); box-shadow:0 0 0 2px rgba(29,78,216,.2); background:var(--accent-soft); }
  .kpi .label { font-size:10.5px; text-transform:uppercase; letter-spacing:.04em; color:var(--subtle); font-weight:600; }
  .kpi .val { font-size:18px; font-weight:700; margin-top:2px; }
  .kpi-crit { background:#fef2f2; border-color:#fecaca; } .kpi-crit .val { color:#dc2626; }
  .kpi-high { background:#fff7ed; border-color:#fed7aa; } .kpi-high .val { color:#ea580c; }
  .kpi-kev  { background:#fef2f2; border-color:#fca5a5; } .kpi-kev .val  { color:#991b1b; }
  .kpi-win  { background:#f0fdf4; border-color:#bbf7d0; } .kpi-win .val  { color:#15803d; }
  .kpi-maj  { background:#eff6ff; border-color:#bfdbfe; } .kpi-maj .val  { color:#1d4ed8; }
  .kpi-nofx { background:#faf5ff; border-color:#e9d5ff; } .kpi-nofx .val { color:#6b21a8; }
  .kpi-warn { background:#fffbeb; border-color:#fde68a; } .kpi-warn .val { color:#b45309; }
  .grade-note { font-size:11.5px; color:var(--subtle); margin:0 0 14px; }
  .tools { padding:14px 16px; margin:0 0 18px; background:#f6f9fd; border:1px solid var(--border); border-radius:8px; font-size:12.5px; }
  .fields { display:flex; flex-wrap:wrap; gap:10px; }
  .fields label { font-weight:600; color:#1e3a5f; flex:1 1 155px; min-width:130px; display:flex; flex-direction:column; gap:4px; }
  .fields input, .fields select { width:100%; font:inherit; font-weight:400; background:#fff; color:var(--ink); border:1px solid #b6c6dc; border-radius:6px; padding:6px 8px; }
  .more { margin-top:10px; }
  .more > summary { cursor:pointer; font-weight:600; color:var(--accent); font-size:12.5px; display:inline-block; padding:2px 0; }
  .more .fields { margin-top:8px; }
  .actions { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-top:12px; }
  .actions button { font:inherit; font-size:12px; font-weight:600; background:#fff; color:#183150; border:1px solid #b6c6dc; border-radius:6px; padding:5px 10px; cursor:pointer; }
  .actions button:hover { background:#e6f0fc; }
  .status-line { margin:8px 0 0; font-weight:600; color:#1e3a5f; font-size:12.5px; }
  details.section { margin:16px 0; border:1px solid var(--border); border-radius:8px; background:#fff; }
  details.section > summary { cursor:pointer; padding:11px 14px; font-weight:700; font-size:14.5px; color:#0f2744; background:#f4f7fb; border-radius:7px; list-style-position:outside; }
  details.section[open] > summary { border-bottom:1px solid var(--border); border-radius:7px 7px 0 0; }
  details.section > summary:hover { background:#e8f1fc; }
  .section-body { padding:12px 14px; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { padding:7px 8px; text-align:left; vertical-align:top; border-bottom:1px solid #e2e8f0; }
  th { background:#f8fafc; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.03em; white-space:nowrap; }
  th button { background:transparent; border:0; font:inherit; color:inherit; cursor:pointer; padding:0; display:inline-flex; align-items:center; gap:4px; text-transform:uppercase; }
  th button:hover { color:var(--ink); text-decoration:underline; }
  th[aria-sort=ascending] button::after { content:" ▲"; font-size:9px; }
  th[aria-sort=descending] button::after { content:" ▼"; font-size:9px; }
  tbody tr:hover { background:#f8fbff; }
  code { font-family:ui-monospace,SFMono-Regular,Consolas,Monaco,monospace; font-size:11.5px; background:#f1f5f9; padding:1px 5px; border-radius:3px; }
  pre { margin:8px 0 0; padding:10px 12px; background:#0f172a; color:#e2e8f0; border-radius:6px; font-family:ui-monospace,SFMono-Regular,Consolas,Monaco,monospace; font-size:11.5px; overflow-x:auto; white-space:pre-wrap; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .badge { display:inline-block; padding:1.5px 7px; border-radius:4px; font-size:11px; font-weight:700; margin-right:5px; margin-bottom:2px; white-space:nowrap; vertical-align:middle; }
  .b-rank { background:#0f172a; color:#fff; }
  .b-Critical { background:#dc2626; color:#fff; }
  .b-High { background:#ea580c; color:#fff; }
  .b-Medium { background:#f59e0b; color:#1f2937; }
  .b-Low { background:#0284c7; color:#fff; }
  .b-Unknown { background:#64748b; color:#fff; }
  .b-kev { background:#7f1d1d; color:#fff; }
  .b-muted { background:#f1f5f9; color:#334155; border:1px solid #e2e8f0; }
  .b-ok { background:#dcfce7; color:#166534; }
  .b-warn { background:#fef3c7; color:#92400e; }
  .b-err { background:#fee2e2; color:#991b1b; }
  .b-info { background:#e0f2fe; color:#075985; }
  .b-purp { background:#f3e8ff; color:#6b21a8; }
  details.card { border:1px solid #e2e8f0; border-radius:8px; margin-bottom:10px; background:#fff; scroll-margin-top:20px; }
  details.card > summary { cursor:pointer; padding:10px 14px; background:#f8fafc; border-radius:7px; }
  details.card[open] > summary { border-bottom:1px solid #e2e8f0; border-radius:7px 7px 0 0; }
  details.card > summary:hover { background:#f1f5f9; }
  .card-title { margin-top:5px; font-size:14.5px; }
  .card-body { padding:12px 14px; }
  .kv-row { margin-bottom:7px; font-size:12.5px; color:#334155; }
  .kv-row strong { color:var(--ink); }
  details.sub { margin-top:8px; border-top:1px dashed #e2e8f0; padding-top:8px; }
  details.sub > summary { cursor:pointer; font-weight:600; color:var(--accent); font-size:12.5px; padding:2px 0; }
  .adv-item { padding:8px 0; border-bottom:1px solid #f1f5f9; }
  .adv-item:last-child { border-bottom:0; }
  .adv-links { display:inline-flex; flex-wrap:wrap; gap:6px; margin-left:6px; }
  .adv-link { font-size:11px; font-weight:600; padding:1px 6px; border-radius:4px; background:#eff6ff; color:#1d4ed8; border:1px solid #bfdbfe; }
  .adv-link:hover { background:#dbeafe; text-decoration:none; }
  .path-list { margin:4px 0 0; padding-left:18px; font-size:12px; color:#475569; }
  .empty { padding:18px; text-align:center; color:var(--subtle); background:#f8fafc; border-radius:6px; }
  .svg-wrap { overflow-x:auto; margin-bottom:12px; }
  .foot-note { margin-top:18px; padding-top:12px; border-top:1px solid #e2e8f0; font-size:11.5px; color:var(--subtle); }
  [hidden] { display:none !important; }
  @media print {
    body { padding:0; background:#fff; }
    .report { border:0; box-shadow:none; max-width:none; }
    .report-head { -webkit-print-color-adjust:exact; print-color-adjust:exact; }
    .tools.idle, .actions { display:none !important; }
    details.card { break-inside:avoid; }
    * { print-color-adjust:exact; }
  }
</style>
""";

    private const string ClientScript = """
(() => {
  'use strict';
  const raw = document.getElementById('tromba-report-data');
  const root = document.getElementById('app');
  if (!raw || !root) return;
  const data = JSON.parse(raw.textContent || '{}');
  const projects = data.projects || [];
  const components = data.components || [];
  const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
  const sevRank = { Critical: 5, High: 4, Medium: 3, Low: 2, Unknown: 1 };
  const priRank = { P0: 0, P1: 1, P2: 2, P3: 3 };

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const ch of children) {
      if (ch === null || ch === undefined || ch === false) continue;
      if (Array.isArray(ch)) ch.forEach(c => { if (c !== null && c !== undefined && c !== false) node.append(typeof c === 'string' ? document.createTextNode(c) : c); });
      else node.append(typeof ch === 'string' ? document.createTextNode(ch) : ch);
    }
    return node;
  }

  function safeExtLink(url, text, cls) {
    if (typeof url !== 'string' || !url.startsWith('https://')) return el('code', { text });
    return el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: cls || null, text });
  }

  function badge(text, cls) {
    return el('span', { class: 'badge ' + cls, text });
  }

  function section(title, open, bodyNode) {
    const d = el('details', { class: 'section', open: open ? '' : null });
    const s = el('summary', { text: title });
    const b = el('div', { class: 'section-body' }, bodyNode);
    d.append(s, b);
    return { details: d, summary: s, body: b, baseTitle: title };
  }

  function makeSortableTable(columns, renderRow, initialSort) {
    let sortKey = initialSort ? initialSort.key : null;
    let sortDir = initialSort ? initialSort.dir : 1;
    const table = el('table');
    const thead = el('thead');
    const tr = el('tr');
    const thMap = new Map();
    for (const col of columns) {
      const th = el('th');
      if (col.sortBy) {
        const btn = el('button', { type: 'button', text: col.label, onclick: () => {
          if (sortKey === col.key) sortDir = -sortDir;
          else { sortKey = col.key; sortDir = col.defaultDir || 1; }
          updateSort();
        }});
        th.append(btn);
        thMap.set(col.key, { th, col });
      } else {
        th.textContent = col.label;
      }
      tr.append(th);
    }
    thead.append(tr);
    const tbody = el('tbody');
    table.append(thead, tbody);

    let currentRows = [];
    function updateSort() {
      for (const [k, { th }] of thMap) {
        if (k === sortKey) th.setAttribute('aria-sort', sortDir === 1 ? 'ascending' : 'descending');
        else th.removeAttribute('aria-sort');
      }
      let ordered = currentRows.slice();
      if (sortKey && thMap.has(sortKey)) {
        const fn = thMap.get(sortKey).col.sortBy;
        ordered.sort((a, b) => {
          const va = fn(a), vb = fn(b);
          if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * sortDir;
          return collator.compare(String(va ?? ''), String(vb ?? '')) * sortDir;
        });
      }
      tbody.replaceChildren(...ordered.map(renderRow));
    }

    return {
      table,
      setRows(rows) {
        currentRows = rows;
        updateSort();
      }
    };
  }

  function readHash() {
    const out = {};
    if (location.hash && location.hash.includes('=')) {
      for (const [k, v] of new URLSearchParams(location.hash.slice(1))) out[k] = v;
    }
    return out;
  }

  function writeHash(state) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(state)) {
      if (v) p.set(k, v);
    }
    const enc = p.toString();
    if (enc || location.hash.includes('=')) {
      history.replaceState(null, '', enc ? '#' + enc : location.pathname + location.search);
    }
  }

  function buildToolbar(defs, initialState, onChange, onExpandAll, onCollapseAll) {
    const wrap = el('div', { class: 'tools' });
    const primaryFields = el('div', { class: 'fields' });
    const secondaryFields = el('div', { class: 'fields' });
    const more = el('details', { class: 'more' }, el('summary', { text: 'More filters' }), secondaryFields);

    const searchInput = el('input', { type: 'search', placeholder: 'Search package, CVE/GHSA, project, component, summary…', value: initialState.q || '' });
    primaryFields.append(el('label', null, 'Search', searchInput));

    const selects = new Map();
    let hasSecondary = false;
    for (const def of defs) {
      if (!def.options || def.options.length < 2) continue;
      const sel = el('select');
      sel.append(el('option', { value: '', text: 'All' }));
      for (const opt of def.options) {
        sel.append(el('option', { value: opt, text: opt }));
      }
      if (initialState[def.key] && def.options.includes(initialState[def.key])) {
        sel.value = initialState[def.key];
      }
      sel.addEventListener('change', () => onChange());
      selects.set(def.key, sel);
      const lbl = el('label', null, def.label, sel);
      if (def.primary) primaryFields.append(lbl);
      else { secondaryFields.append(lbl); hasSecondary = true; }
    }
    more.hidden = !hasSecondary;

    const resetBtn = el('button', { type: 'button', text: 'Clear filters', onclick: () => {
      searchInput.value = '';
      for (const sel of selects.values()) sel.value = '';
      onChange();
      searchInput.focus();
    }});
    const expBtn = el('button', { type: 'button', text: 'Expand all', onclick: onExpandAll });
    const colBtn = el('button', { type: 'button', text: 'Collapse all', onclick: onCollapseAll });
    const statusLine = el('p', { class: 'status-line', role: 'status' });
    searchInput.addEventListener('input', () => onChange());

    wrap.append(primaryFields, more, el('div', { class: 'actions' }, resetBtn, expBtn, colBtn), statusLine);

    return {
      node: wrap,
      statusLine,
      more,
      getState() {
        const s = { q: searchInput.value.trim() };
        for (const [k, sel] of selects) if (sel.value) s[k] = sel.value;
        return s;
      },
      setSingle(key, val) {
        searchInput.value = '';
        for (const [k, sel] of selects) sel.value = (k === key && val) ? val : '';
        onChange();
      },
      hasSelectOption(key, val) {
        const sel = selects.get(key);
        return sel ? Array.from(sel.options).some(o => o.value === val) : false;
      }
    };
  }

  function uniqueSorted(values) {
    return Array.from(new Set(values.filter(v => v !== null && v !== undefined && v !== ''))).sort(collator.compare);
  }

  function attachPrintExpand() {
    let closed = [];
    window.addEventListener('beforeprint', () => {
      closed = Array.from(document.querySelectorAll('details:not(.more)')).filter(d => !d.open);
      closed.forEach(d => { d.open = true; });
    });
    window.addEventListener('afterprint', () => {
      closed.forEach(d => { d.open = false; });
      closed = [];
    });
  }

  // ===== 1. TECHNICAL & VULNERABILITIES =====
  function renderTechnical() {
    const t = data.technical;
    const ps = t.planSummary;
    const items = t.items || [];
    const kpiStrip = el('div', { class: 'kpis' });
    const kpiDefs = [
      { label: 'Critical', val: ps.criticalPackages + ' pkg' + (ps.criticalPackages === 1 ? '' : 's'), cls: 'kpi-crit', fk: 'severity', fv: 'Critical' },
      { label: 'High', val: ps.highPackages + ' pkg' + (ps.highPackages === 1 ? '' : 's'), cls: 'kpi-high', fk: 'severity', fv: 'High' },
      { label: 'CISA KEV', val: ps.kevPackages + ' pkg' + (ps.kevPackages === 1 ? '' : 's'), cls: 'kpi-kev', fk: 'kev', fv: 'Listed' },
      { label: 'Quick Wins', val: ps.quickWins + ' pkg' + (ps.quickWins === 1 ? '' : 's'), cls: 'kpi-win', fk: 'upgrade', fv: 'Quick win' },
      { label: 'Major Upgrades', val: ps.majorUpgrades + ' pkg' + (ps.majorUpgrades === 1 ? '' : 's'), cls: 'kpi-maj', fk: 'upgrade', fv: 'Major upgrade' },
      { label: 'No Fix', val: ps.noFix + ' pkg' + (ps.noFix === 1 ? '' : 's'), cls: 'kpi-nofx', fk: 'upgrade', fv: 'No fix' },
      { label: 'Overdue SLA', val: ps.overdueSlaPackages + ' pkg' + (ps.overdueSlaPackages === 1 ? '' : 's'), cls: 'kpi-warn', fk: 'sla', fv: 'Breached' },
      { label: 'Health Grade', val: data.meta.healthLabel, cls: '', fk: null, fv: null }
    ];
    const kpiCards = [];
    for (const k of kpiDefs) {
      const card = el('div', { class: 'kpi ' + k.cls + (k.fk ? ' clickable' : ''), tabindex: k.fk ? '0' : null, role: k.fk ? 'button' : null },
        el('div', { class: 'label', text: k.label }),
        el('div', { class: 'val', text: k.val })
      );
      if (k.fk) kpiCards.push({ card, fk: k.fk, fv: k.fv });
      kpiStrip.append(card);
    }
    root.append(kpiStrip, el('p', { class: 'grade-note', text: data.meta.gradeNote }));

    // Collect facet options
    const allProjs = uniqueSorted(items.flatMap(i => i.projs.map(idx => projects[idx])));
    const allComps = uniqueSorted(items.flatMap(i => i.locs.map(l => components[l.c])));
    const allClasses = uniqueSorted(items.flatMap(i => i.locs.map(l => l.cls)));
    const allSevs = ['Critical', 'High', 'Medium', 'Low', 'Unknown'].filter(s => items.some(i => i.sev === s || i.advs.some(a => a.sev === s)));
    const allKev = uniqueSorted(items.map(i => i.kev ? 'Listed' : 'Not flagged'));
    const allUp = uniqueSorted(items.map(i => i.upLabel));
    const allEco = uniqueSorted(items.map(i => i.eco));
    const allReach = uniqueSorted(items.map(i => i.reach));
    const allStatus = uniqueSorted(items.flatMap(i => i.advs.map(a => a.st)));
    const allSla = uniqueSorted(items.map(i => i.sla || 'None'));
    const allRel = uniqueSorted(items.map(i => i.direct ? 'Direct' : 'Transitive'));

    const initial = readHash();
    const toolbar = buildToolbar([
      { key: 'project', label: 'Project', options: allProjs, primary: true },
      { key: 'component', label: 'Component', options: allComps, primary: true },
      { key: 'classification', label: 'Scope', options: allClasses, primary: true },
      { key: 'severity', label: 'Severity', options: allSevs, primary: true },
      { key: 'kev', label: 'CISA KEV', options: allKev, primary: true },
      { key: 'upgrade', label: 'Upgrade', options: allUp, primary: true },
      { key: 'ecosystem', label: 'Ecosystem', options: allEco, primary: false },
      { key: 'reachability', label: 'Reachability', options: allReach, primary: false },
      { key: 'status', label: 'Status', options: allStatus, primary: false },
      { key: 'sla', label: 'SLA', options: allSla, primary: false },
      { key: 'relationship', label: 'Relationship', options: allRel, primary: false }
    ], initial, applyFilters, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = true; });
    }, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = false; });
    });

    for (const kc of kpiCards) {
      const trigger = () => {
        if (!toolbar.hasSelectOption(kc.fk, kc.fv)) return;
        const st = toolbar.getState();
        if (st[kc.fk] === kc.fv && Object.keys(st).filter(k => st[k]).length === 1) toolbar.setSingle(null, null);
        else toolbar.setSingle(kc.fk, kc.fv);
      };
      kc.card.addEventListener('click', trigger);
      kc.card.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); trigger(); } });
    }

    root.append(toolbar.node);

    // Queue table
    const queueTable = makeSortableTable([
      { key: 'rank', label: '#', sortBy: i => i.rank },
      { key: 'pri', label: 'Priority', sortBy: i => priRank[i.pri] * 10 - (sevRank[i.sev] || 0) },
      { key: 'pkg', label: 'Package', sortBy: i => i.pkg },
      { key: 'ver', label: 'Version', sortBy: i => i.ver },
      { key: 'fix', label: 'Target Fix', sortBy: i => i.fix || 'zzz' },
      { key: 'up', label: 'Upgrade', sortBy: i => i.upLabel },
      { key: 'proj', label: 'Projects / Components', sortBy: i => i.projs.length, defaultDir: -1 },
      { key: 'sla', label: 'SLA', sortBy: i => i.sla || 'zzz' }
    ], item => {
      const priCell = el('td', null,
        badge(item.pri + ' · ' + item.sev.toUpperCase() + (item.cvss != null ? ' ' + Number(item.cvss).toFixed(1) : ''), 'b-' + item.sev),
        item.kev ? badge('KEV', 'b-kev') : null,
        item.reach === 'reachable' ? badge('Reachable', 'b-err') : null
      );
      const jump = el('a', { href: '#pkg-' + item.rank, text: item.pkg, onclick: () => {
        const card = document.getElementById('pkg-' + item.rank);
        if (card) card.open = true;
      }});
      const pkgCell = el('td', null,
        el('strong', null, jump),
        ' ',
        el('span', { style: 'color:#64748b;font-size:11.5px', text: item.eco + ' · ' + (item.direct ? 'direct' : 'transitive') })
      );
      const fixCell = el('td', null, item.fix ? el('code', { text: '>= ' + item.fix }) : el('span', { style: 'color:#991b1b;font-weight:600', text: 'No fix' }));
      const compCount = item.locs.filter(l => components[l.c] !== '(unattributed)').length;
      const scopeText = item.projs.length + ' proj' + (item.projs.length === 1 ? '' : 's') + (compCount > 0 ? ' · ' + compCount + ' comp' + (compCount === 1 ? '' : 's') : '');
      const slaBadge = item.sla === 'Breached' ? badge('Breached', 'b-err')
        : item.sla === 'AtRisk' ? badge('At Risk', 'b-warn')
        : item.sla === 'OnTrack' ? badge('On Track', 'b-ok')
        : el('span', { style: 'color:#94a3b8', text: '—' });

      return el('tr', null,
        el('td', { text: item.rank }),
        priCell,
        pkgCell,
        el('td', null, el('code', { text: item.ver })),
        fixCell,
        el('td', { text: item.upLabel }),
        el('td', { text: scopeText }),
        el('td', null, slaBadge)
      );
    }, { key: 'rank', dir: 1 });

    const queueEmpty = el('div', { class: 'empty', text: 'No matching packages.' });
    const queueSec = section('Remediation Queue (highest risk first) · ' + items.length + ' packages', true, el('div', null, queueTable.table, queueEmpty));
    root.append(queueSec.details);

    // Remediation detail cards
    const cardsHost = el('div');
    const detailsSec = section('Remediation Details (' + items.length + ')', true, cardsHost);
    root.append(detailsSec.details);

    function renderCard(item) {
      const card = el('details', { class: 'card', id: 'pkg-' + item.rank });
      const sum = el('summary');
      sum.append(
        badge('#' + item.rank, 'b-rank'),
        badge(item.pri + ' · ' + item.sev.toUpperCase() + (item.cvss != null ? ' ' + Number(item.cvss).toFixed(1) : ''), 'b-' + item.sev),
        item.kev ? badge('CISA KEV', 'b-kev') : null,
        item.epss != null ? badge('EPSS ' + Math.round(item.epss * 100) + '%', 'b-muted') : null,
        item.reach && item.reach !== 'unknown' ? badge(item.reach, item.reach === 'reachable' ? 'b-err' : 'b-ok') : null,
        badge(item.upLabel, item.upType === 'QuickWin' ? 'b-ok' : item.upType === 'MajorUpgrade' ? 'b-warn' : item.upType === 'NoFix' ? 'b-purp' : 'b-info'),
        item.sla === 'Breached' ? badge('SLA Breached' + (item.slaDue ? ' (' + item.slaDue + ')' : ''), 'b-err')
          : item.sla === 'AtRisk' ? badge('SLA At Risk' + (item.slaDue ? ' (' + item.slaDue + ')' : ''), 'b-warn') : null
      );
      if (item.health && item.health.length) {
        item.health.forEach(h => sum.append(badge(h, 'b-warn')));
      }
      const titleLine = el('div', { class: 'card-title' },
        el('strong', { text: item.pkg }),
        ' ',
        el('span', { style: 'color:#64748b;font-size:12px', text: '(' + item.eco + ' · ' + (item.direct ? 'direct' : 'transitive') + ' · ' + item.scope + (item.lic ? ' · ' + item.lic : '') + ')' }),
        ' ',
        el('code', { text: item.ver }),
        ' → ',
        item.fix
          ? el('code', { style: 'background:#dcfce7;color:#166534;font-weight:700', text: '>= ' + item.fix })
          : el('span', { style: 'color:#991b1b;font-weight:600', text: 'No published fix' })
      );
      sum.append(titleLine);
      card.append(sum);

      const body = el('div', { class: 'card-body' });
      const sevParts = [];
      if (item.counts.c) sevParts.push(item.counts.c + ' critical');
      if (item.counts.h) sevParts.push(item.counts.h + ' high');
      if (item.counts.m) sevParts.push(item.counts.m + ' medium');
      if (item.counts.l) sevParts.push(item.counts.l + ' low');
      if (item.counts.u) sevParts.push(item.counts.u + ' unknown');

      body.append(el('div', { class: 'kv-row' },
        el('strong', { text: 'Impact: ' }),
        item.advCount + ' advisory' + (item.advCount === 1 ? '' : 's') + (sevParts.length ? ' (' + sevParts.join(', ') + ')' : ''),
        '  |  ',
        el('strong', { text: 'Projects: ' }),
        item.projs.map(idx => projects[idx]).join(', ')
      ));

      if (item.paths && item.paths.length > 0) {
        const ul = el('ul', { class: 'path-list' });
        item.paths.forEach(p => ul.append(el('li', null, el('code', { text: p.join(' -> ') }))));
        body.append(el('div', { class: 'kv-row' }, el('strong', { text: 'Introduced By:' }), ul));
      }

      if (item.guidance) {
        body.append(el('div', { class: 'kv-row' }, el('strong', { text: 'Action: ' }), item.guidance));
      }

      if (item.cmds && item.cmds.length > 0) {
        body.append(el('pre', { text: item.cmds.join('\n') }));
      }

      // Nested advisories & locations
      const advDetails = el('details', { class: 'sub' });
      advDetails.append(el('summary', { text: 'Advisories & Locations (' + item.advs.length + ' finding' + (item.advs.length === 1 ? '' : 's') + ')' }));
      for (const a of item.advs) {
        const row = el('div', { class: 'adv-item' });
        const head = el('div', null,
          badge(a.sev, 'b-' + a.sev),
          a.cvss != null ? badge('CVSS ' + Number(a.cvss).toFixed(1), 'b-muted') : null,
          a.kev ? badge('KEV', 'b-kev') : null,
          a.epss != null ? badge('EPSS ' + Math.round(a.epss * 100) + '%', 'b-muted') : null,
          el('strong', { text: a.id }),
          a.al && a.al.length ? el('span', { style: 'color:#64748b;font-size:11.5px', text: ' / ' + a.al.join(' / ') }) : null,
          ' ',
          badge(a.vex ? a.vex + ' (' + a.st + ')' : a.st, a.st === 'Open' ? 'b-err' : a.st === 'Suppressed' ? 'b-warn' : 'b-ok'),
          a.wi ? badge('Work Item: ' + a.wi, 'b-info') : null
        );
        if (a.links && a.links.length) {
          const lwrap = el('span', { class: 'adv-links' });
          a.links.forEach(l => lwrap.append(safeExtLink(l.url, l.source + ': ' + l.label, 'adv-link')));
          head.append(lwrap);
        }
        row.append(head);
        if (a.sum) row.append(el('div', { style: 'margin-top:4px;color:#334155', text: a.sum }));
        if (a.vexJust) row.append(el('div', { style: 'margin-top:3px;font-size:12px;color:#92400e', text: 'VEX justification: ' + a.vexJust + (a.vexExp ? ' (expires ' + a.vexExp + ')' : '') }));
        if (a.rEv && a.rEv.length) row.append(el('div', { style: 'margin-top:3px;font-size:12px;color:#475569', text: 'Reachability evidence: ' + a.rEv.join(' ; ') }));
        if (a.locs && a.locs.length) {
          const ul = el('ul', { class: 'path-list' });
          a.locs.forEach(l => {
            const compLabel = components[l.c];
            ul.append(el('li', { text: projects[l.p] + ' · ' + compLabel + ' · ' + (l.dir ? 'direct' : 'transitive') + ' · ' + l.cls }));
          });
          row.append(ul);
        }
        advDetails.append(row);
      }
      body.append(advDetails);
      card.append(body);
      return card;
    }

    function applyFilters() {
      const st = toolbar.getState();
      writeHash(st);
      const q = (st.q || '').toLowerCase();
      const activeKeys = Object.keys(st).filter(k => k !== 'q' && st[k]);
      const filtering = Boolean(q || activeKeys.length);

      const matched = items.filter(item => {
        if (st.project && !item.projs.some(idx => projects[idx] === st.project)) return false;
        if (st.component && !item.locs.some(l => components[l.c] === st.component)) return false;
        if (st.classification && !item.locs.some(l => l.cls === st.classification)) return false;
        if (st.severity && item.sev !== st.severity && !item.advs.some(a => a.sev === st.severity)) return false;
        if (st.kev && (item.kev ? 'Listed' : 'Not flagged') !== st.kev) return false;
        if (st.upgrade && item.upLabel !== st.upgrade) return false;
        if (st.ecosystem && item.eco !== st.ecosystem) return false;
        if (st.reachability && item.reach !== st.reachability) return false;
        if (st.status && !item.advs.some(a => a.st === st.status)) return false;
        if (st.sla && (item.sla || 'None') !== st.sla) return false;
        if (st.relationship && (item.direct ? 'Direct' : 'Transitive') !== st.relationship) return false;
        if (q) {
          const hay = [
            item.pkg, item.ver, item.eco, item.fix || '', item.lic || '',
            ...item.projs.map(idx => projects[idx]),
            ...item.locs.map(l => components[l.c]),
            ...item.advs.flatMap(a => [a.id, ...(a.al || []), a.sum || '', a.wi || ''])
          ].join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      queueTable.setRows(matched);
      queueTable.table.hidden = matched.length === 0;
      queueEmpty.hidden = matched.length > 0;
      cardsHost.replaceChildren(...(matched.length ? matched.map(renderCard) : [el('div', { class: 'empty', text: 'No packages match the active filters.' })]));

      queueSec.summary.textContent = filtering
        ? queueSec.baseTitle + ' · showing ' + matched.length + ' of ' + items.length
        : queueSec.baseTitle;
      detailsSec.summary.textContent = filtering
        ? 'Remediation Details · showing ' + matched.length + ' of ' + items.length
        : 'Remediation Details (' + items.length + ')';

      const parts = [];
      if (st.q) parts.push('Search = ' + st.q);
      for (const k of activeKeys) parts.push(k + ' = ' + st[k]);
      toolbar.statusLine.textContent = (matched.length ? '' : 'No matches. ') + 'Showing ' + matched.length + ' of ' + items.length + ' packages' + (parts.length ? ' · ' + parts.join(' · ') : '');
      toolbar.node.classList.toggle('idle', !filtering);
      for (const kc of kpiCards) {
        const on = !st.q && activeKeys.length === 1 && activeKeys[0] === kc.fk && st[kc.fk] === kc.fv;
        kc.card.classList.toggle('active', on);
      }
    }

    // Secondary sections
    if (t.licenseStats && t.licenseStats.total > 0) {
      const ls = t.licenseStats;
      const body = el('div');
      body.append(el('div', { class: 'kv-row', text: 'Total: ' + ls.total + ' · Approved: ' + ls.approved + ' · Review Required: ' + ls.review + ' · Denied: ' + ls.denied + ' · Unclassified: ' + ls.unclassified }));
      if (ls.issues && ls.issues.length) {
        const tbl = el('table', null,
          el('thead', null, el('tr', null, el('th', { text: 'Project' }), el('th', { text: 'Package' }), el('th', { text: 'License' }), el('th', { text: 'Policy' }), el('th', { text: 'Obligations' }))),
          el('tbody', null, ls.issues.map(l => el('tr', null,
            el('td', { text: projects[l.p] }),
            el('td', null, el('code', { text: l.eco + ':' + l.pkg + '@' + l.ver })),
            el('td', null, el('code', { text: l.lic }), l.links && l.links.length ? [' ', ...l.links.map(lk => safeExtLink(lk.url, 'SPDX', 'adv-link'))] : null),
            el('td', null, badge(l.pol, l.pol === 'Denied' ? 'b-err' : 'b-warn')),
            el('td', { text: (l.ob && l.ob.length) ? l.ob.join(', ') : '—' })
          )))
        );
        body.append(tbl);
      }
      root.append(section('License Summary (' + ls.total + ' packages)', false, body).details);
    }

    if (t.health && t.health.length > 0) {
      const tbl = el('table', null,
        el('thead', null, el('tr', null, el('th', { text: 'Project' }), el('th', { text: 'Package' }), el('th', { text: 'Signals' }), el('th', { text: 'Details' }))),
        el('tbody', null, t.health.map(h => el('tr', null,
          el('td', { text: projects[h.p] }),
          el('td', null, el('code', { text: h.eco + ':' + h.pkg + '@' + h.ver })),
          el('td', null, h.sigs.map(s => badge(s, s === 'Typosquat' ? 'b-err' : 'b-warn'))),
          el('td', { text: [h.msg, h.alt ? 'Alternative: ' + h.alt : null, h.typo ? 'Similar to: ' + h.typo : null, h.lastRel ? 'Last release: ' + h.lastRel : null].filter(Boolean).join(' · ') || '—' })
        )))
      );
      root.append(section('Package Health Signals (' + t.health.length + ')', false, tbl).details);
    }

    if (t.suppressions && t.suppressions.length > 0) {
      root.append(renderSuppressionsSection(t.suppressions));
    }

    root.append(renderProvenanceFooter());
    applyFilters();
  }

  // ===== 2. EXECUTIVE SUMMARY =====
  function renderExecutive() {
    const ex = data.executive;
    const s = data.meta.summary;
    const kpiStrip = el('div', { class: 'kpis' },
      el('div', { class: 'kpi' }, el('div', { class: 'label', text: 'Health Grade' }), el('div', { class: 'val', text: data.meta.healthLabel })),
      el('div', { class: 'kpi' }, el('div', { class: 'label', text: 'Projects' }), el('div', { class: 'val', text: s.activeProjects })),
      el('div', { class: 'kpi' }, el('div', { class: 'label', text: 'Open Findings' }), el('div', { class: 'val', text: s.openFindings })),
      el('div', { class: 'kpi kpi-crit' }, el('div', { class: 'label', text: 'Critical' }), el('div', { class: 'val', text: s.criticalCount })),
      el('div', { class: 'kpi kpi-high' }, el('div', { class: 'label', text: 'High' }), el('div', { class: 'val', text: s.highCount })),
      el('div', { class: 'kpi kpi-kev' }, el('div', { class: 'label', text: 'CISA KEV' }), el('div', { class: 'val', text: s.kevCount })),
      el('div', { class: 'kpi kpi-warn' }, el('div', { class: 'label', text: 'Overdue SLA' }), el('div', { class: 'val', text: s.overdueSlaCount })),
      el('div', { class: 'kpi kpi-win' }, el('div', { class: 'label', text: 'MTTR' }), el('div', { class: 'val', text: s.overallMttrHours != null ? Math.round(s.overallMttrHours) + 'h' : '—' }))
    );
    root.append(kpiStrip, el('p', { class: 'grade-note', text: data.meta.gradeNote }));

    const risks = ex.topRisks || [];
    const wins = ex.quickWins || [];
    const groups = ex.byGroup || [];
    const stale = ex.staleProjects || [];

    const initial = readHash();
    const toolbar = buildToolbar([
      { key: 'severity', label: 'Severity', options: uniqueSorted(risks.map(r => r.sev)), primary: true },
      { key: 'kev', label: 'CISA KEV', options: uniqueSorted(risks.map(r => r.kev ? 'Listed' : 'Not flagged')), primary: true },
      { key: 'group', label: 'Product Group', options: uniqueSorted(groups.map(g => g.name)), primary: true },
      { key: 'tier', label: 'Tier', options: uniqueSorted(stale.map(p => p.criticalityTier)), primary: true },
      { key: 'team', label: 'Owner Team', options: uniqueSorted(stale.map(p => p.owner)), primary: false }
    ], initial, applyFilters, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = true; });
    }, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = false; });
    });
    root.append(toolbar.node);

    // Trend inline SVG chart + table
    if (ex.trend && ex.trend.length > 0) {
      const svgWrap = el('div', { class: 'svg-wrap' });
      const w = 720, h = 150, pad = 26;
      const maxVal = Math.max(1, ...ex.trend.map(p => p.openTotal));
      const pts = ex.trend.map((p, i) => {
        const x = ex.trend.length === 1 ? w / 2 : pad + (i / (ex.trend.length - 1)) * (w - pad * 2);
        const y = h - pad - (p.openTotal / maxVal) * (h - pad * 2);
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      const svgNS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(svgNS, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
      svg.setAttribute('width', '100%');
      svg.setAttribute('height', '150');
      const poly = document.createElementNS(svgNS, 'polyline');
      poly.setAttribute('fill', 'none');
      poly.setAttribute('stroke', '#1d4ed8');
      poly.setAttribute('stroke-width', '2.5');
      poly.setAttribute('points', pts);
      svg.append(poly);
      svgWrap.append(svg);

      const tbl = el('table', null,
        el('thead', null, el('tr', null, el('th', { text: 'Date' }), el('th', { text: 'Open Total' }), el('th', { text: 'New' }), el('th', { text: 'Resolved' }))),
        el('tbody', null, ex.trend.map(p => el('tr', null,
          el('td', { text: p.date }), el('td', { text: p.openTotal }), el('td', { text: p.newFindings }), el('td', { text: p.resolvedFindings })
        )))
      );
      root.append(section('Open Findings Trend (' + ex.windowDays + 'd · ' + ex.trend.length + ' points)', true, el('div', null, svgWrap, el('details', { class: 'sub' }, el('summary', { text: 'View trend table' }), tbl))).details);
    }

    // Blast-Radius Hotspots (expandable cards)
    const risksHost = el('div');
    const risksSec = section('Blast-Radius Risks (' + risks.length + ')', true, risksHost);
    root.append(risksSec.details);

    // Quick-Win Upgrades
    const winsTable = makeSortableTable([
      { key: 'pkg', label: 'Package', sortBy: q => q.packageName },
      { key: 'ver', label: 'Target Version', sortBy: q => q.recommendedVersion },
      { key: 'proj', label: 'Projects', sortBy: q => q.affectedProjectsCount, defaultDir: -1 },
      { key: 'res', label: 'Findings Resolved', sortBy: q => q.totalFindingsResolved, defaultDir: -1 },
      { key: 'crit', label: 'Critical', sortBy: q => q.criticalResolved, defaultDir: -1 },
      { key: 'kev', label: 'KEV', sortBy: q => q.kevResolved, defaultDir: -1 }
    ], q => el('tr', null,
      el('td', null, el('code', { text: q.ecosystem + ':' + q.packageName })),
      el('td', null, el('code', { text: q.recommendedVersion })),
      el('td', { text: q.affectedProjectsCount }),
      el('td', { text: q.totalFindingsResolved }),
      el('td', { text: q.criticalResolved }),
      el('td', { text: q.kevResolved })
    ), { key: 'res', dir: -1 });
    const winsSec = section('Quick-Win Upgrades (' + wins.length + ')', true, winsTable.table);
    if (wins.length > 0) root.append(winsSec.details);

    // Posture by Group
    const groupTable = makeSortableTable([
      { key: 'name', label: 'Group', sortBy: g => g.name },
      { key: 'proj', label: 'Projects', sortBy: g => g.projectCount, defaultDir: -1 },
      { key: 'health', label: 'Health', sortBy: g => g.healthScore ?? -1 },
      { key: 'crit', label: 'Critical', sortBy: g => g.openCritical, defaultDir: -1 },
      { key: 'high', label: 'High', sortBy: g => g.openHigh, defaultDir: -1 },
      { key: 'sla', label: 'Overdue SLA', sortBy: g => g.overdueSlaCount, defaultDir: -1 }
    ], g => el('tr', null,
      el('td', { text: g.name }),
      el('td', { text: g.projectCount }),
      el('td', { text: g.healthLabel }),
      el('td', { text: g.openCritical }),
      el('td', { text: g.openHigh }),
      el('td', { text: g.overdueSlaCount })
    ), { key: 'crit', dir: -1 });
    const groupSec = section('Posture by Product Group (' + groups.length + ')', true, groupTable.table);
    if (groups.length > 0) root.append(groupSec.details);

    // Stale Projects
    const staleTable = makeSortableTable([
      { key: 'name', label: 'Project', sortBy: p => p.name },
      { key: 'tier', label: 'Tier', sortBy: p => p.criticalityTier },
      { key: 'owner', label: 'Owner', sortBy: p => p.owner },
      { key: 'last', label: 'Last Scan', sortBy: p => p.daysSinceLastScan ?? 99999, defaultDir: -1 }
    ], p => el('tr', null,
      el('td', null, p.name + ' ', el('code', { text: p.slug })),
      el('td', { text: p.criticalityTier }),
      el('td', { text: p.owner }),
      el('td', { text: p.lastScan + (p.daysSinceLastScan != null ? ' (' + p.daysSinceLastScan + 'd ago)' : '') })
    ), { key: 'last', dir: -1 });
    const staleSec = section('Projects Without a Recent Scan (' + stale.length + ')', false, staleTable.table);
    if (stale.length > 0) root.append(staleSec.details);

    function applyFilters() {
      const st = toolbar.getState();
      writeHash(st);
      const q = (st.q || '').toLowerCase();

      const fRisks = risks.filter(r => {
        if (st.severity && r.sev !== st.severity) return false;
        if (st.kev && (r.kev ? 'Listed' : 'Not flagged') !== st.kev) return false;
        if (q && ![r.id, ...(r.al || []), r.sum || '', ...(r.pkgs || []), ...(r.projs || [])].join(' ').toLowerCase().includes(q)) return false;
        return true;
      });
      const fWins = wins.filter(w => !q || (w.ecosystem + ':' + w.packageName + ' ' + w.recommendedVersion).toLowerCase().includes(q));
      const fGroups = groups.filter(g => (!st.group || g.name === st.group) && (!q || g.name.toLowerCase().includes(q)));
      const fStale = stale.filter(p => (!st.tier || p.criticalityTier === st.tier) && (!st.team || p.owner === st.team) && (!q || (p.name + ' ' + p.slug + ' ' + p.owner).toLowerCase().includes(q)));

      risksHost.replaceChildren(...(fRisks.length ? fRisks.map(r => {
        const card = el('details', { class: 'card' });
        const sum = el('summary', null,
          badge(r.sev, 'b-' + r.sev),
          r.cvss != null ? badge('CVSS ' + Number(r.cvss).toFixed(1), 'b-muted') : null,
          r.kev ? badge('CISA KEV', 'b-kev') : null,
          r.epss != null ? badge('EPSS ' + Math.round(r.epss * 100) + '%', 'b-muted') : null,
          el('strong', { text: r.id }),
          ' · ',
          el('span', { style: 'color:#475569;font-size:12.5px', text: r.projCount + ' project(s) · ' + r.open + ' open finding(s)' })
        );
        const body = el('div', { class: 'card-body' });
        if (r.links && r.links.length) {
          const lw = el('div', { class: 'kv-row' }, el('strong', { text: 'References: ' }));
          r.links.forEach(l => lw.append(safeExtLink(l.url, l.source + ': ' + l.label, 'adv-link'), ' '));
          body.append(lw);
        }
        if (r.sum) body.append(el('div', { class: 'kv-row', text: r.sum }));
        body.append(el('div', { class: 'kv-row' }, el('strong', { text: 'Packages: ' }), (r.pkgs || []).join(', ')));
        if (r.projs && r.projs.length) body.append(el('div', { class: 'kv-row' }, el('strong', { text: 'Affected Projects: ' }), r.projs.join(', ')));
        card.append(sum, body);
        return card;
      }) : [el('div', { class: 'empty', text: 'No matching blast-radius risks.' })]));

      winsTable.setRows(fWins);
      groupTable.setRows(fGroups);
      staleTable.setRows(fStale);

      const filtering = Boolean(q || st.severity || st.kev || st.group || st.tier || st.team);
      toolbar.node.classList.toggle('idle', !filtering);
      toolbar.statusLine.textContent = 'Showing ' + fRisks.length + '/' + risks.length + ' hotspots · ' + fWins.length + '/' + wins.length + ' quick wins · ' + fGroups.length + '/' + groups.length + ' groups · ' + fStale.length + '/' + stale.length + ' stale projects';
    }

    root.append(renderProvenanceFooter());
    applyFilters();
  }

  // ===== 3. LICENSE & COMPLIANCE =====
  function renderLicense() {
    const lc = data.license;
    const items = lc.items || [];
    const kpiDefs = [
      { label: 'Packages', val: items.length, cls: '', fk: null, fv: null },
      { label: 'Denied', val: items.filter(i => i.pol === 'Denied').length, cls: 'kpi-crit', fk: 'policy', fv: 'Denied' },
      { label: 'Review Required', val: items.filter(i => i.pol === 'ReviewRequired').length, cls: 'kpi-warn', fk: 'policy', fv: 'ReviewRequired' },
      { label: 'Approved', val: items.filter(i => i.pol === 'Approved').length, cls: 'kpi-win', fk: 'policy', fv: 'Approved' },
      { label: 'Unclassified', val: items.filter(i => i.pol === 'Unclassified').length, cls: 'kpi-maj', fk: 'policy', fv: 'Unclassified' },
      { label: 'Unknown License', val: items.filter(i => i.lic === 'NOASSERTION' || i.lic === 'UNKNOWN').length, cls: 'kpi-nofx', fk: null, fv: null },
      { label: 'Suppressions / VEX', val: (lc.suppressions || []).length, cls: '', fk: null, fv: null }
    ];
    const kpiStrip = el('div', { class: 'kpis' });
    const kpiCards = [];
    for (const k of kpiDefs) {
      const card = el('div', { class: 'kpi ' + k.cls + (k.fk ? ' clickable' : ''), tabindex: k.fk ? '0' : null, role: k.fk ? 'button' : null },
        el('div', { class: 'label', text: k.label }),
        el('div', { class: 'val', text: k.val })
      );
      if (k.fk) kpiCards.push({ card, fk: k.fk, fv: k.fv });
      kpiStrip.append(card);
    }
    root.append(kpiStrip, el('p', { class: 'grade-note', text: data.meta.gradeNote }));

    const initial = readHash();
    const toolbar = buildToolbar([
      { key: 'project', label: 'Project', options: uniqueSorted(items.map(i => projects[i.p])), primary: true },
      { key: 'component', label: 'Component', options: uniqueSorted(items.flatMap(i => (i.comps || []).map(c => components[c]))), primary: true },
      { key: 'policy', label: 'Policy Decision', options: uniqueSorted(items.map(i => i.pol)), primary: true },
      { key: 'obligation', label: 'Obligation', options: uniqueSorted(items.flatMap(i => i.ob || [])), primary: true },
      { key: 'scope', label: 'Scope', options: uniqueSorted(items.map(i => i.scope)), primary: true },
      { key: 'ecosystem', label: 'Ecosystem', options: uniqueSorted(items.map(i => i.eco)), primary: false },
      { key: 'source', label: 'License Source', options: uniqueSorted(items.map(i => i.src)), primary: false },
      { key: 'curation', label: 'Curation', options: uniqueSorted(items.map(i => i.cur)), primary: false },
      { key: 'relationship', label: 'Relationship', options: uniqueSorted(items.map(i => i.rel)), primary: false }
    ], initial, applyFilters, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = true; });
    }, () => {
      document.querySelectorAll('details:not(.more)').forEach(d => { d.open = false; });
    });

    for (const kc of kpiCards) {
      const trigger = () => {
        if (!toolbar.hasSelectOption(kc.fk, kc.fv)) return;
        const st = toolbar.getState();
        if (st[kc.fk] === kc.fv && Object.keys(st).filter(k => st[k]).length === 1) toolbar.setSingle(null, null);
        else toolbar.setSingle(kc.fk, kc.fv);
      };
      kc.card.addEventListener('click', trigger);
      kc.card.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); trigger(); } });
    }
    root.append(toolbar.node);

    const licTable = makeSortableTable([
      { key: 'proj', label: 'Project', sortBy: i => projects[i.p] },
      { key: 'pkg', label: 'Package', sortBy: i => i.pkg },
      { key: 'lic', label: 'License', sortBy: i => i.lic },
      { key: 'pol', label: 'Policy', sortBy: i => i.pol },
      { key: 'ob', label: 'Obligations', sortBy: i => (i.ob || []).join(',') },
      { key: 'src', label: 'Source', sortBy: i => i.src },
      { key: 'scope', label: 'Scope', sortBy: i => i.scope }
    ], item => {
      const polCls = item.pol === 'Denied' ? 'b-err' : item.pol === 'ReviewRequired' ? 'b-warn' : item.pol === 'Approved' ? 'b-ok' : 'b-muted';
      const licCell = el('td', null, el('code', { text: item.lic }));
      if (item.links && item.links.length) {
        const lw = el('span', { class: 'adv-links' });
        item.links.forEach(l => lw.append(safeExtLink(l.url, l.label, 'adv-link')));
        licCell.append(lw);
      }
      const pkgCell = el('td', null, el('code', { text: item.eco + ':' + item.pkg + '@' + item.ver }), ' ', el('span', { style: 'color:#64748b;font-size:11px', text: item.rel }));
      if ((item.comps && item.comps.length) || item.cur !== 'None' || item.licTxt || item.notTxt) {
        const sub = el('details', { class: 'sub' }, el('summary', { text: 'Details' }));
        if (item.comps && item.comps.length) sub.append(el('div', { style: 'font-size:11.5px;color:#475569', text: 'Components: ' + item.comps.map(c => components[c]).join(', ') }));
        if (item.cur !== 'None') sub.append(el('div', { style: 'font-size:11.5px;color:#475569', text: 'Curation: ' + item.cur + (item.curRev ? ' · review by ' + item.curRev : '') + (item.curExp ? ' · expires ' + item.curExp : '') }));
        if (item.notTxt) sub.append(el('details', { class: 'sub' }, el('summary', { text: 'Upstream NOTICE' }), el('pre', { text: item.notTxt })));
        if (item.licTxt) sub.append(el('details', { class: 'sub' }, el('summary', { text: 'Upstream LICENSE' }), el('pre', { text: item.licTxt })));
        pkgCell.append(sub);
      }
      return el('tr', null,
        el('td', { text: projects[item.p] }),
        pkgCell,
        licCell,
        el('td', null, badge(item.pol, polCls)),
        el('td', { text: (item.ob && item.ob.length) ? item.ob.join(', ') : '—' }),
        el('td', { text: item.src }),
        el('td', { text: item.scope })
      );
    }, { key: 'pol', dir: 1 });

    const licEmpty = el('div', { class: 'empty', text: 'No license inventory items match the active filters.' });
    const licSec = section('License Inventory (' + items.length + ')', true, el('div', null, licTable.table, licEmpty));
    root.append(licSec.details);

    if (lc.suppressions && lc.suppressions.length > 0) {
      root.append(renderSuppressionsSection(lc.suppressions));
    }
    root.append(renderProvenanceFooter());

    function applyFilters() {
      const st = toolbar.getState();
      writeHash(st);
      const q = (st.q || '').toLowerCase();
      const activeKeys = Object.keys(st).filter(k => k !== 'q' && st[k]);
      const filtering = Boolean(q || activeKeys.length);

      const matched = items.filter(i => {
        if (st.project && projects[i.p] !== st.project) return false;
        if (st.component && !(i.comps || []).some(c => components[c] === st.component)) return false;
        if (st.policy && i.pol !== st.policy) return false;
        if (st.obligation && !(i.ob || []).includes(st.obligation)) return false;
        if (st.scope && i.scope !== st.scope) return false;
        if (st.ecosystem && i.eco !== st.ecosystem) return false;
        if (st.source && i.src !== st.source) return false;
        if (st.curation && i.cur !== st.curation) return false;
        if (st.relationship && i.rel !== st.relationship) return false;
        if (q) {
          const hay = [projects[i.p], i.eco, i.pkg, i.ver, i.lic, i.pol, i.src, ...(i.ob || []), ...(i.comps || []).map(c => components[c])].join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      licTable.setRows(matched);
      licTable.table.hidden = matched.length === 0;
      licEmpty.hidden = matched.length > 0;
      licSec.summary.textContent = filtering ? 'License Inventory · showing ' + matched.length + ' of ' + items.length : 'License Inventory (' + items.length + ')';
      toolbar.node.classList.toggle('idle', !filtering);
      toolbar.statusLine.textContent = (matched.length ? '' : 'No matches. ') + 'Showing ' + matched.length + ' of ' + items.length + ' packages';
      for (const kc of kpiCards) {
        const on = !st.q && activeKeys.length === 1 && activeKeys[0] === kc.fk && st[kc.fk] === kc.fv;
        kc.card.classList.toggle('active', on);
      }
    }

    applyFilters();
  }

  function renderSuppressionsSection(suppressions) {
    const tbl = el('table', null,
      el('thead', null, el('tr', null, el('th', { text: 'Scope' }), el('th', { text: 'Target' }), el('th', { text: 'VEX Kind' }), el('th', { text: 'Status' }), el('th', { text: 'Expires' }), el('th', { text: 'Justification' }))),
      el('tbody', null, suppressions.map(s => el('tr', null,
        el('td', { text: s.scope }),
        el('td', null, el('code', { text: s.tVal }), ' ', el('span', { style: 'color:#64748b;font-size:11px', text: s.tType })),
        el('td', null, el('code', { text: s.vex })),
        el('td', null, badge(s.st, s.st === 'Approved' ? 'b-ok' : s.st === 'Pending' ? 'b-warn' : 'b-muted')),
        el('td', { text: s.exp }),
        el('td', { text: s.just })
      )))
    );
    return section('Risk-Acceptance & VEX Register (' + suppressions.length + ')', false, tbl).details;
  }

  function renderProvenanceFooter() {
    const m = data.meta;
    const lines = [
      'Generated by Tromba Portal · ' + m.generatedAt + ' · Requested by ' + m.generatedBy,
      m.filterLine || 'Filters: none',
      data.nvdNotice || null
    ].filter(Boolean);
    const wrap = el('footer', { class: 'foot-note' });
    lines.forEach(l => wrap.append(el('div', { text: l })));
    return wrap;
  }

  attachPrintExpand();
  if (data.meta.reportType === 'technical') renderTechnical();
  else if (data.meta.reportType === 'executive') renderExecutive();
  else renderLicense();
})();
""";
}
