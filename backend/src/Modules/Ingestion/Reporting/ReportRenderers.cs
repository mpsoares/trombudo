using TrombaPortal.Infrastructure;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Packages;
using TrombaPortal.Infrastructure.Vex;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public sealed record RenderedReport(
    byte[] Bytes,
    string ContentType,
    string FileName,
    string Extension);

/// <summary>
/// Renders a single normalized <see cref="ReportModel"/> into HTML, PDF, JSON, CSV, SARIF, CycloneDX, SPDX 2.3 and 3.0.1, VEX, or NOTICE.txt.
/// </summary>
public static class ReportRenderers
{
    private static readonly JsonSerializerOptions PrettyJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    public static RenderedReport Render(ReportModel model, string format, TrombaPortal.Infrastructure.RegionalDefaults? locale = null)
    {
        var (contentType, ext) = ReportFormats.FileMetadata(format);
        var slugPart = (model.Sbom?.Project.Slug ?? model.Metadata.ProjectSlug) is { } slug && !string.IsNullOrWhiteSpace(slug)
            ? SanitizeSlug(slug)
            : "org";
        // Leaves room for the type, date and extension in the 200 characters that a stored file name can have.
        if (slugPart.Length > 120) slugPart = slugPart[..120];
        var dateStamp = model.Metadata.GeneratedAtUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var fileName = format == ReportFormats.Notice
            ? $"{slugPart}-NOTICE-{dateStamp}.txt"
            : $"tromba-{slugPart}-{model.Metadata.ReportType}-{dateStamp}.{ext}";

        var bytes = format switch
        {
            ReportFormats.Json => Encoding.UTF8.GetBytes(RenderJson(model)),
            ReportFormats.Csv => Encoding.UTF8.GetBytes(RenderCsv(model)),
            ReportFormats.Html => Encoding.UTF8.GetBytes(RenderHtml(model, locale)),
            ReportFormats.InteractiveHtml => Encoding.UTF8.GetBytes(InteractiveReportRenderer.Render(model, locale)),
            ReportFormats.Pdf => ReportPdfRenderer.Render(model, locale),
            ReportFormats.Sarif => Encoding.UTF8.GetBytes(RenderSarif(model)),
            ReportFormats.Notice => Encoding.UTF8.GetBytes(RenderNoticeTxt(model)),
            ReportFormats.CycloneDx => Encoding.UTF8.GetBytes(CycloneDxBuilder.Build(SingleProject(model), model.Metadata.GeneratedAtUtc)),
            ReportFormats.Spdx => Encoding.UTF8.GetBytes(RenderSpdx(model)),
            ReportFormats.Spdx3 => Encoding.UTF8.GetBytes(Spdx3Builder.Build(SingleProject(model), model.Metadata.GeneratedAtUtc)),
            ReportFormats.CycloneDxVex => Encoding.UTF8.GetBytes(Vex(model).ToCycloneDx()),
            ReportFormats.OpenVex => Encoding.UTF8.GetBytes(Vex(model).ToOpenVex()),
            _ => throw new InvalidOperationException($"Unsupported report format '{format}'.")
        };

        return new RenderedReport(bytes, contentType, fileName, ext);
    }

    public static string RenderJson(ReportModel model) => JsonSerializer.Serialize(model, PrettyJson);

    public static string RenderCsv(ReportModel model)
    {
        var sb = new StringBuilder();
        switch (model.Metadata.ReportType)
        {
            case ReportTypes.Executive:
                sb.AppendLine("section,identifier,severity_or_grade,is_kev,metric_a,metric_b,detail");
                sb.AppendLine(CsvRow("Summary", model.Metadata.ScopeLabel, model.Summary.HealthGrade ?? "No data",
                    model.Summary.KevCount > 0 ? "true" : "false",
                    model.Summary.HealthScore?.ToString(CultureInfo.InvariantCulture) ?? "",
                    model.Summary.OpenFindings.ToString(CultureInfo.InvariantCulture),
                    $"Projects={model.Summary.ActiveProjects};OverdueSLA={model.Summary.OverdueSlaCount}"));
                if (model.Executive is not null)
                {
                    foreach (var r in model.Executive.TopRisks)
                    {
                        sb.AppendLine(CsvRow("TopRisk", r.ExternalId, r.Severity, r.IsKev ? "true" : "false",
                            r.AffectedProjectsCount.ToString(CultureInfo.InvariantCulture),
                            r.OpenFindingCount.ToString(CultureInfo.InvariantCulture),
                            string.Join("; ", r.PackageNames)));
                    }
                    foreach (var q in model.Executive.QuickWins)
                    {
                        sb.AppendLine(CsvRow("QuickWin", $"{q.Ecosystem}:{q.PackageName}", q.RecommendedVersion,
                            q.KevResolved > 0 ? "true" : "false",
                            q.AffectedProjectsCount.ToString(CultureInfo.InvariantCulture),
                            q.TotalFindingsResolved.ToString(CultureInfo.InvariantCulture),
                            $"CriticalResolved={q.CriticalResolved}"));
                    }
                    foreach (var g in model.Executive.ByGroup)
                    {
                        sb.AppendLine(CsvRow("Group", g.Name, g.HealthGrade ?? "No data", "false",
                            g.HealthScore?.ToString(CultureInfo.InvariantCulture) ?? "",
                            g.ProjectCount.ToString(CultureInfo.InvariantCulture),
                            $"Critical={g.OpenCritical};High={g.OpenHigh};OverdueSLA={g.OverdueSlaCount}"));
                    }
                    foreach (var p in model.Executive.StaleProjects)
                    {
                        sb.AppendLine(CsvRow("StaleProject", p.Slug, p.CriticalityTier, "",
                            p.DaysSinceLastScan?.ToString(CultureInfo.InvariantCulture) ?? "", "",
                            $"Owner={p.OwnerTeam ?? "Unassigned"};LastScan={p.LastScanText}"));
                    }
                }
                break;

            case ReportTypes.Technical:
                sb.AppendLine("project_slug,ecosystem,package,version,external_id,type,severity,status,reachability,reachability_level,is_kev,epss_score,fixed_version,is_dev,is_test_project,is_excluded,dependency_scope,vex_kind,vex_justification,vex_expires_at,sla_status,sla_due_at,work_item_id,first_seen_at,work_item_provider,work_item_url");
                foreach (var f in model.TechnicalFindings)
                {
                    sb.AppendLine(CsvRow(
                        f.ProjectSlug, f.Ecosystem, f.PackageName, f.PackageVersion, f.ExternalId, f.Type,
                        f.Severity, f.Status, f.Reachability, f.ReachabilityLevel ?? "",
                        f.IsKev ? "true" : "false",
                        f.EpssScore?.ToString("0.####", CultureInfo.InvariantCulture) ?? "",
                        f.FixedVersion ?? "",
                        f.IsDev?.ToString().ToLowerInvariant() ?? "",
                        f.IsTestProject ? "true" : "false",
                        f.IsExcluded ? "true" : "false",
                        f.DependencyScope,
                        f.VexKind ?? "",
                        f.VexJustification ?? "",
                        f.VexExpiresAt?.ToString("O") ?? "",
                        f.SlaStatus ?? "",
                        f.SlaDueAt?.ToString("O") ?? "",
                        f.WorkItemId ?? "",
                        f.FirstSeenAt.ToString("O"),
                        f.WorkItemProvider ?? "",
                        f.WorkItemUrl ?? ""));
                }
                break;

            case ReportTypes.LicenseCompliance:
                sb.AppendLine("project_slug,ecosystem,package,version,license,license_source,policy_decision,obligations,curation_status,curation_review_by,curation_expires,is_transitive,dependency_scope");
                foreach (var l in model.LicenseInventory)
                {
                    sb.AppendLine(CsvRow(
                        l.ProjectSlug, l.Ecosystem, l.PackageName, l.PackageVersion, l.License,
                        l.LicenseSource ?? "", l.PolicyDecision, string.Join(";", l.Obligations),
                        l.CurationStatus ?? "",
                        l.CurationReviewBy?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "",
                        l.CurationExpires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "",
                        l.IsTransitive ? "true" : "false",
                        l.DependencyScope));
                }
                break;

            case ReportTypes.Sbom:
                sb.AppendLine("project_slug,ecosystem,name,version,purl,license,relationship,dependency_scope,is_dev,is_test_project,is_excluded,hashes");
                foreach (var c in model.SbomComponents)
                {
                    sb.AppendLine(CsvRow(
                        c.ProjectSlug, c.Ecosystem, c.Name, c.Version,
                        PackageUrl.Build(c.Ecosystem, c.Name, c.Version),
                        c.License ?? "NOASSERTION",
                        c.IsTransitive ? "transitive" : "direct",
                        c.DependencyScope,
                        c.IsDev?.ToString().ToLowerInvariant() ?? "",
                        c.IsTestProject ? "true" : "false",
                        c.IsExcluded ? "true" : "false",
                        string.Join(";", c.Hashes)));
                }
                break;
        }
        return sb.ToString();
    }

    /// <summary>The look of every HTML report.</summary>
    internal const string HtmlStyle = """
<style>
  :root { --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --bg:#f8fafc; --accent:#1e293b; }
  * { box-sizing:border-box; }
  body { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:var(--ink); margin:0; padding:24px; background:#fff; font-size:13px; line-height:1.45; }
  .header { background:var(--accent); color:#fff; padding:20px 24px; border-radius:8px; margin-bottom:18px; }
  .header svg { display:block; height:36px; width:auto; margin-bottom:12px; }
  .header h1 { margin:0 0 6px; font-size:20px; }
  .meta { font-size:12px; color:#cbd5e1; display:flex; flex-wrap:wrap; gap:14px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:10px; margin-bottom:20px; }
  .kpi { border:1px solid var(--border); background:var(--bg); border-radius:6px; padding:10px 12px; }
  .kpi .label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .kpi .val { font-size:18px; font-weight:700; margin-top:2px; }
  h2 { font-size:15px; margin:20px 0 8px; padding-bottom:4px; border-bottom:1px solid var(--border); }
  table { width:100%; border-collapse:collapse; margin-bottom:16px; font-size:12px; }
  th, td { border-bottom:1px solid var(--border); padding:6px 8px; text-align:left; vertical-align:top; }
  th { background:var(--bg); font-weight:600; color:var(--muted); font-size:11px; text-transform:uppercase; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; }
  .badge { display:inline-block; padding:1px 6px; border-radius:4px; font-size:11px; font-weight:600; border:1px solid var(--border); }
  .sev-Critical { background:#fee2e2; color:#991b1b; border-color:#fecaca; }
  .sev-High { background:#ffedd5; color:#9a3412; border-color:#fed7aa; }
  .sev-Medium { background:#fef3c7; color:#92400e; border-color:#fde68a; }
  .sev-Low { background:#e0f2fe; color:#075985; border-color:#bae6fd; }
  @media print { body { padding:0; } .header { -webkit-print-color-adjust:exact; print-color-adjust:exact; } }
</style>
""";

    public static string RenderHtml(ReportModel model, TrombaPortal.Infrastructure.RegionalDefaults? locale = null)
    {
        locale ??= TrombaPortal.Infrastructure.RegionalDefaults.Default;
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var m = model.Metadata;
        var s = model.Summary;
        var sb = new StringBuilder(16384);
        sb.AppendLine($"<!DOCTYPE html><html lang=\"{locale.Text("en", "pt-PT")}\"><head><meta charset=\"utf-8\"/>");
        sb.AppendLine($"<title>{H(m.Title)}</title>");
        sb.AppendLine(HtmlStyle).AppendLine("</head><body>");

        sb.AppendLine("<div class=\"header\">");
        sb.AppendLine(ReportBrand.LogoOnDark);
        sb.AppendLine($"<h1>{H(m.Title)}</h1><div class=\"meta\">");
        sb.AppendLine($"<span>{locale.Text("Scope", "Âmbito")}: <strong>{H(m.ScopeLabel)}</strong></span>");
        sb.AppendLine($"<span>{locale.Text("Generated", "Gerado")}: {H(locale.Timestamp(m.GeneratedAtUtc))}</span>");
        sb.AppendLine($"<span>{locale.Text("Requested by", "Pedido por")}: {H(m.GeneratedBy)}</span>");
        if (!string.IsNullOrWhiteSpace(m.Branch)) sb.AppendLine($"<span>Branch: <code>{H(m.Branch)}</code></span>");
        if (!string.IsNullOrWhiteSpace(m.SourceRevision)) sb.AppendLine($"<span>Revision: <code>{H(m.SourceRevision)}</code></span>");
        if (!string.IsNullOrWhiteSpace(m.AssessmentId)) sb.AppendLine($"<span>Assessment: <code>{H(m.AssessmentId)}</code></span>");
        if (m.FilterLine is { } filterLine) sb.AppendLine($"<span>{H(filterLine)}</span>");
        sb.AppendLine("</div></div>");

        sb.AppendLine("<div class=\"kpis\">");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("Health Grade", "Saúde")}</div><div class=\"val\">{H(PostureCalculator.FormatHealth(s.HealthGrade, s.HealthScore))}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("Projects", "Projetos")}</div><div class=\"val\">{s.ActiveProjects}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("Open Findings", "Problemas em aberto")}</div><div class=\"val\">{s.OpenFindings} ({s.CriticalCount}C / {s.HighCount}H)</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("KEV / Reachable", "KEV / Acessíveis")}</div><div class=\"val\">{s.KevCount} / {s.ReachableCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("Overdue SLA", "SLA em atraso")}</div><div class=\"val\">{s.OverdueSlaCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">{locale.Text("Packages", "Pacotes")}</div><div class=\"val\">{s.TotalPackages} ({s.DirectPackages} direct)</div></div>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<p style=\"color:var(--muted);font-size:11px\">{H(ReportMetadata.GradeNote)}</p>");

        if (m.ReportType == ReportTypes.Executive && model.Executive is { } exec)
        {
            sb.AppendLine($"<h2>{locale.Text("Blast-Radius Risks", "Riscos por impacto")} ({exec.TopRisks.Count})</h2>");
            if (exec.TopRisks.Count == 0)
            {
                sb.AppendLine("<p>No cross-project vulnerability hotspots found.</p>");
            }
            else
            {
                sb.AppendLine("<table><thead><tr><th>Advisory</th><th>Severity</th><th>KEV</th><th>Max EPSS</th><th>Projects</th><th>Open</th><th>Packages</th></tr></thead><tbody>");
                foreach (var r in exec.TopRisks)
                {
                    sb.AppendLine($"<tr><td><code>{H(r.ExternalId)}</code></td><td><span class=\"badge sev-{H(r.Severity)}\">{H(r.Severity)}</span></td><td>{(r.IsKev ? "Yes" : "No")}</td><td>{(r.MaxEpssScore.HasValue ? $"{r.MaxEpssScore.Value * 100:0.0}%" : "—")}</td><td>{r.AffectedProjectsCount}</td><td>{r.OpenFindingCount}</td><td>{H(string.Join(", ", r.PackageNames))}</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }

            if (exec.QuickWins.Count > 0)
            {
                sb.AppendLine($"<h2>{locale.Text("Quick-Win Upgrades", "Atualizações prioritárias")} ({exec.QuickWins.Count})</h2><table><thead><tr><th>Package</th><th>Target Version</th><th>Projects</th><th>Findings Resolved</th><th>Critical</th><th>KEV</th></tr></thead><tbody>");
                foreach (var q in exec.QuickWins)
                {
                    sb.AppendLine($"<tr><td><code>{H(q.Ecosystem)}:{H(q.PackageName)}</code></td><td><code>{H(q.RecommendedVersion)}</code></td><td>{q.AffectedProjectsCount}</td><td>{q.TotalFindingsResolved}</td><td>{q.CriticalResolved}</td><td>{q.KevResolved}</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }

            if (exec.ByGroup.Count > 0)
            {
                sb.AppendLine($"<h2>{locale.Text("Posture by Product Group", "Estado por grupo de produtos")} ({exec.ByGroup.Count})</h2><table><thead><tr><th>Group</th><th>Projects</th><th>Health</th><th>Critical</th><th>High</th><th>Overdue SLA</th></tr></thead><tbody>");
                foreach (var g in exec.ByGroup)
                {
                    sb.AppendLine($"<tr><td>{H(g.Name)}</td><td>{g.ProjectCount}</td><td>{H(PostureCalculator.FormatHealth(g.HealthGrade, g.HealthScore))}</td><td>{g.OpenCritical}</td><td>{g.OpenHigh}</td><td>{g.OverdueSlaCount}</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }

            if (exec.StaleProjects.Count > 0)
            {
                sb.AppendLine($"<h2>{locale.Text("Projects Without a Recent Scan", "Projetos sem análise recente")} ({exec.StaleProjects.Count})</h2><table><thead><tr><th>Project</th><th>Tier</th><th>Owner</th><th>Last Scan</th></tr></thead><tbody>");
                foreach (var p in exec.StaleProjects)
                {
                    sb.AppendLine($"<tr><td>{H(p.Name)} <code>{H(p.Slug)}</code></td><td>{H(p.CriticalityTier)}</td><td>{H(p.OwnerTeam ?? "Unassigned")}</td><td>{p.LastScanText}</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }
        }
        else if (m.ReportType == ReportTypes.Technical)
        {
            sb.AppendLine($"<h2>{locale.Text("Technical &amp; Vulnerability Findings", "Problemas técnicos e vulnerabilidades")} ({model.TechnicalFindings.Count})</h2>");
            sb.AppendLine("<table><thead><tr><th>Project</th><th>Package</th><th>Advisory</th><th>Severity</th><th>Reachability</th><th>EPSS / KEV</th><th>Fixed</th><th>Scope</th><th>VEX / Status</th></tr></thead><tbody>");
            foreach (var f in model.TechnicalFindings)
            {
                var scopeFlags = f.IsExcluded ? "Excluded" : f.DependencyScope;
                var vexLabel = f.VexKind is not null ? $"{f.VexKind} ({f.Status})" : f.Status;
                sb.AppendLine($"<tr><td>{H(f.ProjectSlug)}</td><td><code>{H(f.Ecosystem)}:{H(f.PackageName)}@{H(f.PackageVersion)}</code></td><td><code>{H(f.ExternalId)}</code></td><td><span class=\"badge sev-{H(f.Severity)}\">{H(f.Severity)}</span></td><td>{H(f.Reachability)}</td><td>{(f.EpssScore.HasValue ? $"{f.EpssScore.Value * 100:0.0}%" : "—")}{(f.IsKev ? " · <strong>KEV</strong>" : "")}</td><td><code>{H(f.FixedVersion ?? "—")}</code></td><td>{H(scopeFlags)}</td><td>{H(vexLabel)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        else if (m.ReportType == ReportTypes.LicenseCompliance)
        {
            sb.AppendLine($"<h2>{locale.Text("License Inventory", "Inventário de licenças")} ({model.LicenseInventory.Count})</h2>");
            sb.AppendLine("<table><thead><tr><th>Project</th><th>Package</th><th>License</th><th>Source</th><th>Policy</th><th>Obligations</th><th>Curation</th></tr></thead><tbody>");
            foreach (var l in model.LicenseInventory)
            {
                sb.AppendLine($"<tr><td>{H(l.ProjectSlug)}</td><td><code>{H(l.Ecosystem)}:{H(l.PackageName)}@{H(l.PackageVersion)}</code></td><td><code>{H(l.License)}</code></td><td>{H(l.LicenseSource ?? "—")}</td><td>{H(l.PolicyDecision)}</td><td>{H(l.Obligations.Count > 0 ? string.Join(", ", l.Obligations) : "—")}</td><td>{H(l.CurationStatus ?? "—")}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");

            if (model.Suppressions.Count > 0)
            {
                sb.AppendLine($"<h2>{locale.Text("Risk-Acceptance &amp; VEX Register", "Registo de aceitação de risco e VEX")} ({model.Suppressions.Count})</h2>");
                sb.AppendLine("<table><thead><tr><th>Scope</th><th>Target</th><th>VEX Kind</th><th>Status</th><th>Expires</th><th>Justification</th></tr></thead><tbody>");
                foreach (var sup in model.Suppressions)
                {
                    sb.AppendLine($"<tr><td>{H(sup.Scope)}</td><td><code>{H(sup.TargetValue)}</code></td><td><code>{H(sup.VexKind)}</code></td><td>{H(sup.Status)}</td><td>{sup.ExpiresAt:yyyy-MM-dd}</td><td>{H(sup.Justification)}</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }
        }
        else if (m.ReportType == ReportTypes.Sbom)
        {
            sb.AppendLine($"<h2>{locale.Text("SBOM Components", "Componentes da SBOM")} ({model.SbomComponents.Count})</h2>");
            sb.AppendLine("<table><thead><tr><th>Project</th><th>Ecosystem</th><th>Package</th><th>Version</th><th>License</th><th>Relationship</th><th>Scope</th></tr></thead><tbody>");
            foreach (var c in model.SbomComponents)
            {
                sb.AppendLine($"<tr><td>{H(c.ProjectSlug)}</td><td>{H(c.Ecosystem)}</td><td><code>{H(c.Name)}</code></td><td><code>{H(c.Version)}</code></td><td><code>{H(c.License ?? "NOASSERTION")}</code></td><td>{(c.IsTransitive ? "Transitive" : "Direct")}</td><td>{(c.IsExcluded ? "Excluded" : H(c.DependencyScope))}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static string RenderNoticeTxt(ReportModel model)
    {
        var sb = new StringBuilder(8192);
        sb.AppendLine("THIRD-PARTY SOFTWARE NOTICES AND INFORMATION");
        sb.AppendLine(new string('=', 64));
        sb.AppendLine($"Scope: {model.Metadata.ScopeLabel}");
        sb.AppendLine($"Generated: {model.Metadata.GeneratedAtUtc:O}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.SourceRevision))
            sb.AppendLine($"Source Revision: {model.Metadata.SourceRevision}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.AssessmentId))
            sb.AppendLine($"Assessment ID: {model.Metadata.AssessmentId}");
        sb.AppendLine();

        foreach (var group in model.LicenseInventory
            .GroupBy(i => i.License, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            sb.AppendLine(new string('-', 64));
            sb.AppendLine($"LICENSE: {group.Key} ({group.Count()} components)");
            sb.AppendLine(new string('-', 64));
            foreach (var item in group.OrderBy(i => i.PackageName, StringComparer.OrdinalIgnoreCase))
            {
                var obligations = item.Obligations.Count > 0 ? $" [obligations: {string.Join(", ", item.Obligations)}]" : "";
                sb.AppendLine($"  * {item.Ecosystem}:{item.PackageName} {item.PackageVersion} ({item.ProjectSlug}){obligations}");
                if (!string.IsNullOrWhiteSpace(item.NoticeText))
                {
                    sb.AppendLine("    --- NOTICE ---");
                    sb.AppendLine(item.NoticeText.Trim());
                }
                if (!string.IsNullOrWhiteSpace(item.LicenseText))
                {
                    sb.AppendLine("    --- LICENSE TEXT ---");
                    sb.AppendLine(item.LicenseText.Trim());
                }
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }

    public static string RenderSarif(ReportModel model)
    {
        var rules = model.TechnicalFindings
            .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var sample = g.First();
                var worst = g.Max(f => Enum.Parse<FindingSeverity>(f.Severity));
                var isKev = g.Any(f => f.IsKev);
                var properties = SarifParts.RuleProperties(Enum.Parse<FindingType>(sample.Type), worst, isKev);
                properties["severity"] = worst.ToString();
                properties["isKev"] = isKev;
                return new
                {
                    id = sample.ExternalId,
                    name = sample.ExternalId,
                    shortDescription = new { text = $"{sample.Type}: {sample.ExternalId} ({worst})" },
                    properties
                };
            }).ToList();

        var results = model.TechnicalFindings.Select(f => new
        {
            ruleId = f.ExternalId,
            level = f.Severity is "Critical" or "High" ? "error" : f.Severity == "Medium" ? "warning" : "note",
            message = new
            {
                text = $"{f.ProjectSlug}: {f.Ecosystem}:{f.PackageName}@{f.PackageVersion} — {f.ExternalId} ({f.Severity}, reachability={f.Reachability}"
                    + (f.FixedVersion is not null ? $", fix={f.FixedVersion}" : "")
                    + (f.VexKind is not null ? $", vex={f.VexKind}" : "") + ")"
            },
            locations = SarifParts.Locations(f.ComponentPaths, f.Ecosystem, f.PackageName, f.PackageVersion),
            partialFingerprints = SarifParts.Fingerprints(f.ProjectId, f.ExternalId, f.Ecosystem, f.PackageName, f.PackageVersion),
            properties = new
            {
                project = f.ProjectSlug,
                ecosystem = f.Ecosystem,
                package = f.PackageName,
                version = f.PackageVersion,
                status = f.Status,
                reachability = f.Reachability,
                isKev = f.IsKev,
                epssScore = f.EpssScore,
                isDev = f.IsDev,
                isTestProject = f.IsTestProject,
                isExcluded = f.IsExcluded,
                vexKind = f.VexKind
            }
        }).ToList();

        var sarif = new Dictionary<string, object>
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new[]
            {
                new
                {
                    tool = new
                    {
                        driver = new
                        {
                            name = "Tromba Portal",
                            version = "1.0",
                            rules
                        }
                    },
                    results
                }
            }
        };
        return JsonSerializer.Serialize(sarif, PrettyJson);
    }

    private static SbomSource SingleProject(ReportModel model) =>
        model.Sbom ?? throw new InvalidOperationException("This SBOM format needs a single project.");

    private static VexDocument Vex(ReportModel model) =>
        model.Vex ?? throw new InvalidOperationException("A VEX document needs a single project.");

    private static string RenderSpdx(ReportModel model)
    {
        var project = new Project
        {
            Slug = model.Metadata.ProjectSlug ?? "organization",
            Name = model.Metadata.ProjectName ?? model.Metadata.ScopeLabel,
            DefaultBranch = model.Metadata.Branch ?? "main"
        };
        var rows = model.SbomComponents.Select(c => new SbomExportRow(
            c.Ecosystem, c.Name, c.Version, c.License, c.IsTransitive,
            null, null, null, null, null, null, c.IsDev, c.IsTestProject, c.IsExcluded, c.Hashes)).ToList();
        return ComplianceReportBuilder.BuildSpdxJson(project, rows, model.Metadata.GeneratedAtUtc);
    }

    private static string CsvRow(params string[] values) =>
        string.Join(",", values.Select(CsvText.Cell));

    private static string SanitizeSlug(string slug)
    {
        var clean = new string(slug.Trim().ToLowerInvariant().Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray());
        return string.IsNullOrWhiteSpace(clean) ? "report" : clean;
    }
}
