using TrombaPortal.Modules.Ingestion.Services;
using System.Globalization;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// Pure-.NET PDF 1.4 renderer directly driven by <see cref="ReportModel"/>.
/// Uses PDF standard Type1 fonts (Helvetica, Helvetica-Bold, Courier) so it runs identically
/// across Windows and minimal Linux containers with zero external dependencies.
/// </summary>
public static class ReportPdfRenderer
{
    public static byte[] Render(ReportModel model, TrombaPortal.Infrastructure.RegionalDefaults? locale = null)
    {
        locale ??= TrombaPortal.Infrastructure.RegionalDefaults.Default;
        var doc = new PdfDocumentBuilder(model.Metadata.Title, model.Metadata.GeneratedAtUtc);

        // Header banner
        doc.AddBanner(model.Metadata.Title, $"{locale.Text("Scope", "Âmbito")}: {model.Metadata.ScopeLabel}   |   {locale.Text("Generated", "Gerado")}: {locale.Timestamp(model.Metadata.GeneratedAtUtc)}   |   {locale.Text("By", "Por")}: {model.Metadata.GeneratedBy}");

        var metaParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(model.Metadata.Branch)) metaParts.Add($"Branch: {model.Metadata.Branch}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.SourceRevision)) metaParts.Add($"Revision: {model.Metadata.SourceRevision}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.AssessmentId)) metaParts.Add($"Assessment: {model.Metadata.AssessmentId}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.AssessmentStatus)) metaParts.Add($"Status: {model.Metadata.AssessmentStatus}");
        if (metaParts.Count > 0)
            doc.AddMutedLine(string.Join("   |   ", metaParts));

        if (model.Metadata.FilterLine is { } filterLine) doc.AddMutedLine(filterLine);

        doc.AddGap(8);

        // KPI Summary Strip
        var s = model.Summary;
        doc.AddKpiRow([
            (locale.Text("Health Grade", "Saúde"), PostureCalculator.FormatHealth(s.HealthGrade, s.HealthScore)),
            (locale.Text("Projects", "Projetos"), s.ActiveProjects.ToString(CultureInfo.InvariantCulture)),
            (locale.Text("Open Findings", "Problemas em aberto"), $"{s.OpenFindings} ({s.CriticalCount}C/{s.HighCount}H)"),
            (locale.Text("KEV / Reachable", "KEV / Acessíveis"), $"{s.KevCount} / {s.ReachableCount}"),
            (locale.Text("Overdue SLA", "SLA em atraso"), s.OverdueSlaCount.ToString(CultureInfo.InvariantCulture)),
            (locale.Text("Packages", "Pacotes"), $"{s.TotalPackages} ({s.DirectPackages} dir)")
        ]);
        doc.AddMutedLine(ReportMetadata.GradeNote);
        doc.AddGap(10);

        switch (model.Metadata.ReportType)
        {
            case ReportTypes.Executive:
                RenderExecutive(doc, model);
                break;
            case ReportTypes.Technical:
                RenderTechnical(doc, model);
                break;
            case ReportTypes.LicenseCompliance:
                RenderLicenseCompliance(doc, model);
                break;
            case ReportTypes.Sbom:
                RenderSbom(doc, model);
                break;
        }

        return doc.Build();
    }

    private static void RenderExecutive(PdfDocumentBuilder doc, ReportModel model)
    {
        var exec = model.Executive;
        if (exec is null) return;

        doc.AddSectionHeading($"Executive Posture Summary ({exec.WindowDays}-Day Window)");
        var mttr = model.Summary.OverallMttrHours.HasValue
            ? $"{model.Summary.OverallMttrHours.Value:0.0}h"
            : "N/A";
        doc.AddBodyLine(
            $"Active Projects: {model.Summary.ActiveProjects}   |   Fixable Open Findings: {exec.FixableOpenCount}   |   " +
            $"Resolved ({exec.WindowDays}d): {model.Summary.ResolvedInWindowCount}   |   Overall MTTR: {mttr}");
        doc.AddGap(6);

        if (exec.TopRisks.Count > 0)
        {
            doc.AddSectionHeading($"Blast-Radius Risks ({exec.TopRisks.Count})");
            doc.AddTable(
                ["Advisory", "Severity", "KEV", "Max EPSS", "Projects", "Open", "Packages"],
                [95, 55, 32, 55, 48, 38, 192],
                exec.TopRisks.Select(r => new[]
                {
                    r.ExternalId,
                    r.Severity,
                    r.IsKev ? "YES" : "No",
                    r.MaxEpssScore.HasValue ? $"{r.MaxEpssScore.Value * 100:0.0}%" : "-",
                    r.AffectedProjectsCount.ToString(CultureInfo.InvariantCulture),
                    r.OpenFindingCount.ToString(CultureInfo.InvariantCulture),
                    string.Join(", ", r.PackageNames)
                }).ToList());
            doc.AddGap(8);
        }

        if (exec.QuickWins.Count > 0)
        {
            doc.AddSectionHeading($"Quick-Win Package Upgrades ({exec.QuickWins.Count})");
            doc.AddTable(
                ["Ecosystem", "Package", "Target", "Projects", "Findings", "Crit", "KEV"],
                [60, 175, 80, 50, 55, 45, 50],
                exec.QuickWins.Select(q => new[]
                {
                    q.Ecosystem,
                    q.PackageName,
                    q.RecommendedVersion,
                    q.AffectedProjectsCount.ToString(CultureInfo.InvariantCulture),
                    q.TotalFindingsResolved.ToString(CultureInfo.InvariantCulture),
                    q.CriticalResolved.ToString(CultureInfo.InvariantCulture),
                    q.KevResolved.ToString(CultureInfo.InvariantCulture)
                }).ToList());
            doc.AddGap(8);
        }

        if (exec.ByGroup.Count > 0)
        {
            doc.AddSectionHeading($"Posture by Product Group ({exec.ByGroup.Count})");
            doc.AddTable(
                ["Group", "Projects", "Grade", "Score", "Critical", "High", "Overdue SLA"],
                [185, 55, 50, 50, 55, 50, 70],
                exec.ByGroup.Select(g => new[]
                {
                    g.Name,
                    g.ProjectCount.ToString(CultureInfo.InvariantCulture),
                    g.HealthGrade ?? "No data",
                    g.HealthScore?.ToString(CultureInfo.InvariantCulture) ?? "-",
                    g.OpenCritical.ToString(CultureInfo.InvariantCulture),
                    g.OpenHigh.ToString(CultureInfo.InvariantCulture),
                    g.OverdueSlaCount.ToString(CultureInfo.InvariantCulture)
                }).ToList());
            doc.AddGap(8);
        }

        if (exec.StaleProjects.Count > 0)
        {
            doc.AddSectionHeading($"Projects Without a Recent Scan ({exec.StaleProjects.Count})");
            doc.AddTable(
                ["Project", "Name", "Tier", "Owner", "Last Scan"],
                [140, 165, 50, 90, 70],
                exec.StaleProjects.Select(p => new[]
                {
                    p.Slug, p.Name, p.CriticalityTier, p.OwnerTeam ?? "Unassigned", p.LastScanText
                }).ToList());
        }
    }

    private static void RenderTechnical(PdfDocumentBuilder doc, ReportModel model)
    {
        doc.AddSectionHeading($"Findings Inventory ({model.TechnicalFindings.Count} rows)");
        if (model.TechnicalFindings.Count == 0)
        {
            doc.AddMutedLine("No findings match the selected scope and filters.");
            return;
        }

        doc.AddTable(
            ["Project", "Package", "Advisory", "Sev", "Reach", "Fixed", "Scope", "VEX / Status"],
            [70, 105, 85, 42, 48, 52, 45, 68],
            model.TechnicalFindings.Select(f => new[]
            {
                f.ProjectSlug,
                $"{f.PackageName}@{f.PackageVersion}",
                f.ExternalId,
                f.IsKev ? $"{f.Severity}*" : f.Severity,
                f.Reachability,
                f.FixedVersion ?? "-",
                f.IsExcluded ? "Excluded" : f.DependencyScope,
                f.VexKind ?? f.Status
            }).ToList());
    }

    private static void RenderLicenseCompliance(PdfDocumentBuilder doc, ReportModel model)
    {
        doc.AddSectionHeading($"License Inventory ({model.LicenseInventory.Count} packages)");
        doc.AddBodyLine(
            $"Denied Licenses: {model.Summary.DeniedLicensesCount}   |   Review Required: {model.Summary.ReviewLicensesCount}   |   " +
            $"Active Suppressions: {model.Summary.ActiveSuppressionsCount}");
        doc.AddGap(6);

        if (model.LicenseInventory.Count > 0)
        {
            doc.AddTable(
                ["Project", "Package", "License", "Source", "Policy", "Obligations", "Curation"],
                [68, 118, 72, 62, 65, 70, 60],
                model.LicenseInventory.Select(l => new[]
                {
                    l.ProjectSlug,
                    $"{l.PackageName}@{l.PackageVersion}",
                    l.License,
                    l.LicenseSource ?? "-",
                    l.PolicyDecision,
                    l.Obligations.Count > 0 ? string.Join(", ", l.Obligations) : "-",
                    l.CurationStatus ?? "-"
                }).ToList());
            doc.AddGap(8);
        }

        if (model.Suppressions.Count > 0)
        {
            doc.AddSectionHeading($"Risk-Acceptance & VEX Register ({model.Suppressions.Count} rules)");
            doc.AddTable(
                ["Scope", "Target", "VEX Kind", "Status", "Expires", "Justification"],
                [68, 95, 75, 55, 68, 154],
                model.Suppressions.Select(s => new[]
                {
                    s.Scope,
                    s.TargetValue,
                    s.VexKind,
                    s.Status,
                    s.ExpiresAt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    s.Justification
                }).ToList());
        }
    }

    private static void RenderSbom(PdfDocumentBuilder doc, ReportModel model)
    {
        doc.AddSectionHeading($"Software Bill of Materials ({model.SbomComponents.Count} components)");
        if (model.SbomComponents.Count == 0)
        {
            doc.AddMutedLine("No dependencies recorded for the selected scope.");
            return;
        }

        doc.AddTable(
            ["Project", "Ecosystem", "Package", "Version", "License", "Rel", "Scope"],
            [75, 55, 145, 70, 75, 45, 50],
            model.SbomComponents.Select(c => new[]
            {
                c.ProjectSlug,
                c.Ecosystem,
                c.Name,
                c.Version,
                c.License ?? "NOASSERTION",
                c.IsTransitive ? "Trans" : "Direct",
                c.IsExcluded ? "Excl" : c.DependencyScope
            }).ToList());
    }
}
