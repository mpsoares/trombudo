using TrombaPortal.Modules.Ingestion.Services;
using System.Globalization;
using System.Text;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// Pure-.NET PDF 1.4 renderer directly driven by <see cref="ReportModel"/>.
/// Uses PDF standard Type1 fonts (Helvetica, Helvetica-Bold, Courier) so it runs identically
/// across Windows and minimal Linux containers with zero external dependencies.
/// </summary>
public static class ReportPdfRenderer
{
    private const double PageWidth = 595.28;   // A4 portrait
    private const double PageHeight = 841.89;
    private const double MarginX = 40;
    private const double TopY = 800;
    private const double BottomY = 50;

    public static byte[] Render(ReportModel model)
    {
        var doc = new PdfDocumentBuilder(model.Metadata.Title, model.Metadata.GeneratedAtUtc);

        // Header banner
        doc.AddBanner(model.Metadata.Title, $"Scope: {model.Metadata.ScopeLabel}   |   Generated: {model.Metadata.GeneratedAtUtc:yyyy-MM-dd HH:mm} UTC   |   By: {model.Metadata.GeneratedBy}");

        var metaParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(model.Metadata.Branch)) metaParts.Add($"Branch: {model.Metadata.Branch}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.SourceRevision)) metaParts.Add($"Revision: {Truncate(model.Metadata.SourceRevision, 18)}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.AssessmentId)) metaParts.Add($"Assessment: {Truncate(model.Metadata.AssessmentId, 24)}");
        if (!string.IsNullOrWhiteSpace(model.Metadata.AssessmentStatus)) metaParts.Add($"Status: {model.Metadata.AssessmentStatus}");
        if (metaParts.Count > 0)
            doc.AddMutedLine(string.Join("   |   ", metaParts));

        if (model.Metadata.AppliedFilters.Count > 0)
        {
            var filterStr = string.Join(", ", model.Metadata.AppliedFilters.Select(kv => $"{kv.Key}={kv.Value}"));
            doc.AddMutedLine($"Filters: {filterStr}");
        }

        doc.AddGap(8);

        // KPI Summary Strip
        var s = model.Summary;
        doc.AddKpiRow([
            ("Health Grade", PostureCalculator.FormatHealth(s.HealthGrade, s.HealthScore)),
            ("Projects", s.ActiveProjects.ToString(CultureInfo.InvariantCulture)),
            ("Open Findings", $"{s.OpenFindings} ({s.CriticalCount}C/{s.HighCount}H)"),
            ("KEV / Reachable", $"{s.KevCount} / {s.ReachableCount}"),
            ("Overdue SLA", s.OverdueSlaCount.ToString(CultureInfo.InvariantCulture)),
            ("Packages", $"{s.TotalPackages} ({s.DirectPackages} dir)")
        ]);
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
            doc.AddSectionHeading("Top Blast-Radius Risks");
            doc.AddTable(
                ["Advisory", "Severity", "KEV", "Max EPSS", "Projects", "Open", "Packages"],
                [95, 55, 32, 55, 48, 38, 192],
                exec.TopRisks.Take(25).Select(r => new[]
                {
                    r.ExternalId,
                    r.Severity,
                    r.IsKev ? "YES" : "No",
                    r.MaxEpssScore.HasValue ? $"{r.MaxEpssScore.Value * 100:0.0}%" : "-",
                    r.AffectedProjectsCount.ToString(CultureInfo.InvariantCulture),
                    r.OpenFindingCount.ToString(CultureInfo.InvariantCulture),
                    string.Join(", ", r.PackageNames.Take(3))
                }).ToList());
            doc.AddGap(8);
        }

        if (exec.QuickWins.Count > 0)
        {
            doc.AddSectionHeading("Quick-Win Package Upgrades");
            doc.AddTable(
                ["Ecosystem", "Package", "Target", "Projects", "Findings", "Crit", "KEV"],
                [60, 175, 80, 50, 55, 45, 50],
                exec.QuickWins.Take(20).Select(q => new[]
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
            doc.AddSectionHeading("Posture by Product Group");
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
            model.TechnicalFindings.Take(400).Select(f => new[]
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

        if (model.TechnicalFindings.Count > 400)
            doc.AddMutedLine($"Showing top 400 of {model.TechnicalFindings.Count} findings. Export CSV or JSON for the complete dataset.");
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
                model.LicenseInventory.Take(350).Select(l => new[]
                {
                    l.ProjectSlug,
                    $"{l.PackageName}@{l.PackageVersion}",
                    l.License,
                    l.LicenseSource ?? "-",
                    l.PolicyDecision,
                    l.Obligations.Count > 0 ? string.Join(",", l.Obligations) : "-",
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
                model.Suppressions.Take(100).Select(s => new[]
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
            model.SbomComponents.Take(400).Select(c => new[]
            {
                c.ProjectSlug,
                c.Ecosystem,
                c.Name,
                c.Version,
                c.License ?? "NOASSERTION",
                c.IsTransitive ? "Trans" : "Direct",
                c.IsExcluded ? "Excl" : c.DependencyScope
            }).ToList());

        if (model.SbomComponents.Count > 400)
            doc.AddMutedLine($"Showing first 400 of {model.SbomComponents.Count} components. Export CycloneDX, SPDX, or CSV for the full SBOM.");
    }

    private static string Truncate(string? value, int maxChars)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Length <= maxChars ? value : value[..Math.Max(1, maxChars - 1)] + "...";
    }

    private sealed class PdfDocumentBuilder
    {
        private readonly string _title;
        private readonly DateTimeOffset _generatedAt;
        private readonly List<StringBuilder> _pages = [];
        private StringBuilder _current = new();
        private double _y = TopY;

        public PdfDocumentBuilder(string title, DateTimeOffset generatedAt)
        {
            _title = title;
            _generatedAt = generatedAt;
            StartNewPage();
        }

        private void StartNewPage()
        {
            _current = new StringBuilder();
            _pages.Add(_current);
            _y = TopY;
        }

        private void EnsureSpace(double needed)
        {
            if (_y - needed < BottomY)
            {
                StartNewPage();
            }
        }

        public void AddGap(double points) => _y -= points;

        public void AddBanner(string title, string subtitle)
        {
            EnsureSpace(52);
            // Dark slate header bar
            _current.AppendLine("0.09 0.13 0.22 rg");
            _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 42:0.##} {PageWidth - 2 * MarginX:0.##} 44 re f"));
            _current.AppendLine("1 1 1 rg");
            DrawText(_current, "F2", 13, MarginX + 10, _y - 17, Truncate(title, 68));
            _current.AppendLine("0.80 0.85 0.92 rg");
            DrawText(_current, "F1", 8, MarginX + 10, _y - 33, Truncate(subtitle, 105));
            _current.AppendLine("0 0 0 rg");
            _y -= 52;
        }

        public void AddSectionHeading(string heading)
        {
            EnsureSpace(22);
            _current.AppendLine("0.09 0.13 0.22 rg");
            DrawText(_current, "F2", 10.5, MarginX, _y - 10, Truncate(heading, 90));
            _current.AppendLine("0.82 0.85 0.90 RG 0.7 w");
            _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 14:0.##} m {PageWidth - MarginX:0.##} {_y - 14:0.##} l S"));
            _current.AppendLine("0 0 0 rg");
            _y -= 22;
        }

        public void AddBodyLine(string text)
        {
            EnsureSpace(14);
            _current.AppendLine("0.15 0.18 0.24 rg");
            DrawText(_current, "F1", 8.5, MarginX, _y - 9, Truncate(text, 115));
            _y -= 14;
        }

        public void AddMutedLine(string text)
        {
            EnsureSpace(13);
            _current.AppendLine("0.42 0.46 0.52 rg");
            DrawText(_current, "F1", 7.8, MarginX, _y - 8, Truncate(text, 120));
            _current.AppendLine("0 0 0 rg");
            _y -= 13;
        }

        public void AddKpiRow(IReadOnlyList<(string Label, string Value)> items)
        {
            EnsureSpace(38);
            var totalWidth = PageWidth - 2 * MarginX;
            var gap = 5.0;
            var boxWidth = (totalWidth - gap * (items.Count - 1)) / items.Count;
            for (var i = 0; i < items.Count; i++)
            {
                var x = MarginX + i * (boxWidth + gap);
                _current.AppendLine("0.96 0.97 0.98 rg");
                _current.AppendLine("0.85 0.87 0.91 RG 0.5 w");
                _current.AppendLine(FormattableString.Invariant($"{x:0.##} {_y - 34:0.##} {boxWidth:0.##} 34 re B"));
                _current.AppendLine("0.42 0.46 0.52 rg");
                DrawText(_current, "F1", 6.8, x + 5, _y - 11, Truncate(items[i].Label, 18));
                _current.AppendLine("0.09 0.13 0.22 rg");
                DrawText(_current, "F2", 9.5, x + 5, _y - 25, Truncate(items[i].Value, 16));
            }
            _current.AppendLine("0 0 0 rg");
            _y -= 40;
        }

        public void AddTable(string[] headers, double[] widths, IReadOnlyList<string[]> rows)
        {
            void DrawHeader()
            {
                EnsureSpace(28);
                _current.AppendLine("0.93 0.95 0.97 rg");
                _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 15:0.##} {PageWidth - 2 * MarginX:0.##} 16 re f"));
                _current.AppendLine("0.15 0.18 0.24 rg");
                var x = MarginX + 3;
                for (var i = 0; i < headers.Length; i++)
                {
                    var maxChars = Math.Max(4, (int)(widths[i] / 4.6));
                    DrawText(_current, "F2", 7.5, x, _y - 11, Truncate(headers[i], maxChars));
                    x += widths[i];
                }
                _y -= 17;
            }

            DrawHeader();
            var zebra = false;
            foreach (var row in rows)
            {
                if (_y - 14 < BottomY)
                {
                    StartNewPage();
                    DrawHeader();
                }

                if (zebra)
                {
                    _current.AppendLine("0.98 0.985 0.99 rg");
                    _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 12:0.##} {PageWidth - 2 * MarginX:0.##} 13 re f"));
                }
                zebra = !zebra;

                _current.AppendLine("0.12 0.14 0.18 rg");
                var x = MarginX + 3;
                for (var i = 0; i < headers.Length && i < row.Length; i++)
                {
                    var maxChars = Math.Max(4, (int)(widths[i] / 4.2));
                    DrawText(_current, "F1", 7.3, x, _y - 9, Truncate(row[i], maxChars));
                    x += widths[i];
                }
                _y -= 13;
            }
        }

        public byte[] Build()
        {
            // Add footers with page numbers
            for (var i = 0; i < _pages.Count; i++)
            {
                var p = _pages[i];
                p.AppendLine("0.82 0.85 0.90 RG 0.5 w");
                p.AppendLine(FormattableString.Invariant($"{MarginX:0.##} 36 m {PageWidth - MarginX:0.##} 36 l S"));
                p.AppendLine("0.45 0.49 0.55 rg");
                DrawText(p, "F1", 7.5, MarginX, 24, Truncate($"Tromba Portal — {_title} ({_generatedAt:yyyy-MM-dd})", 85));
                DrawText(p, "F1", 7.5, PageWidth - MarginX - 55, 24, $"Page {i + 1} of {_pages.Count}");
            }

            // PDF Object layout:
            // 1: Catalog, 2: Pages, 3: Helvetica (/F1), 4: Helvetica-Bold (/F2), 5: Courier (/F3)
            // Then for each page i: (6 + 2*i) = Page object, (7 + 2*i) = Content stream
            var objects = new List<byte[]>();
            var pageObjNumbers = Enumerable.Range(0, _pages.Count).Select(i => 6 + 2 * i).ToList();

            objects.Add(Ascii("<< /Type /Catalog /Pages 2 0 R >>"));
            objects.Add(Ascii($"<< /Type /Pages /Kids [{string.Join(" ", pageObjNumbers.Select(n => $"{n} 0 R"))}] /Count {_pages.Count} >>"));
            objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
            objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
            objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"));

            for (var i = 0; i < _pages.Count; i++)
            {
                var contentObjNum = 7 + 2 * i;
                var streamBytes = Encoding.Latin1.GetBytes(_pages[i].ToString());
                objects.Add(Ascii(
                    FormattableString.Invariant(
                        $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PageWidth:0.##} {PageHeight:0.##}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {contentObjNum} 0 R >>")));
                using var streamObj = new MemoryStream();
                var header = Ascii($"<< /Length {streamBytes.Length} >>\nstream\n");
                var footer = Ascii("\nendstream");
                streamObj.Write(header);
                streamObj.Write(streamBytes);
                streamObj.Write(footer);
                objects.Add(streamObj.ToArray());
            }

            using var output = new MemoryStream();
            output.Write(Ascii("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n"));
            var offsets = new List<long>(objects.Count + 1) { 0 };
            for (var i = 0; i < objects.Count; i++)
            {
                offsets.Add(output.Position);
                output.Write(Ascii($"{i + 1} 0 obj\n"));
                output.Write(objects[i]);
                output.Write(Ascii("\nendobj\n"));
            }

            var xrefPos = output.Position;
            output.Write(Ascii($"xref\n0 {objects.Count + 1}\n"));
            output.Write(Ascii("0000000000 65535 f \n"));
            for (var i = 1; i < offsets.Count; i++)
            {
                output.Write(Ascii($"{offsets[i]:0000000000} 00000 n \n"));
            }

            output.Write(Ascii($"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xrefPos}\n%%EOF\n"));
            return output.ToArray();
        }

        private static void DrawText(StringBuilder sb, string font, double size, double x, double y, string text)
        {
            sb.AppendLine(FormattableString.Invariant($"BT /{font} {size:0.##} Tf {x:0.##} {y:0.##} Td ({EscapePdfString(text)}) Tj ET"));
        }

        private static string EscapePdfString(string input)
        {
            var sb = new StringBuilder(input.Length + 8);
            foreach (var ch in input)
            {
                var safe = ch is >= '\x20' and <= '\x7E' ? ch : '?';
                if (safe is '(' or ')' or '\\') sb.Append('\\');
                sb.Append(safe);
            }
            return sb.ToString();
        }

        private static byte[] Ascii(string text) => Encoding.Latin1.GetBytes(text);
    }
}
