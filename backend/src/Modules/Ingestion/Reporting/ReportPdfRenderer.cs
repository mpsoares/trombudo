using TrombaPortal.Modules.Ingestion.Services;
using System.Globalization;
using System.IO.Compression;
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
            ("Health Grade", PostureCalculator.FormatHealth(s.HealthGrade, s.HealthScore)),
            ("Projects", s.ActiveProjects.ToString(CultureInfo.InvariantCulture)),
            ("Open Findings", $"{s.OpenFindings} ({s.CriticalCount}C/{s.HighCount}H)"),
            ("KEV / Reachable", $"{s.KevCount} / {s.ReachableCount}"),
            ("Overdue SLA", s.OverdueSlaCount.ToString(CultureInfo.InvariantCulture)),
            ("Packages", $"{s.TotalPackages} ({s.DirectPackages} dir)")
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

    /// <summary>Lays out pages. Text that does not fit its space continues on the next line; nothing is cut.</summary>
    private sealed class PdfDocumentBuilder
    {
        private const double ContentWidth = PageWidth - 2 * MarginX;
        private const double CellSize = 7.3;
        private const double CellLine = 8.8;
        private const double CellPadding = 4.2;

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
            const double logoHeight = 28;
            const double scale = logoHeight / ReportBrand.Height;
            var textX = MarginX + 10 + ReportBrand.Width * scale + 14;
            var textWidth = PageWidth - MarginX - 10 - textX;
            var titleLines = PdfFont.Bold.Wrap(title, 13, textWidth);
            var subtitleLines = PdfFont.Regular.Wrap(subtitle, 8, textWidth);
            var height = Math.Max(logoHeight + 16, 16 + titleLines.Count * 15 + subtitleLines.Count * 10);

            // Dark slate header bar
            _current.AppendLine("0.09 0.13 0.22 rg");
            _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - height:0.##} {ContentWidth:0.##} {height:0.##} re f"));
            _current.AppendLine(FormattableString.Invariant(
                $"q {scale:0.####} 0 0 {scale:0.####} {MarginX + 10:0.##} {_y - (height + logoHeight) / 2:0.##} cm /Logo Do Q"));

            var y = _y - 19;
            _current.AppendLine("1 1 1 rg");
            foreach (var line in titleLines)
            {
                DrawText(_current, "F2", 13, textX, y, line);
                y -= 15;
            }
            _current.AppendLine("0.80 0.85 0.92 rg");
            foreach (var line in subtitleLines)
            {
                DrawText(_current, "F1", 8, textX, y, line);
                y -= 10;
            }
            _current.AppendLine("0 0 0 rg");
            _y -= height + 8;
        }

        public void AddSectionHeading(string heading)
        {
            // Room for the first table row too, so a heading never ends a page.
            EnsureSpace(56);
            _current.AppendLine("0.09 0.13 0.22 rg");
            foreach (var line in PdfFont.Bold.Wrap(heading, 10.5, ContentWidth))
            {
                DrawText(_current, "F2", 10.5, MarginX, _y - 10, line);
                _y -= 13;
            }
            _current.AppendLine("0.82 0.85 0.90 RG 0.7 w");
            _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 1:0.##} m {PageWidth - MarginX:0.##} {_y - 1:0.##} l S"));
            _current.AppendLine("0 0 0 rg");
            _y -= 9;
        }

        public void AddBodyLine(string text) => AddLines(text, "0.15 0.18 0.24 rg", 8.5, 11, 3);

        public void AddMutedLine(string text) => AddLines(text, "0.42 0.46 0.52 rg", 7.8, 10, 3);

        private void AddLines(string text, string color, double size, double lineHeight, double gapAfter)
        {
            foreach (var line in PdfFont.Regular.Wrap(text, size, ContentWidth))
            {
                EnsureSpace(lineHeight + gapAfter);
                _current.AppendLine(color);
                DrawText(_current, "F1", size, MarginX, _y - size, line);
                _current.AppendLine("0 0 0 rg");
                _y -= lineHeight;
            }
            _y -= gapAfter;
        }

        public void AddKpiRow(IReadOnlyList<(string Label, string Value)> items)
        {
            EnsureSpace(38);
            var gap = 5.0;
            var boxWidth = (ContentWidth - gap * (items.Count - 1)) / items.Count;
            for (var i = 0; i < items.Count; i++)
            {
                var x = MarginX + i * (boxWidth + gap);
                _current.AppendLine("0.96 0.97 0.98 rg");
                _current.AppendLine("0.85 0.87 0.91 RG 0.5 w");
                _current.AppendLine(FormattableString.Invariant($"{x:0.##} {_y - 34:0.##} {boxWidth:0.##} 34 re B"));
                _current.AppendLine("0.42 0.46 0.52 rg");
                DrawFitted("F1", PdfFont.Regular, 6.8, x + 5, _y - 11, boxWidth - 8, items[i].Label);
                _current.AppendLine("0.09 0.13 0.22 rg");
                DrawFitted("F2", PdfFont.Bold, 9.5, x + 5, _y - 25, boxWidth - 8, items[i].Value);
            }
            _current.AppendLine("0 0 0 rg");
            _y -= 40;
        }

        /// <summary>One line, in a smaller size when it is wider than its space.</summary>
        private void DrawFitted(string name, PdfFont font, double size, double x, double y, double maxWidth, string text)
        {
            var encoded = PdfFont.Encode(text);
            DrawText(_current, name, size * Math.Min(1, maxWidth / Math.Max(1, font.Width(encoded, size))), x, y, encoded);
        }

        public void AddTable(string[] headers, double[] widths, IReadOnlyList<string[]> rows)
        {
            void DrawHeader()
            {
                EnsureSpace(17 + CellLine + CellPadding);
                _current.AppendLine("0.93 0.95 0.97 rg");
                _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - 15:0.##} {ContentWidth:0.##} 16 re f"));
                _current.AppendLine("0.15 0.18 0.24 rg");
                var x = MarginX + 3;
                for (var i = 0; i < headers.Length; i++)
                {
                    DrawFitted("F2", PdfFont.Bold, 7.5, x, _y - 11, widths[i] - 5, headers[i]);
                    x += widths[i];
                }
                _y -= 17;
            }

            void ContinueOnNewPage()
            {
                StartNewPage();
                DrawHeader();
            }

            DrawHeader();
            var fullPage = TopY - 17 - BottomY;
            var zebra = false;
            foreach (var row in rows)
            {
                var cells = headers.Select((_, i) => PdfFont.Regular.Wrap(i < row.Length ? row[i] : "", CellSize, widths[i] - 5)).ToArray();
                var lines = cells.Max(c => c.Count);
                var height = lines * CellLine + CellPadding;
                if (_y - height < BottomY && height <= fullPage) ContinueOnNewPage();

                // A row taller than a page continues on the next one.
                for (var from = 0; from < lines;)
                {
                    var count = Math.Min(lines - from, (int)((_y - BottomY - CellPadding) / CellLine));
                    if (count < 1)
                    {
                        ContinueOnNewPage();
                        continue;
                    }

                    var partHeight = count * CellLine + CellPadding;
                    if (zebra)
                    {
                        _current.AppendLine("0.965 0.973 0.984 rg");
                        _current.AppendLine(FormattableString.Invariant($"{MarginX:0.##} {_y - partHeight + 1:0.##} {ContentWidth:0.##} {partHeight:0.##} re f"));
                    }

                    _current.AppendLine("0.12 0.14 0.18 rg");
                    var x = MarginX + 3;
                    for (var i = 0; i < cells.Length; i++)
                    {
                        for (var n = 0; n < count && from + n < cells[i].Count; n++)
                        {
                            if (cells[i][from + n].Length > 0)
                                DrawText(_current, "F1", CellSize, x, _y - 9 - n * CellLine, cells[i][from + n]);
                        }
                        x += widths[i];
                    }
                    _y -= partHeight;
                    from += count;
                }
                zebra = !zebra;
            }
        }

        public byte[] Build()
        {
            // Add footers with page numbers
            for (var i = 0; i < _pages.Count; i++)
            {
                var p = _pages[i];
                var number = $"Page {i + 1} of {_pages.Count}";
                var numberWidth = PdfFont.Regular.Width(number, 7.5);
                p.AppendLine("0.82 0.85 0.90 RG 0.5 w");
                p.AppendLine(FormattableString.Invariant($"{MarginX:0.##} 38 m {PageWidth - MarginX:0.##} 38 l S"));
                p.AppendLine("0.45 0.49 0.55 rg");
                var y = 28.0;
                foreach (var line in PdfFont.Regular.Wrap($"Tromba Portal — {_title} ({_generatedAt:yyyy-MM-dd})", 7.5, ContentWidth - numberWidth - 12))
                {
                    DrawText(p, "F1", 7.5, MarginX, y, line);
                    y -= 9;
                }
                DrawText(p, "F1", 7.5, PageWidth - MarginX - numberWidth, 28, number);
            }

            // PDF Object layout:
            // 1: Catalog, 2: Pages, 3: Helvetica (/F1), 4: Helvetica-Bold (/F2), 5: the logo
            // Then for each page i: (6 + 2*i) = Page object, (7 + 2*i) = Content stream
            var objects = new List<byte[]>();
            var pageObjNumbers = Enumerable.Range(0, _pages.Count).Select(i => 6 + 2 * i).ToList();

            objects.Add(Ascii("<< /Type /Catalog /Pages 2 0 R >>"));
            objects.Add(Ascii($"<< /Type /Pages /Kids [{string.Join(" ", pageObjNumbers.Select(n => $"{n} 0 R"))}] /Count {_pages.Count} >>"));
            objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
            objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
            objects.Add(Stream(ReportBrand.PdfLogoOnDark, FormattableString.Invariant(
                $"/Type /XObject /Subtype /Form /BBox [0 0 {ReportBrand.Width} {ReportBrand.Height}] ")));

            for (var i = 0; i < _pages.Count; i++)
            {
                objects.Add(Ascii(
                    FormattableString.Invariant(
                        $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PageWidth:0.##} {PageHeight:0.##}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> /XObject << /Logo 5 0 R >> >> /Contents {7 + 2 * i} 0 R >>")));
                objects.Add(Stream(_pages[i].ToString()));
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

        /// <summary>A compressed stream object. A report with thousands of rows would otherwise be many megabytes.</summary>
        private static byte[] Stream(string content, string entries = "")
        {
            using var data = new MemoryStream();
            using (var zlib = new ZLibStream(data, CompressionLevel.Optimal, leaveOpen: true)) zlib.Write(Ascii(content));
            return [.. Ascii($"<< {entries}/Length {data.Length} /Filter /FlateDecode >>\nstream\n"), .. data.ToArray(), .. Ascii("\nendstream")];
        }

        /// <summary>Draws text that <see cref="PdfFont.Encode"/> already encoded.</summary>
        private static void DrawText(StringBuilder sb, string font, double size, double x, double y, string encoded)
        {
            sb.AppendLine(FormattableString.Invariant($"BT /{font} {size:0.##} Tf {x:0.##} {y:0.##} Td ({EscapePdfString(encoded)}) Tj ET"));
        }

        private static string EscapePdfString(string input) =>
            input.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");

        private static byte[] Ascii(string text) => Encoding.Latin1.GetBytes(text);
    }
}
