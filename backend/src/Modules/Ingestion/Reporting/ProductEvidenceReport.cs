using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// Writes <see cref="ProductEvidence"/> as JSON, HTML or PDF. HTML and PDF show the same blocks, so they never disagree. It is not a report
/// of the reports workspace: those are kept as files, and the texts of cases describe holes that may still be open.
/// </summary>
internal sealed partial class ProductEvidenceReport(TrombaPortal.Infrastructure.RegionalDefaults? locale)
{
    private abstract record Block;
    private sealed record Heading(string Text) : Block;
    private sealed record Paragraph(string Text, bool IsMuted = false) : Block;
    /// <param name="Widths">For the PDF. Together 515 points.</param>
    private sealed record Table(string[] Headers, double[] Widths, List<string[]> Rows) : Block;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    public static byte[] Render(ProductEvidence evidence, string format, TrombaPortal.Infrastructure.RegionalDefaults? locale = null) =>
        new ProductEvidenceReport(locale).RenderDocument(evidence, format);

    private byte[] RenderDocument(ProductEvidence evidence, string format) => format switch
    {
        ReportFormats.Json => JsonSerializer.SerializeToUtf8Bytes(evidence, Json),
        ReportFormats.Html => Encoding.UTF8.GetBytes(Html(evidence)),
        ReportFormats.Pdf => Pdf(evidence),
        _ => throw new ArgumentOutOfRangeException(nameof(format))
    };

    private string Title(ProductEvidence e) => locale?.Language == "pt-PT" ? $"Regulamento de Ciberresiliência: provas de {e.ProductName}" : $"Cyber Resilience Act: evidence for {e.ProductName}";
    private string Subtitle(ProductEvidence e) => locale?.Language == "pt-PT"
        ? $"Período UTC: {Date(e.From)} a {Date(e.To)}   |   Gerado: {Time(e.GeneratedAt)}   |   Por: {e.GeneratedBy}"
        : $"Period: {Date(e.From)} to {Date(e.To)}   |   Generated: {Time(e.GeneratedAt)}   |   By: {e.GeneratedBy}";

    private byte[] Pdf(ProductEvidence e)
    {
        var doc = new PdfDocumentBuilder(Title(e), e.GeneratedAt);
        doc.AddBanner(Title(e), Subtitle(e));
        var blocks = Blocks(e).ToList();
        if (!Texts(blocks).Append(Title(e)).Append(Subtitle(e)).All(PdfFont.CanShow))
            doc.AddMutedLine("Some letters in this report do not exist in the font of the PDF and were replaced. The HTML and JSON versions have the exact text.");
        foreach (var block in blocks)
        {
            switch (block)
            {
                case Heading h:
                    doc.AddGap(6);
                    doc.AddSectionHeading(h.Text);
                    break;
                case Paragraph { IsMuted: true } p:
                    doc.AddMutedLine(p.Text);
                    break;
                case Paragraph p:
                    doc.AddBodyLine(p.Text);
                    break;
                case Table t:
                    doc.AddTable(t.Headers, t.Widths, t.Rows);
                    doc.AddGap(4);
                    break;
            }
        }
        return doc.Build();
    }

    private static IEnumerable<string> Texts(IEnumerable<Block> blocks) => blocks.SelectMany(b => b switch
    {
        Heading h => [h.Text],
        Paragraph p => [p.Text],
        Table t => t.Rows.SelectMany(r => r),
        _ => Enumerable.Empty<string>()
    });

    private string Html(ProductEvidence e)
    {
        static string H(string text) => WebUtility.HtmlEncode(text);
        var html = new StringBuilder($"<!DOCTYPE html><html lang=\"{(locale?.Language == "pt-PT" ? "pt-PT" : "en")}\"><head><meta charset=\"utf-8\"/>\n<title>{H(Title(e))}</title>\n{ReportRenderers.HtmlStyle}\n");
        html.Append("<style> p, td { white-space:pre-wrap; overflow-wrap:anywhere; } .muted { color:var(--muted); } </style></head><body>\n");
        html.Append($"<div class=\"header\">{ReportBrand.LogoOnDark}<h1>{H(Title(e))}</h1><div class=\"meta\">{H(Subtitle(e))}</div></div>\n");
        foreach (var block in Blocks(e))
        {
            switch (block)
            {
                case Heading h:
                    html.Append($"<h2>{H(h.Text)}</h2>\n");
                    break;
                case Paragraph p:
                    html.Append($"<p{(p.IsMuted ? " class=\"muted\"" : "")}>{H(p.Text)}</p>\n");
                    break;
                case Table t:
                    html.Append($"<table><thead><tr>{string.Concat(t.Headers.Select(x => $"<th>{H(x)}</th>"))}</tr></thead><tbody>\n");
                    foreach (var row in t.Rows) html.Append($"<tr>{string.Concat(row.Select(x => $"<td>{H(x)}</td>"))}</tr>\n");
                    html.Append("</tbody></table>\n");
                    break;
            }
        }
        return html.Append("</body></html>\n").ToString();
    }

    private IEnumerable<Block> Blocks(ProductEvidence e)
    {
        yield return new Paragraph($"The period chooses which releases, cases and approvals are listed. What the report says about them is as of {Time(e.GeneratedAt)}. "
            + $"Outside the period, and not listed: {Count(e.OtherReleases, "release")} and {Count(e.OtherCases, "case")}.");
        yield return new Heading("What this report does not contain");
        foreach (var missing in e.NotContained) yield return new Paragraph($"• {missing}");

        yield return new Heading("Product");
        yield return new Paragraph($"{e.ProductName}, made by {e.Manufacturer}");
        yield return new Paragraph($"Covered by the Cyber Resilience Act: {Scope(e.Scope)}{(e.ScopeReason is { } reason ? $". Reason: {reason}" : "")}");
        yield return new Paragraph($"Available in: {List(e.MemberStates, "no EU country was given")}");
        yield return new Paragraph($"Built from these projects now: {List(e.Projects, "none")}");

        yield return new Heading($"Releases ({e.Releases.Length})");
        yield return new Paragraph("Releases that came out by the end of the period and were still supported in it.", true);
        if (e.Releases.Length == 0) yield return new Paragraph("None.");
        else
        {
            yield return new Table(["Version", "Released", "Supported until", "Kept until", "Last check for vulnerabilities", "Notes"], [70, 52, 62, 52, 88, 191],
                [.. e.Releases.Select(r => new[] { r.Version, Date(r.ReleasedOn), Date(r.SupportEndsOn), Date(r.KeptUntil), r.CheckedAt is { } at ? Time(at) : "Not checked yet", Notes(r) })]);
            yield return new Paragraph("The SBOM that the portal keeps for each project of a release. The SHA-256 proves that a copy is still the same file.", true);
            yield return new Table(["Version", "Project", "Packages", "From", "SHA-256 of the SBOM"], [55, 70, 42, 73, 275],
                [.. e.Releases.SelectMany(r => r.Sboms.Select(s => new[] { r.Version, s.ProjectName, Number(s.Packages) + (s.IsPartial ? " (has gaps)" : ""),
                    s.UploadFileName is { } file ? $"File {file}" : $"Commit {s.CommitSha ?? "unknown"}", s.SbomSha256 }))]);
            if (e.Releases.SelectMany(r => r.Sboms).Any(s => s.UploadSha256 is not null))
                yield return new Table(["Version", "Project", "File that was uploaded", "SHA-256 of that file, which the portal did not keep"], [55, 70, 115, 275],
                    [.. e.Releases.SelectMany(r => r.Sboms.Where(s => s.UploadSha256 is not null).Select(s => new[] { r.Version, s.ProjectName, s.UploadFileName ?? "", s.UploadSha256! }))]);
        }

        yield return new Heading($"Known vulnerabilities in these releases ({e.Vulnerabilities.Length})");
        if (e.Releases.Count(r => r.CheckedAt is null) is > 0 and var unchecked_)
            yield return new Paragraph($"{Count(unchecked_, "release")} not checked yet, so this list is not complete.");
        yield return new Paragraph("A release cannot be fixed, only followed by another. So the last column names the first later release that does not have the vulnerability any more. "
            + "It counts only if it was checked, was not withdrawn, has no gaps and has the same projects. What is said about a withdrawn release is from its last check.", true);
        yield return e.Vulnerabilities.Length == 0 ? new Paragraph(e.Releases.Any(r => r.CheckedAt is not null) ? "None found." : "Unknown, because no listed release was checked.")
            : new Table(["Vulnerability", "Found in", "Later release"], [110, 315, 90], [.. e.Vulnerabilities.Select(v => new[]
            {
                v.AdvisoryId + (v.Ids.Where(id => id != v.AdvisoryId).ToArray() is { Length: > 0 } others ? $"\nAlso {string.Join(", ", others)}" : ""),
                $"Package from {v.Ecosystem}\n" + string.Join('\n', v.FoundIn.GroupBy(f => f with { Release = "", IsWithdrawn = false }).Select(g => Found(v.PackageName, g.Key, [.. g]))),
                v.FirstReleaseWithout is { } later ? $"Not in {later.Version} ({Date(later.ReleasedOn)})" : v.IsReported ? "No later release without it"
                    : v.FoundIn.All(f => f.IsWithdrawn) ? "Only in withdrawn releases" : "No longer reported by the last check"
            })]);

        yield return new Heading($"Cases ({e.Cases.Length})");
        yield return new Paragraph("Exploited vulnerabilities and severe incidents that were open in the period.", true);
        if (e.Cases.Length == 0) yield return new Paragraph("None.");
        foreach (var block in e.Cases.SelectMany(Case)) yield return block;

        yield return new Heading($"Accepted vulnerabilities ({e.Approvals.Length})");
        yield return new Paragraph("Approvals that were in effect in the period, for the projects of the product and its releases or for the whole company. One for the whole company "
            + "can concern a package that this product does not have.", true);
        yield return e.Approvals.Length == 0 ? new Paragraph("None.")
            : new Table(["What", "Where", "Reason", "Justification", "Approved", "Until"], [92, 65, 62, 156, 80, 60],
                [.. e.Approvals.Select(a => new[] { $"{a.TargetType} {a.Target}", a.ProjectName ?? "Whole company", Words(a.Reason.ToString()),
                    a.Justification + (a.ApprovalComment is { } comment ? $"\nComment on approval: {comment}" : "") + $"\nRequested by {a.RequestedBy}",
                    $"{a.ApprovedBy ?? "Unknown"}, {(a.ApprovedAt is { } at ? Time(at) : "time not recorded")}", Time(a.ExpiresAt) + (a.HasEnded ? " (ended)" : "") })]);
    }

    private IEnumerable<Block> Case(EvidenceCase c)
    {
        yield return new Heading($"Case {c.Number}: {c.Title}");
        yield return new Paragraph($"{(c.Kind == CraCaseKind.SevereIncident ? "Severe incident" : "Exploited vulnerability")}{(c.AdvisoryId is { } id ? $", {id}" : "")}. "
            + $"Opened {Time(c.OpenedAt)}. {(c.ClosedAt is { } closed ? $"Closed {Time(closed)}." : "Not closed.")}");
        yield return new Paragraph($"Decision: {Decision(c)}");
        if (c.DecisionNote is { } note) yield return new Paragraph($"Note: {note}");
        if (c.AwareAt is { } aware) yield return new Paragraph($"The company became aware: {Time(aware)}");
        if (c.MeasureAvailableAt is { } measure) yield return new Paragraph($"Users could get a fix or mitigation: {Time(measure)}");
        if (c.Steps.Length > 0)
            yield return new Table(["Step", "State", "Due", "Done", "Reference, or why not"], [120, 95, 85, 85, 130],
                [.. c.Steps.Select(s => new[] { CraClock.Label(s.Step), State(s), s.Deadline is { } due ? Time(due) : "", s.DoneAt is { } done ? Time(done) : "", s.Reference ?? s.NotDoneReason ?? "" })]);
        foreach (var field in c.Fields) yield return new Paragraph($"{field.Label}: {field.Value}");
        foreach (var step in c.Steps.Where(s => s.Text is not null)) yield return new Paragraph($"{CraClock.Label(step.Step)}, the text as it was recorded:\n{step.Text}");
        if (c.History.Length > 0)
            yield return new Table(["Time", "Who", "Change", "Reason", "From and to"], [62, 85, 68, 90, 210],
                [.. c.History.Select(h => new[] { Time(h.At), h.By, Words(h.Action), h.Reason ?? "", string.Join('\n', h.Changes.Select(Change)) })]);
    }

    /// <summary>Releases for which the same is true share one line. None is left out.</summary>
    private string Found(string package, EvidenceFound what, EvidenceFound[] releases) =>
        $"{package} {what.PackageVersion} in {what.ProjectName}{(what.IsDevOnly ? " (only for development or tests)" : "")}: {what.Severity}{(what.IsKev ? ", known to be exploited" : "")}, {(what.FixedVersion is { } version ? $"fixed in {version}" : "no fixed version known")}, "
        + $"first seen {Time(what.FirstSeenAt)}{(what.IsReported ? "" : ", no longer reported by the last check")}. "
        + $"Release{(releases.Length == 1 ? "" : "s")} {string.Join(", ", releases.Select(f => f.Release + (f.IsWithdrawn ? " (withdrawn)" : "")))}";

    private string Notes(EvidenceRelease r) => string.Join(". ", new[]
    {
        r.WithdrawnAt is { } at ? $"Withdrawn {Time(at)}: {r.WithdrawnReason}" : null,
        r.Sboms.Any(s => s.IsPartial) ? "Has gaps in the list of packages" : null,
        r.IsSubstantialModification ? "Substantial modification" : null,
        r.SupportReason is { } reason ? $"Reason for the support period: {reason}" : null,
        $"Recorded by {r.CreatedBy}, {Time(r.CreatedAt)}"
    }.OfType<string>());

    private static string Decision(EvidenceCase c) => c.Decision switch
    {
        null => "none yet",
        CraDecision.Reportable => "has to be reported",
        CraDecision.Voluntary => "reported voluntarily",
        _ => "does not have to be reported. Reason: " + c.DecisionReason switch
        {
            CraNotReportableReason.NotExploitedInProduct => "not exploited in the product",
            CraNotReportableReason.CodeNotReachable => "the product does not reach the vulnerable code",
            CraNotReportableReason.KnownBefore => "the company knew of the exploitation before 2026-09-11",
            CraNotReportableReason.ProductOutOfScope => "the product is out of scope",
            _ => "another one, see the note"
        }
    };

    private static string State(EvidenceStep s) => s.State switch
    {
        CraStepState.Done => s.Deadline is null ? "Done" : "Done in time",
        CraStepState.WaitingForMeasure => "Waiting for a fix or mitigation",
        CraStepState.WaitingForNotification => "Waiting for the 72-hour notification",
        CraStepState.CheckMeasureTime => "Time of the fix is before the company became aware",
        _ => Words(s.State.ToString())
    };

    private static string Scope(ProductScope scope) => scope switch { ProductScope.InScope => "yes", ProductScope.OutOfScope => "no", _ => "not decided, so it is treated as covered" };

    private string Change(EvidenceChange c)
    {
        // Only these hold times. A typed text that looks like one stays as it is.
        string Show(string? value) => value is null ? "nothing"
            : c.Field.EndsWith("At", StringComparison.Ordinal) && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, out var at) ? Time(at) : value;
        return $"{string.Join(", ", c.Field.Split('.').Select(Words))}: from {Show(c.From)} to {Show(c.To)}";
    }

    private static string Words(string name) => WordStart().Replace(name, m => $" {m.Value.ToLowerInvariant()}");
    private static string List(string[] items, string none) => items.Length == 0 ? none : string.Join(", ", items);
    private static string Count(int count, string what) => $"{Number(count)} {what}{(count == 1 ? "" : "s")}";
    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
    private static string Date(DateOnly date) => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    private string Time(DateTimeOffset at) => locale?.Timestamp(at) ?? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    [GeneratedRegex("(?<=[a-z])[A-Z]")]
    private static partial Regex WordStart();
}
