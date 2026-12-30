using System.Text;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// The text of GitHub issues. A public repository gets a reduced text: advisory, package and remediation, or for an AI
/// finding its severity, category and location. Everything internal stays out of it.
/// </summary>
internal static class GitHubIssueText
{
    private const int MaxTitle = 250;
    // GitHub documents no limit for the text of an issue. Its web form refuses more than 65536 characters.
    private const int MaxBody = 60_000;

    public static (string Title, string Body) Finding(Finding finding, IEnumerable<FindingSla?> slas, IEnumerable<AffectedComponent> components,
        string? portal, bool isPublic)
    {
        var package = $"{finding.Package.Name}@{finding.Package.Version}";
        var body = new StringBuilder();
        if (!isPublic) Line(body, "Project", $"{Safe(finding.Project.Name)} \\({Safe(finding.Project.Slug)}\\)");
        Line(body, "Package", $"{Safe(finding.Package.Ecosystem)}: {Safe(package)}");
        Line(body, isPublic ? "Advisory" : "Finding", $"{Safe(finding.ExternalId)}{(isPublic ? "" : $" ({finding.Type})")}{Links(finding.ExternalId)}");
        if (!isPublic)
        {
            Line(body, "Severity", $"{finding.Severity}{(finding.IsKev ? " (CISA KEV)" : "")}");
            Line(body, "EPSS", finding.EpssScore is { } epss ? $"{epss * 100m:F2}%" : "N/A");
        }
        Line(body, "Fix", Safe(WorkItemText.Fix([finding])));
        if (isPublic) return (Title($"[Tromba] {finding.ExternalId} in {package}"), Cap(body));

        AppendSla(body, slas);
        AppendComponents(body, components);
        if (portal is not null) body.AppendLine().AppendLine($"[Open this finding in Tromba Portal]({portal}/findings?finding={finding.Id})");
        return (Title($"[Tromba] {finding.Severity}: {finding.ExternalId} in {package} ({finding.Project.Slug})"), Cap(body));
    }

    public static (string Title, string Body) Shared(List<Finding> findings, IReadOnlyDictionary<Guid, FindingSla?> slas,
        ILookup<Guid, AffectedComponent> components, string? portal, bool isPublic)
    {
        var project = findings[0].Project;
        var packages = WorkItemText.ByPackage(findings);
        var scope = $"{findings.Count} findings in {packages.Count} package{(packages.Count == 1 ? "" : "s")}";
        var body = new StringBuilder();
        if (!isPublic)
        {
            Line(body, "Project", $"{Safe(project.Name)} \\({Safe(project.Slug)}\\)");
            // The earliest deadline of all findings comes first, because it is the deadline of the ticket.
            AppendSla(body, slas.Values);
        }
        body.AppendLine($"{scope}. Close this issue when all of them are fixed.");
        foreach (var group in packages)
        {
            var package = group[0].Package;
            body.AppendLine().AppendLine($"### {Safe(package.Ecosystem)}: {Safe($"{package.Name}@{package.Version}")}").AppendLine();
            Line(body, "Fix", Safe(WorkItemText.Fix(group)));
            if (!isPublic)
            {
                AppendSla(body, group.Select(f => slas[f.Id]));
                AppendComponents(body, group.SelectMany(f => components[f.Id]));
            }
            foreach (var f in group)
            {
                var details = isPublic ? "" : $" ({f.Type}): {f.Severity}{(f.IsKev ? " (CISA KEV)" : "")}{(f.EpssScore is { } score ? $", EPSS {score * 100m:F2}%" : "")}";
                var link = isPublic || portal is null ? "" : $" · [Open in Tromba Portal]({portal}/findings?finding={f.Id})";
                body.AppendLine($"- **{Safe(f.ExternalId)}**{details}{Links(f.ExternalId)}{link}");
            }
        }
        return (Title(isPublic ? $"[Tromba] {scope}" : $"[Tromba] {findings.Max(f => f.Severity)}: {scope} ({project.Slug})"), Cap(body));
    }

    public static (string Title, string Body) Advisory(SystemAdvisory advisory, string? portal, bool isPublic)
    {
        var body = new StringBuilder();
        var links = string.Concat(advisory.Aliases.Prepend(advisory.ExternalId).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(id => (Source: SystemAdvisoryIds.ReferenceSourceName(id), Url: SystemAdvisoryIds.ReferenceUrl(id)))
            .Where(l => l.Source is not null && l.Url is not null && Uri.TryCreate(l.Url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps)
            .Select(l => $" · [{Safe(l.Source!)}]({new Uri(l.Url!).AbsoluteUri.Replace(")", "%29", StringComparison.Ordinal).Replace("(", "%28", StringComparison.Ordinal)})"));
        Line(body, "Advisory", Safe(advisory.ExternalId) + links);
        var product = string.Join(' ', new[] { advisory.Vendor, advisory.Product }.Where(v => !string.IsNullOrWhiteSpace(v)));
        if (isPublic)
        {
            if (product.Length > 0) Line(body, "Product", Safe(product));
            Line(body, "Remediation", "Check which version is in use against the advisory and update it.");
            return (Title($"[Tromba] {advisory.ExternalId}{(product.Length > 0 ? $" in {product}" : "")}"), Cap(body));
        }

        Line(body, "Matched watchlist keyword", Safe(advisory.MatchedKeyword));
        Line(body, "Severity", $"{advisory.Severity}{(advisory.CvssScore is { } cvss ? $" (CVSS {cvss:0.0})" : "")}{(advisory.IsKev ? " (known exploited)" : "")}");
        Line(body, "Sources", Safe(string.Join(", ", advisory.Sources)));
        if (product.Length > 0) Line(body, "Product", Safe(product));
        if (!string.IsNullOrWhiteSpace(advisory.AffectedVersions)) Line(body, "Affected versions", Safe(advisory.AffectedVersions, 2000));
        Line(body, "Title", Safe(advisory.Title, 1000));
        if (!string.IsNullOrWhiteSpace(advisory.Summary)) body.AppendLine().AppendLine(PrCommentSanitizer.SanitizeBlock(advisory.Summary, 8000));
        body.AppendLine().AppendLine(advisory.VersionMatch == SystemAdvisoryVersionMatch.Confirmed
            ? "_Affected versions overlapped the configured watchlist version scope. Verify your exact deployment before remediation._"
            : "_Watchlist advisories are matched by product name, so verify whether the version in use is affected._");
        if (portal is not null) body.AppendLine().AppendLine($"[Open Product Watchlist in Tromba Portal]({portal}/watchlist)");
        return (Title($"[Tromba Watchlist] {advisory.Severity}: {advisory.ExternalId} ({advisory.MatchedKeyword})"), Cap(body));
    }

    public sealed record ReviewContext(string ProjectName, string ProjectSlug, string? PullRequestId, string SourceBranch, string TargetBranch, string CommitSha);

    /// <summary>Never holds the snippet, the explanation or the suggested fix, whatever the repository's visibility.</summary>
    public static (string Title, string Body) AiFinding(AiReviewFinding finding, ReviewContext? context, string? portal, bool isPublic)
    {
        var body = new StringBuilder();
        if (!isPublic && context is not null)
        {
            Line(body, "Project", $"{Safe(context.ProjectName)} \\({Safe(context.ProjectSlug)}\\)");
            var branches = $"{Safe(context.SourceBranch)} → {Safe(context.TargetBranch)}";
            Line(body, "Pull request", $"{(string.IsNullOrWhiteSpace(context.PullRequestId) ? branches : $"{Safe(context.PullRequestId)} \\({branches}\\)")} · Commit {Safe(context.CommitSha[..Math.Min(8, context.CommitSha.Length)])}");
        }
        Line(body, "Severity", Safe(finding.Severity));
        Line(body, "Category", Safe(finding.Category));
        if (!isPublic)
        {
            Line(body, "Confidence", Safe(finding.Confidence));
            if (!string.IsNullOrWhiteSpace(finding.CweId)) Line(body, "CWE", Safe(finding.CweId));
            if (!string.IsNullOrWhiteSpace(finding.RelatedPackage)) Line(body, "Related package", Safe(finding.RelatedPackage));
            if (!string.IsNullOrWhiteSpace(finding.RelatedAdvisoryId)) Line(body, "Related advisory", Safe(finding.RelatedAdvisoryId));
        }
        Line(body, "Location", $"{Safe(finding.FilePath, 1000)}:{finding.StartLine}-{finding.EndLine}");
        if (isPublic) return (Title($"[Tromba AI Review] {finding.Severity}: {finding.Category}"), Cap(body));

        Line(body, "Title", Safe(finding.Title, 1000));
        if (!string.IsNullOrWhiteSpace(finding.TriagedBy)) Line(body, "Confirmed by", Safe(finding.TriagedBy));
        if (!string.IsNullOrWhiteSpace(finding.TriageNote)) Line(body, "AppSec note", Safe(finding.TriageNote, 3000));
        body.AppendLine().AppendLine("_Advisory AI review finding, confirmed by a person. Code and model explanations are only in Tromba Portal._");
        if (portal is not null) body.AppendLine().AppendLine($"[Inspect finding in Tromba Portal]({portal}/projects/{finding.ProjectId:D}/ai-reviews/{finding.LastReviewId:D})");
        return (Title($"[Tromba AI Review] {finding.Severity}: {finding.Title}"), Cap(body));
    }

    public static (string Title, string Body) Incident(IncidentNotice notice, IEnumerable<FindingSla?> slas, bool isPublic)
    {
        var body = new StringBuilder();
        body.AppendLine(isPublic
            ? $"Check whether {Safe(notice.Subject)} affects the packages below and update them."
            : $"Verify exposure to {Safe(notice.Subject)} and review mitigations.").AppendLine();
        if (!isPublic)
        {
            Line(body, "Project", Safe(notice.ProjectSlug));
            Line(body, "Owner", Safe(notice.Owner));
            Line(body, "Tier", Safe(notice.Tier));
            AppendSla(body, slas);
        }
        foreach (var package in notice.Packages) body.AppendLine($"- {Safe(package)}");
        return (Title($"[Tromba] Investigate {notice.Subject}{(isPublic ? "" : $" ({notice.ProjectSlug})")}"), Cap(body));
    }

    private static void Line(StringBuilder body, string label, string value) => body.AppendLine($"**{label}:** {value}").AppendLine();

    private static void AppendSla(StringBuilder body, IEnumerable<FindingSla?> slas)
    {
        if (WorkItemText.Sla(slas) is { } text) Line(body, "Fix by", text);
    }

    private static void AppendComponents(StringBuilder body, IEnumerable<AffectedComponent> affected)
    {
        var (names, more) = WorkItemText.Components(affected);
        if (names.Count > 0) Line(body, "Components", string.Join(", ", names.Select(n => Safe(n))) + (more > 0 ? $" and {more} more" : ""));
    }

    private static string Links(string id) => string.Concat(WorkItemText.AdvisoryLinks(id).Select(l => $" · [{l.Label}]({l.Url})"));

    private static string Safe(string text, int max = 500) => PrCommentSanitizer.SanitizeInline(text, max);

    // GitHub shows a title as plain text, so nothing is escaped in it.
    private static string Title(string text)
    {
        var clean = string.Concat(PrCommentSanitizer.RedactSecrets(text).Select(c => char.IsControl(c) ? ' ' : c));
        return clean.Length <= MaxTitle ? clean : clean[..(char.IsHighSurrogate(clean[MaxTitle - 1]) ? MaxTitle - 1 : MaxTitle)];
    }

    private static string Cap(StringBuilder body)
    {
        var text = body.ToString().Replace("\r\n", "\n", StringComparison.Ordinal);
        if (text.Length <= MaxBody) return text;
        return text[..text.LastIndexOf('\n', MaxBody)] + "\n\n_This list is longer than an issue can hold. Tromba Portal has all of it._\n";
    }
}
