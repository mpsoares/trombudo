using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using NuGet.Versioning;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

internal sealed record AffectedComponent(Guid FindingId, Guid ComponentId, string Path, string Name, bool IsDirect);

/// <summary>What a ticket says about findings, as plain text. Each provider escapes it for its own format.</summary>
internal static class WorkItemText
{
    public static async Task<List<FindingSla?>> LoadSlasAsync(TrombaDbContext db, IReadOnlyCollection<Finding> findings, CancellationToken ct)
    {
        var history = await SlaHistory.LoadAsync(db, ct, [.. findings.Select(f => f.Id)]);
        var now = DateTimeOffset.UtcNow;
        return [.. findings.Select(f => history.Evaluate(f.Id, f.ProjectId, f.Project.CriticalityTier, f.Severity, f.IsKev,
            f.Reachability, f.Status, f.FirstSeenAt, now))];
    }

    /// <summary>The earliest deadline as the portal shows it now. It can move later, so the text says when it was read.</summary>
    public static string? Sla(IEnumerable<FindingSla?> slas)
    {
        var all = slas.ToList();
        var next = all.Where(s => s is { DueAt: not null, Status: SlaStatus.OnTrack or SlaStatus.AtRisk or SlaStatus.Breached })
            .MinBy(s => s!.DueAt);
        var due = next?.DueAt?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        return next is not null
            ? $"{due}{(next.Status == SlaStatus.Breached ? ", already overdue" : "")} (SLA when this ticket was created)"
            : all.Any(s => s?.Status == SlaStatus.Paused) ? "SLA paused by a suppression when this ticket was created" : null;
    }

    public static Task<List<AffectedComponent>> LoadComponentsAsync(TrombaDbContext db, Guid[] findingIds, CancellationToken ct) =>
        db.FindingComponents.AsNoTracking()
            .Where(c => findingIds.Contains(c.FindingId) && c.Component.Status == ComponentStatus.Active)
            .Select(c => new AffectedComponent(c.FindingId, c.ComponentId, c.Component.Path, c.Component.Name, c.IsDirect))
            .ToListAsync(ct);

    public static (List<string> Names, int More) Components(IEnumerable<AffectedComponent> affected)
    {
        const int shown = 10;
        var components = affected.GroupBy(c => c.ComponentId)
            .Select(g => g.OrderByDescending(c => c.IsDirect).First())
            .OrderByDescending(c => c.IsDirect).ThenBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return ([.. components.Take(shown).Select(c => (c.Path.Length > 0 ? c.Path : c.Name) + (c.IsDirect ? " (direct)" : ""))],
            Math.Max(0, components.Count - shown));
    }

    /// <summary>Names one version only when it is known to cover every finding that has a fix.</summary>
    public static string Fix(IReadOnlyCollection<Finding> findings)
    {
        var fixes = findings.Select(f => f.FixedVersion?.Trim()).OfType<string>().Where(v => v.Length > 0).ToList();
        if (fixes.Count == 0) return "No fixed version reported";

        var parsed = fixes.Select(v => (Text: v, Version: NuGetVersion.TryParse(v, out var version) ? version : null)).ToList();
        var text = parsed.All(v => v.Version is not null)
            ? "Upgrade to " + parsed.MaxBy(v => v.Version!, VersionComparer.VersionRelease).Text
            : "Fixed versions reported: " + string.Join(", ", fixes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        var open = findings.Count - fixes.Count;
        return text + (open > 0 ? $". {open} of {findings.Count} findings {(open == 1 ? "has" : "have")} no fixed version yet" : "");
    }

    /// <summary>The findings of a shared ticket by package, the most urgent first.</summary>
    public static List<List<Finding>> ByPackage(IEnumerable<Finding> findings) =>
        [.. findings.GroupBy(f => f.PackageId)
            .Select(g => g.OrderByDescending(f => f.IsKev).ThenByDescending(f => f.Severity).ThenByDescending(f => f.EpssScore ?? 0)
                .ThenBy(f => f.ExternalId, StringComparer.Ordinal).ToList())
            .OrderByDescending(g => g[0].IsKev).ThenByDescending(g => g.Max(f => f.Severity)).ThenBy(g => g[0].Package.Name, StringComparer.Ordinal)];

    // Identifiers come from uploaded scans, so only a complete, known shape becomes part of a link.
    public static (string Label, string Url)[] AdvisoryLinks(string id)
    {
        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        if (Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z", options))
        {
            var cve = id.ToUpperInvariant();
            return [("NVD", $"https://nvd.nist.gov/vuln/detail/{cve}"), ("GitHub", $"https://github.com/advisories?query={cve}"),
                ("OSV", $"https://osv.dev/vulnerability/{cve}")];
        }
        if (Regex.IsMatch(id, @"\AGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\z", options))
        {
            var ghsa = "GHSA-" + id[5..].ToLowerInvariant();
            return [("GitHub", $"https://github.com/advisories/{ghsa}"), ("OSV", $"https://osv.dev/vulnerability/{ghsa}")];
        }
        return [];
    }

    /// <summary>Whether a finding meets the project's rules for automatic tickets.</summary>
    public static bool Qualifies(Finding finding, string eventType, FindingSeverity minSeverity, bool onKev, decimal epssThreshold) =>
        finding.Severity >= minSeverity
        || (onKev && (finding.IsKev || eventType == DomainEventTypes.KnownExploited))
        || (finding.EpssScore is { } epss && epss >= epssThreshold);

    /// <summary>Tickets are also created by background jobs, which have no request to take the portal's address from.</summary>
    public static string? PortalBaseUrl(IConfiguration configuration) =>
        string.IsNullOrWhiteSpace(configuration["Portal:PublicUrl"]) ? null : PortalAddress.From(configuration);
}
