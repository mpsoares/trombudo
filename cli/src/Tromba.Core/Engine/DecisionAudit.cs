using System.Globalization;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

/// <summary>One recorded risk decision: a license override, exception or custom tier, or a suppression.</summary>
public sealed class DecisionEntry
{
    public required string Kind { get; init; }
    public required string Rule { get; init; }
    public required string Decision { get; init; }
    public string? Reason { get; init; }
    public string? Author { get; init; }
    public string? Reference { get; init; }
    public string? ReviewBy { get; init; }
    public string? Expires { get; init; }
    public string? Source { get; init; }
    /// <summary>Package versions in the current inventory the rule covers; null when not checked.</summary>
    public int? Matches { get; init; }
    public List<string> Flags { get; } = [];
}

public sealed class DecisionAuditReport
{
    public required string ToolVersion { get; init; }
    public required string GeneratedAt { get; init; }
    public required string TargetPath { get; init; }
    public string? ConfigPath { get; init; }
    public required string Scope { get; init; }
    /// <summary>Distinct package versions in the inventory; null when no inventory was assessed.</summary>
    public int? Packages { get; init; }
    public List<DecisionEntry> Entries { get; } = [];
    public List<string> Notes { get; } = [];
    public bool HasExpired => Entries.Any(e => e.Flags.Contains(DecisionAudit.Expired) || e.Flags.Contains(DecisionAudit.ReviewOverdue));
}

/// <summary>Offline audit of the decisions recorded in project settings. No advisory lookups.</summary>
public static class DecisionAudit
{
    public const string Expired = "expired", ReviewOverdue = "review-overdue", ExpiringSoon = "expiring-soon",
        Undated = "undated", NoAuthor = "no-author", Stale = "stale";

    public static readonly string[] AllFlags = [Expired, ReviewOverdue, ExpiringSoon, Undated, NoAuthor, Stale];

    public static void Add(DecisionAuditReport report, RepoConfig cfg, IReadOnlyList<PackageOccurrence>? inventory,
        DateTimeOffset now, bool licenses, bool suppressions)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var pkgs = inventory?.Select(o => (o.Ecosystem, o.Name, o.ResolvedVersion)).Distinct().ToList();
        var configName = report.ConfigPath is null ? "config" : Path.GetFileName(report.ConfigPath);
        int? Count(Func<(string Eco, string Name, string Version), bool> match) => pkgs?.Count(match);

        void Add(DecisionEntry e, bool dated = true)
        {
            if (Day(e.Expires) is { } exp)
            {
                var days = exp.DayNumber - today.DayNumber;
                if (days < 0) e.Flags.Add(Expired);
                else if (days <= 30) e.Flags.Add(ExpiringSoon);
            }
            if (Day(e.ReviewBy) is { } review && review < today && !e.Flags.Contains(Expired)) e.Flags.Add(ReviewOverdue);
            if (dated && e.Expires is null && e.ReviewBy is null) e.Flags.Add(Undated);
            if (dated && e.Author is null) e.Flags.Add(NoAuthor);
            if (e.Matches == 0) e.Flags.Add(Stale);
            report.Entries.Add(e);
        }

        if (licenses)
        {
            foreach (var o in cfg.Licenses.Overrides)
                Add(new DecisionEntry
                {
                    Kind = "license-override", Rule = $"{o.Package}@{o.Version ?? "*"}", Decision = $"license {o.License} ({o.When})",
                    Reason = o.Reason, Author = Blank(o.Author), Reference = Blank(o.Reference), ReviewBy = Blank(o.ReviewBy),
                    Expires = Blank(o.Expires), Source = o.Catalog ?? configName,
                    Matches = Count(p => o.Matches(p.Eco, p.Name, p.Version)),
                });
            foreach (var a in cfg.Licenses.Allow ?? [])
                Add(new DecisionEntry
                {
                    Kind = "license-exception", Rule = a.Package.Trim(), Decision = "exempt from license policy",
                    Reason = Blank(a.Reason), Author = Blank(a.Author), Expires = Blank(a.Expires), Source = configName,
                    Matches = Count(p => SamePackage(a.Package, p.Eco, p.Name)),
                });
            if (cfg.Licenses.Tiers is { Count: > 0 } tiers)
            {
                // Tiers classify license ids, so match them against the curated licenses of the inventory.
                var resolved = inventory is null ? null
                    : LicenseInventory.Build(inventory, [], false, cfg.Licenses, now: now).Packages.Select(p => Tokens(p.License)).ToList();
                foreach (var (id, tier) in tiers)
                    Add(new DecisionEntry
                    {
                        Kind = "license-tier", Rule = id.Trim(), Decision = $"tier {tier.Trim().ToLowerInvariant()}",
                        Matches = resolved?.Count(t => t.Contains(id.Trim())),
                    }, dated: false);
            }
        }

        if (suppressions)
        {
            var source = cfg.SuppressionsFile ?? configName;
            foreach (var s in cfg.Suppressions)
            {
                var pkg = Blank(s.Package);
                Add(new DecisionEntry
                {
                    Kind = "suppression", Rule = pkg is null ? s.Id.Trim() : $"{s.Id.Trim()} in {pkg}",
                    Decision = Blank(s.Kind)?.ToLowerInvariant() ?? "risk-accepted", Reason = Blank(s.Reason), Author = Blank(s.Author),
                    Expires = Blank(s.Expires), Source = source,
                    Matches = pkg is null ? null : Count(p => SamePackage(pkg, p.Eco, p.Name)),
                });
            }
            foreach (var s in cfg.Integrations.Trivy.Suppressions)
                Add(new DecisionEntry
                {
                    Kind = "trivy-suppression", Rule = $"trivy/{s.Category.Trim().ToLowerInvariant()} {s.Rule.Trim()} ({s.Target.Trim()})",
                    Decision = Blank(s.Kind)?.ToLowerInvariant() ?? "risk-accepted", Reason = Blank(s.Reason), Author = Blank(s.Author),
                    Expires = Blank(s.Expires), Source = source,
                });
            if (report.Entries.Any(e => e.Kind.EndsWith("suppression", StringComparison.Ordinal) && e.Matches is null))
                report.Notes.Add("Suppressions without a package, and Trivy suppressions, need advisory data to check for matches. "
                    + "Run 'tromba scan --format suppressions-html' for applied and unmatched status.");
        }
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static DateOnly? Day(string? s) =>
        DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

    private static HashSet<string> Tokens(string license) =>
        license.Split([' ', '(', ')'], StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Exact package match: "name" or "ecosystem:name", case-insensitive, as suppressions and license exceptions match.</summary>
    private static bool SamePackage(string rule, string eco, string name)
    {
        var pat = rule.Trim();
        var colon = pat.IndexOf(':', StringComparison.Ordinal);
        return colon > 0
            ? eco.Equals(pat[..colon].Trim(), StringComparison.OrdinalIgnoreCase) && name.Equals(pat[(colon + 1)..].Trim(), StringComparison.OrdinalIgnoreCase)
            : name.Equals(pat, StringComparison.OrdinalIgnoreCase);
    }
}
