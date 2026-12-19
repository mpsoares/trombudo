using System.Text;
using Tromba.Config;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Render;

namespace Tromba.Feeds;

/// <summary>Group exact versions across projects. A baseline only annotates the restored inventory.</summary>
public sealed class ApprovalRequests
{
    private sealed class Entry(PackageCoordinate package)
    {
        public PackageCoordinate Package { get; } = package;
        public SortedSet<string> Current { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> Reasons { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> Paths { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> Previous { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> ParentContext { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> Risks { get; } = new(StringComparer.Ordinal);
        public bool Direct { get; set; }
        public bool Transitive { get; set; }
        public string License { get; set; } = "UNKNOWN";
    }

    private readonly Dictionary<PackageCoordinate, Entry> _entries = [];
    private readonly SortedSet<string> _review = new(StringComparer.Ordinal);
    private readonly bool _comparison;
    private readonly bool _incomplete;
    private readonly bool _checkedAdvisories;

    private static PackageCoordinate Key(string eco, string name, string version) => new(eco, FeedCheck.Key(eco, name), version);

    public ApprovalRequests(FeedReport report, List<PackageOccurrence> inventory, LicenseConfig? config, DateTimeOffset now,
        FeedBaseline? baseline = null, bool checkedAdvisories = false)
    {
        _comparison = baseline is not null;
        _checkedAdvisories = checkedAdvisories;
        _incomplete = report.ExitCode == 2;
        var requested = report.Packages.Where(p => p.Status == "missing")
            .Select(p => Key(p.Ecosystem, p.Name, p.Version)).ToHashSet();
        foreach (var f in report.Fixes.Where(f => f.Reason == "approval-required" && f.Published is not null))
        {
            requested.Add(Key(f.Ecosystem, f.Name, f.Installed));
            requested.Add(Key(f.Ecosystem, f.Name, f.Published!));
        }
        var relevant = inventory.Where(o => requested.Contains(Key(o.Ecosystem, o.Name, o.ResolvedVersion))).ToList();
        var local = LicenseInventory.Build(relevant, [], false, config, now: now).Packages
            .ToDictionary(p => Key(p.Ecosystem, p.Name, p.ResolvedVersion));
        var curator = new LicenseCurationEngine(config?.Overrides ?? [], now);
        // Match whole path labels to restored packages, including scoped npm names.
        var parents = baseline is null ? null : inventory.ToLookup(o =>
            (o.Ecosystem, o.ProjectPath, o.InventoryPath, o.Context, Label: $"{o.Name}@{o.ResolvedVersion}"));
        var findings = report.RequestFindings.ToLookup(f => Key(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion));
        foreach (var item in report.Packages.Where(p => p.Status == "missing")) Add(item, item.Version, false);
        foreach (var fix in report.Fixes.Where(f => f.Reason == "approval-required" && f.Published is not null))
        {
            var item = report.Packages.FirstOrDefault(p => Key(p.Ecosystem, p.Name, p.Version) == Key(fix.Ecosystem, fix.Name, fix.Installed));
            if (item is not null) Add(item, fix.Published!, true);
        }
        if (_comparison && checkedAdvisories)
        {
            foreach (var f in report.RequestFindings)
                _review.Add($"{f.Package.Ecosystem} {f.Package.Name}@{f.Package.ResolvedVersion} · {Describe(f)}");
        }

        void Add(FeedItem item, string target, bool proposed)
        {
            var key = Key(item.Ecosystem, item.Name, target);
            if (!_entries.TryGetValue(key, out var entry))
            {
                entry = new(new(item.Ecosystem, item.Name, target));
                _entries.Add(key, entry);
                if (local.TryGetValue(key, out var p))
                    entry.License = LicenseLabel(p);
                else
                    entry.License = curator.Resolve(item.Ecosystem, item.Name, target, "UNKNOWN", null) switch
                    {
                        { Status: "curated" } rule => rule.Replacement + " (config)",
                        { Status: "conflict" } => "REVIEW — conflicting overrides",
                        _ => "UNKNOWN",
                    };
            }
            foreach (var l in item.Locations)
            {
                entry.Direct |= l.Relationship == DependencyRelationships.Direct;
                entry.Transitive |= l.Relationship == DependencyRelationships.Transitive;
                var origin = $"{l.Project} · {l.Context} · {l.Relationship}";
                entry.Paths.Add(l.Path is { Count: > 0 } ? origin + " · " + string.Join(" → ", l.Path) : origin);
                if (baseline is null)
                {
                    entry.Current.Add(item.Version);
                    entry.Reasons.Add(proposed ? "Proposed vulnerability fix" : "Current dependency");
                    continue;
                }

                if (l.Path is { Count: > 2 } path && parents is not null)
                {
                    for (int i = 1; i < path.Count - 1; i++)
                    {
                        foreach (var parent in parents[(item.Ecosystem, l.Project, l.Inventory, l.Context, path[i])])
                            AddParentContext(entry, parent, baseline);
                    }
                }
                var prior = baseline.Find(item.Ecosystem, item.Name, l.Project);
                if (prior.Count == 0)
                {
                    entry.Current.Add("New");
                    entry.Reasons.Add("New " + l.Relationship + " dependency");
                    continue;
                }
                entry.Reasons.Add(prior.Count > 1 ? "Multiple prior versions"
                    : FeedClient.Equal(item.Ecosystem, prior[0].Version, target) ? "Existing dependency"
                    : "Changed " + l.Relationship + " dependency");
                foreach (var old in prior)
                {
                    entry.Current.Add(old.Version);
                    var details = old.Advisories.Count == 0 ? "" : " · " + string.Join(", ", old.Advisories);
                    if (details.Length > 0 || old.License != entry.License || prior.Count > 1)
                        entry.Previous.Add($"{l.Project} · {old.Version} · {old.License}{details}");
                }
            }
            if (proposed)
            {
                var installed = Key(item.Ecosystem, item.Name, item.Version);
                var license = local.TryGetValue(installed, out var current) ? LicenseLabel(current) : "UNKNOWN";
                foreach (var f in findings[installed]) entry.Previous.Add($"{item.Version} · {license} · {Describe(f)}");
            }
            else if (!_comparison)
            {
                foreach (var f in findings[key]) entry.Risks.Add(Describe(f));
            }
        }
    }

    private static void AddParentContext(Entry entry, PackageOccurrence parent, FeedBaseline baseline)
    {
        var prior = baseline.Find(parent.Ecosystem, parent.Name, parent.ProjectPath);
        foreach (var old in prior)
        {
            if (old.Advisories.Count == 0 || FeedClient.Equal(parent.Ecosystem, old.Version, parent.ResolvedVersion)) continue;
            var change = prior.Count == 1 ? $"{old.Version} → {parent.ResolvedVersion}"
                : $"prior candidate {old.Version} · rebuilt {parent.ResolvedVersion}";
            entry.ParentContext.Add($"{parent.ProjectPath} · {parent.Name} {change} · {string.Join(", ", old.Advisories)}");
        }
    }

    private static string LicenseLabel(LicenseInventoryItem item)
    {
        if (item.AdditionalEvidence.Count > 0)
        {
            var declarations = item.AdditionalEvidence.Select(e => e.License)
                .Append(item.Curation?.DetectedLicense ?? item.License).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
            return "REVIEW — conflicting declarations · " + string.Join(", ", declarations);
        }
        if (item.Curation?.Status == "conflict") return "REVIEW — override conflict · " + item.License;
        return item.License + (item.LicenseSource == "config" ? " (config)" : "");
    }

    private static string Describe(Finding f) =>
        Describe(f.Severity.Normalized, f.Advisory.Id, f.Advisory.Aliases, f.ThreatIntel?.KnownExploited == true);

    internal static string Describe(string severity, string id, IReadOnlyList<string>? aliases, bool kev)
    {
        var ids = (aliases ?? []).Append(id).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        return $"{severity.ToUpperInvariant()} {string.Join(" / ", ids)}" + (kev ? " (CISA KEV)" : "");
    }

    public string Markdown()
    {
        var b = new StringBuilder("# Private feed approval requests\n\n");
        if (_incomplete) b.Append("**Incomplete evidence.** Review diagnostics before submitting this request.\n\n");
        if (_entries.Count == 0) b.Append("No confirmed missing versions.\n");
        var rows = _entries.Values.OrderByDescending(e => e.Direct)
            .ThenBy(e => e.Package.Ecosystem, StringComparer.Ordinal)
            .ThenBy(e => e.Package.Name, StringComparer.Ordinal).ThenBy(e => e.Package.ResolvedVersion, StringComparer.Ordinal).ToList();
        if (rows.Count > 0)
        {
            if (_comparison)
            {
                var direct = rows.Count(r => r.Direct);
                var transitive = rows.Count(r => !r.Direct && r.Transitive);
                b.Append(FormattableString.Invariant($"**Versions requested · {rows.Count}**"));
                if (direct + transitive == rows.Count)
                    b.Append(FormattableString.Invariant($" · {direct} direct · {transitive} transitive"));
                b.Append("\n\n");
            }
            var previous = _comparison ? "Before build" : "Current";
            b.Append($"| Ecosystem | Package | {previous} | Requested | Requested license | Reason |\n|---|---|---|---|---|---|\n");
            foreach (var row in rows)
            {
                var p = row.Package;
                string[] cells = [p.Ecosystem, p.Name, string.Join(", ", row.Current),
                    p.ResolvedVersion, row.License, string.Join(", ", row.Reasons)];
                b.Append("| ").AppendJoin(" | ", cells.Select(ReportText.Md)).Append(" |\n");
            }
        }
        foreach (var row in rows)
        {
            var p = row.Package;
            b.Append("\n## ").Append(ReportText.Md($"{p.Ecosystem} {p.Name}@{p.ResolvedVersion}")).Append('\n');
            Lines(_comparison ? "Before build" : "Installed version", row.Previous);
            if (!_comparison) Lines("Advisories on the requested version", row.Risks);
            Lines("Parent upgrade context", row.ParentContext);
            Lines("Required by", row.Paths);
        }
        if (_comparison && !_checkedAdvisories) b.Append("\nRebuilt versions were not checked for advisories. Use --source to check them.\n");
        if (_comparison && _checkedAdvisories && !_incomplete && _review.Count == 0)
            b.Append("\nNo advisory matches in the rebuilt inventory.\n");
        Lines("Advisories in the rebuilt inventory", _review);
        return b.ToString();

        void Lines(string label, SortedSet<string> values)
        {
            if (values.Count == 0) return;
            b.Append('\n').Append("**").Append(label).Append("**\n\n");
            foreach (var value in values) b.Append("- ").Append(ReportText.Md(value)).Append('\n');
        }
    }
}
