using System.Globalization;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

internal sealed class LicenseCurationEngine(IReadOnlyList<LicenseOverride> rules, DateTimeOffset now)
{
    private readonly string _today = now.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    private readonly HashSet<LicenseOverride> _matched = [];
    private readonly SortedSet<string> _messages = new(StringComparer.Ordinal);

    private bool Past(string? date) => date is not null && string.CompareOrdinal(_today, date) > 0;
    private static string Label(LicenseOverride r) => $"{r.Package}@{r.Version ?? "*"} ({r.Catalog ?? "inline"} -> {r.License})";

    public void ReportDisagreement(string eco, string name, string version, IEnumerable<string> values, string selected) =>
        _messages.Add($"conflicting declarations for {eco}:{name}@{version}: {string.Join(", ", values.Order(StringComparer.Ordinal))}. Evaluated {selected}.");

    public List<string>? Diagnostics()
    {
        foreach (var r in rules)
        {
            if (!_matched.Contains(r)) _messages.Add($"unused license override in this inventory: {Label(r)}");
            if (Past(r.Expires)) _messages.Add($"license override expired on {r.Expires}: {Label(r)}");
            else if (Past(r.ReviewBy)) _messages.Add($"license override review overdue since {r.ReviewBy}: {Label(r)}");
        }
        return _messages.Count == 0 ? null : [.. _messages];
    }

    // Prefer exact names, then pinned or narrower versions, then inline rules.
    private static (bool, bool, int, bool) Priority(LicenseOverride r) =>
        (r.IsExact, r.Pinned, r.Version?.Length ?? 0, r.Catalog is null);

    public LicenseCuration? Resolve(string eco, string name, string version, string detected, string? source)
    {
        if (rules.Count == 0) return null;
        var matches = rules.Where(r => r.Matches(eco, name, version)).OrderByDescending(Priority).ToList();
        if (matches.Count == 0) return null;
        _matched.UnionWith(matches);
        var best = matches[0];
        var target = $"{eco}:{name}@{version}";
        if (matches.Count > 1 && Priority(best) == Priority(matches[1]))
        {
            var tied = matches.TakeWhile(r => Priority(r) == Priority(best)).Select(Label);
            var conflict = string.Join(", ", tied);
            _messages.Add($"conflicting license overrides for {target}: {conflict}");
            return new(detected, source, "conflict", null, null, null, conflict, null, null, null, null, null, null);
        }

        string status;
        if (Past(best.Expires)) status = "expired";
        else if (Past(best.ReviewBy)) status = "overdue";
        else if (detected.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            || (best.When == "always" && LicenseTiers.IsUnknownMarker(detected))) status = "curated";
        else if (detected.Equals(best.License, StringComparison.OrdinalIgnoreCase)) status = "preserved";
        else
        {
            status = "conflict";
            _messages.Add($"license override conflict for {target}: preserved {detected} over {Label(best)}");
        }
        return new(detected, source, status, best.Package, best.Version, best.Catalog, best.Reason,
            best.Author, best.Reference, best.ReviewBy, best.Expires, best.When, best.License);
    }
}
