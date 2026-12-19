using System.Text;
using Tromba.Discovery;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Feeds;

public sealed record FeedLocation(string Project, string Inventory, string Context, string Relationship, List<string>? Path);
public sealed record FeedItem(string Ecosystem, string Name, string Version, string Status, string Reason, List<FeedLocation> Locations);
public sealed record FeedIssue(string Project, string Reason);

public sealed class FeedReport
{
    internal List<Finding> RequestFindings { get; set; } = [];
    public List<FeedFix> Fixes { get; } = [];
    public List<FeedItem> Packages { get; } = [];
    public List<FeedIssue> Issues { get; } = [];
    public List<FeedIssue> Skipped { get; } = [];
    public int Available => Packages.Count(x => x.Status == "available");
    public int Missing => Packages.Count(x => x.Status == "missing");
    public int Unknown => Packages.Count(x => x.Status == "unknown");
    public int ExitCode => Issues.Count > 0 || Unknown > 0 ? 2 : Missing > 0 ? 1 : 0;
    internal Dictionary<(string Ecosystem, string Name), List<FeedEvidence>> Evidence { get; } = [];

    public string Summary() => FormattableString.Invariant(
        $"Private feeds | {Available} available, {Missing} missing, {Unknown} unknown, {Issues.Count} coverage issues, {Skipped.Count} skipped");

    public string Render()
    {
        var b = new StringBuilder(Summary()).Append('\n');
        foreach (var issue in Issues) b.Append($"  incomplete  {issue.Project}  {issue.Reason} (refresh inventory and retry)\n");
        foreach (var skip in Skipped) b.Append($"  skipped  {skip.Project}  {skip.Reason}\n");
        foreach (var p in Packages.Where(p => p.Status != "available"))
        {
            b.Append($"  {p.Status}  {p.Ecosystem} {p.Name}@{p.Version}  {p.Reason}\n");
            foreach (var l in p.Locations)
                b.Append($"    {l.Project}  {l.Context}  {l.Relationship}  {string.Join(" > ", l.Path ?? [])}\n");
        }
        foreach (var f in Fixes)
            b.Append($"  {f.Name}@{f.Installed}  published {f.Published ?? "-"}  feed fix {f.Target ?? "-"}  {f.Reason}{(f.Detail is null ? "" : $" ({f.Detail})")}\n");
        if (Missing > 0) b.Append("Request approval or choose an approved version.\n");
        if (Unknown > 0) b.Append("Check feed settings, read access and connectivity. Retry before pushing.\n");
        return string.Join('\n', b.ToString().Split('\n').Select(TerminalText.Sanitize));
    }
}

internal sealed record FeedEvidence(string Endpoint, string[] Versions, string? Error);

public static class FeedCheck
{
    internal static string Key(string eco, string name) => eco == Ecosystems.NuGet ? name.ToLowerInvariant() : name;

    public static async Task<List<FeedIssue>> ProbeAsync(ScanDependencies deps, CancellationToken ct)
    {
        var results = new List<FeedIssue>();
        foreach (var eco in new[] { Ecosystems.NuGet, Ecosystems.Npm })
        {
            string[] endpoints;
            try { endpoints = FeedClient.Endpoints(eco, deps); }
            catch (FeedException ex) { results.Add(new(eco, ex.Message)); continue; }
            if (endpoints is [""]) continue;
            var key = eco == Ecosystems.NuGet ? "TROMBA_NUGET_PROBE" : "TROMBA_NPM_PROBE";
            var names = deps.GetEnvironmentVariable(key)?.Split(',', StringSplitOptions.TrimEntries) ?? [];
            for (int i = 0; i < endpoints.Length; i++)
            {
                var label = FormattableString.Invariant($"{eco}-{i + 1}");
                try
                {
                    using var client = new FeedClient(eco, deps, endpoints[i]);
                    await client.InitializeAsync(ct);
                    if (i >= names.Length || names[i].Length == 0) throw new FeedException("set-" + key);
                    await client.VersionsAsync(names[i], ct);
                    results.Add(new(label, "read-confirmed"));
                }
                catch (FeedException ex) { results.Add(new(label, ex.Message)); }
            }
        }
        if (results.Count == 0) results.Add(new("configuration", "feed-not-configured"));
        return results;
    }

    public static async Task<FeedReport> RunAsync(DiscoveryResult disc, ScanDependencies deps, CancellationToken ct, DiscoveryResult? baseline = null)
    {
        var result = new FeedReport();
        FeedCoverage.Inspect(disc, result);
        IEnumerable<PackageOccurrence> current = disc.Occurrences;
        if (baseline is not null)
        {
            var previous = new FeedReport();
            FeedCoverage.Inspect(baseline, previous);
            if (previous.Issues.Count > 0 || baseline.Occurrences.Count == 0)
                result.Skipped.Add(new(".", "base-incomplete-full-check"));
            else
            {
                static (string, string, string, string, string, string, string) Identity(PackageOccurrence o) =>
                    (o.Ecosystem, Key(o.Ecosystem, o.Name), o.ResolvedVersion, o.ProjectPath, o.InventoryPath, o.Context, o.DependencyContext);
                var existing = baseline.Occurrences.Select(Identity).ToHashSet();
                current = current.Where(o => !existing.Contains(Identity(o)));
                result.Skipped.Add(new(".", "unchanged-dependencies"));
            }
        }
        await EvaluateAsync(current, result, deps, ct);
        if (disc.Occurrences.Count == 0) result.Issues.Add(new(".", "no-resolved-packages"));
        return result;
    }

    internal static async Task EvaluateAsync(IEnumerable<PackageOccurrence> occurrences, FeedReport result,
        ScanDependencies deps, CancellationToken ct)
    {
        foreach (var eco in occurrences.GroupBy(o => o.Ecosystem).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            var groups = eco.GroupBy(o => Key(o.Ecosystem, o.Name)).OrderBy(g => g.Key, StringComparer.Ordinal).ToArray();
            string[] endpoints;
            try { endpoints = FeedClient.Endpoints(eco.Key, deps); }
            catch (FeedException ex) { result.Issues.Add(new(".", ex.Message)); continue; }
            var evidence = groups.Select(_ => new List<FeedEvidence>()).ToArray();
            foreach (var endpoint in endpoints)
            {
                try
                {
                    using var client = new FeedClient(eco.Key, deps, endpoint);
                    await client.InitializeAsync(ct);
                    await Parallel.ForEachAsync(Enumerable.Range(0, groups.Length),
                        new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = ct }, async (i, token) =>
                        {
                            try { evidence[i].Add(new(endpoint, await client.VersionsAsync(groups[i].Key, token), null)); }
                            catch (FeedException ex) { evidence[i].Add(new(endpoint, [], ex.Message)); }
                        });
                }
                catch (FeedException ex)
                {
                    foreach (var list in evidence) list.Add(new(endpoint, [], ex.Message));
                }
            }

            for (var i = 0; i < groups.Length; i++)
            {
                var group = groups[i];
                result.Evidence[(eco.Key, group.Key)] = evidence[i];
                var error = evidence[i].FirstOrDefault(e => e.Error is not null)?.Error;
                foreach (var v in group.GroupBy(o => o.ResolvedVersion).OrderBy(g => g.Key, StringComparer.Ordinal))
                {
                    var present = evidence[i].Any(e => e.Versions.Any(x => FeedClient.Equal(eco.Key, x, v.Key)));
                    var reason = !FeedClient.ValidVersion(eco.Key, v.Key) ? "unresolved-version" : present ? null : error;
                    var status = reason is not null ? "unknown" : present ? "available" : "missing";
                    var locations = v.OrderBy(o => o.ProjectPath, StringComparer.Ordinal).ThenBy(o => o.Context, StringComparer.Ordinal)
                        .Select(o => new FeedLocation(o.ProjectPath, o.InventoryPath, o.Context, o.DependencyContext, o.DependencyPath)).ToList();
                    var absent = evidence[i].Count > 0 && evidence[i].All(e => e.Error is null && e.Versions.Length == 0);
                    result.Packages.Add(new(eco.Key, v.First().Name, v.Key, status,
                        reason ?? (present ? "version-present" : absent ? "package-absent" : "version-absent"), locations));
                }
            }
        }
    }
}
