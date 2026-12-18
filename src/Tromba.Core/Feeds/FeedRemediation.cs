using Tromba.Advisory;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;
using Tromba.Versioning;

namespace Tromba.Feeds;

/// <param name="Detail">For verification-required: which evidence is missing.</param>
public sealed record FeedFix(string Ecosystem, string Name, string Installed, string? Published, string? Target, string Reason, string? Detail = null);

public static class FeedRemediation
{
    public static Task IncludeFixesAsync(FeedReport report, List<PackageOccurrence> inventory, string source,
        ScanDependencies deps, CancellationToken ct) => AssessRequestsAsync(report, inventory, source, deps, ct, true, false);

    public static async Task AssessRequestsAsync(FeedReport report, List<PackageOccurrence> inventory, string source,
        ScanDependencies deps, CancellationToken ct, bool includeFixes, bool kev)
    {
        using var http = ScanPipeline.CreateHttpClient(deps);
        var options = new ScanOptions { Sources = [source] };
        var provider = ScanPipeline.BuildProvider(options, deps, http, _ => { });
        var query = await provider.QueryAsync(inventory.Select(o => o.Coordinate).Distinct().ToList(), ct);
        if (query.Failed || query.Partial || query.OperationalErrors.Count != 0)
        {
            report.Issues.Add(new(".", "advisory-assessment-incomplete"));
            return;
        }
        report.RequestFindings = Engine.FindingEngine.BuildFindings(inventory, query);
        if (kev)
        {
            options.Enrichments = ["kev"];
            var catalog = ScanPipeline.BuildEnrichers(options, deps, http, _ => { }).Single();
            if ((await catalog.EnrichAsync(report.RequestFindings, ct)).Count > 0)
                report.Issues.Add(new(".", "kev-assessment-incomplete"));
        }
        if (includeFixes) await PlanAsync(report, report.RequestFindings, provider, deps, true, ct);
    }

    // Use all advisory ranges, including those hidden later by display filters or exceptions.
    // Probe only a bounded shortlist and never ask public registries for available releases.
    internal static async Task PlanAsync(FeedReport report, List<Finding> findings, IAdvisoryProvider provider,
        ScanDependencies deps, bool complete, CancellationToken ct)
    {
        const int limit = 12;
        var pending = new List<(PackageGroup Group, List<PackageCoordinate> Choices, string Reason, string? Detail)>();
        foreach (var g in Grouping.ByPackage(findings, "package"))
        {
            var key = FeedCheck.Key(g.Ecosystem, g.Name);
            var choices = new List<PackageCoordinate>();
            var reason = "verification-required";
            string? detail = null;
            if (g.TargetFix is null) reason = "no-common-published-fix";
            else if (!complete) detail = "advisory data incomplete";
            // Gate per package: uncertainty elsewhere in the inventory does not block this package's fix.
            else if (Uncertain(report, g.Ecosystem, g.Name)) detail = "feed status of this package is unknown";
            else if (!report.Evidence.TryGetValue((g.Ecosystem, key), out var evidence)) detail = "no feed evidence for this package";
            else
            {
                var versions = evidence.SelectMany(e => e.Versions).Distinct(StringComparer.Ordinal)
                    .Where(v => SemVer.Compare(v, g.TargetFix) >= 0 && SemVer.Compare(v, g.ResolvedVersion) > 0
                        && (!SemVer.Parse(v).IsPrerelease || SemVer.Parse(g.ResolvedVersion).IsPrerelease)
                        && Grouping.IsSafeForGroup(g.Findings, v))
                    .Order(Comparer<string>.Create(SemVer.Compare)).ThenBy(v => v, StringComparer.Ordinal).Take(limit + 1).ToList();
                var missing = evidence.All(e => e.Error is null && !e.Versions.Any(v => FeedClient.Equal(g.Ecosystem, v, g.TargetFix)));
                if (missing && versions.Count == 0) reason = "approval-required";
                if (versions.Count > limit) reason = "candidate-limit";
                if (evidence.Any(e => e.Error is not null)) detail = "feed read failed";
                foreach (var version in versions.Take(limit))
                    choices.Add(new(g.Ecosystem, g.Name, version));
            }
            pending.Add((g, choices, reason, detail));
        }

        var coords = pending.SelectMany(p => p.Choices).Distinct().ToList();
        var checkedVersions = coords.Count == 0 ? new QueryResult() : await provider.QueryAsync(coords, ct);
        var verified = !checkedVersions.Failed && !checkedVersions.Partial && checkedVersions.OperationalErrors.Count == 0;
        var clients = new Dictionary<string, FeedClient>(StringComparer.Ordinal);
        try
        {
            foreach (var (g, choices, reason, detail) in pending)
            {
                string? target = null;
                if (verified)
                {
                    foreach (var candidate in choices)
                    {
                        if (checkedVersions.Matches.TryGetValue(candidate, out var ids) && ids.Count != 0) continue;
                        if (!await ListedAsync(report, candidate, clients, deps, ct)) continue;
                        target = candidate.ResolvedVersion;
                        break;
                    }
                }
                var why = reason != "verification-required" ? null
                    : detail ?? (choices.Count == 0 ? "no feed version qualifies and the fix is not confirmed absent"
                        : verified ? "feed candidates are vulnerable or unlisted" : "advisory recheck of feed candidates failed");
                var fix = target is null ? new FeedFix(g.Ecosystem, g.Name, g.ResolvedVersion, g.TargetFix, null, reason, why)
                    : new FeedFix(g.Ecosystem, g.Name, g.ResolvedVersion, g.TargetFix, target, "approved");
                report.Fixes.Add(fix);
                foreach (var f in g.Findings) f.FeedFix = fix;
            }
        }
        finally { foreach (var client in clients.Values) client.Dispose(); }
    }

    // A package is uncertain when any of its resolved versions is unknown or its declaration conflicts with the graph.
    private static bool Uncertain(FeedReport report, string ecosystem, string name)
    {
        var comparison = ecosystem == Ecosystems.NuGet ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return report.Packages.Any(p => p.Ecosystem == ecosystem && p.Status == "unknown" && string.Equals(p.Name, name, comparison))
            || report.Issues.Any(i => i.Reason.Split(' ') is [_, var n, ..] && string.Equals(n, name, comparison));
    }

    private static async Task<bool> ListedAsync(FeedReport report, PackageCoordinate candidate,
        Dictionary<string, FeedClient> clients, ScanDependencies deps, CancellationToken ct)
    {
        if (candidate.Ecosystem == Ecosystems.Npm) return true;
        var id = FeedCheck.Key(candidate.Ecosystem, candidate.Name);
        foreach (var e in report.Evidence[(candidate.Ecosystem, id)])
        {
            if (!e.Versions.Contains(candidate.ResolvedVersion, StringComparer.Ordinal)) continue;
            try
            {
                if (!clients.TryGetValue(e.Endpoint, out var client))
                {
                    clients[e.Endpoint] = client = new FeedClient(candidate.Ecosystem, deps, e.Endpoint);
                    await client.InitializeAsync(ct);
                }
                if (await client.IsListedAsync(id, candidate.ResolvedVersion, ct)) return true;
            }
            catch (FeedException) { /* Another eligible feed may confirm listing. */ }
        }
        return false;
    }

    public static async Task<bool> RecheckAsync(FixPlan plan, ScanDependencies deps, CancellationToken ct)
    {
        var targets = plan.Targets.Select(c => new PackageCoordinate(c.Ecosystem, c.Package, c.TargetVersion ?? "")).Distinct().ToArray();
        if (targets.Length == 0) return false;
        foreach (var t in targets)
        {
            var ok = false;
            try
            {
                foreach (var url in FeedClient.Endpoints(t.Ecosystem, deps))
                {
                    try
                    {
                        using var client = new FeedClient(t.Ecosystem, deps, url);
                        await client.InitializeAsync(ct);
                        var versions = await client.VersionsAsync(t.Name, ct);
                        if (!versions.Contains(t.ResolvedVersion, StringComparer.Ordinal)
                            || !await client.IsListedAsync(t.Name, t.ResolvedVersion, ct)) continue;
                        ok = true;
                        break;
                    }
                    catch (FeedException) { /* Require at least one confirmed source. */ }
                }
            }
            catch (FeedException) { return false; }
            if (!ok) return false;
        }
        return true;
    }
}
