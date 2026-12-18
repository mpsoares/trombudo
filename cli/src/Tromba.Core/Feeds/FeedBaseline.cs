using System.Text.Json;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Feeds;

/// <summary>Project-level evidence from a complete, pre-upgrade scan with --licenses.</summary>
public sealed class FeedBaseline
{
    internal sealed record Previous(string Version, string License, SortedSet<string> Advisories);

    private readonly Dictionary<(string Ecosystem, string Name, string Project), List<Previous>> _previous = [];

    internal IReadOnlyList<Previous> Find(string ecosystem, string name, string project) =>
        _previous.GetValueOrDefault((ecosystem, FeedCheck.Key(ecosystem, name), project)) ?? [];

    private FeedBaseline() { }

    public static FeedBaseline Load(string path, DiscoveryResult current, string target)
    {
        var result = new FeedBaseline();
        var projects = current.Coverage.Items.Where(i => i.Status == CoverageStatuses.Assessed)
            .Select(i => i.ProjectPath).ToHashSet(StringComparer.Ordinal);
        var prior = Baseline.LoadFull(path, root =>
        {
            // Distinct npm projects can both report a single "package.json".
            var original = JsonUtil.Str(root.GetProperty("metadata"), "targetPath");
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!Path.TrimEndingDirectorySeparator(original).Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(target)), comparison))
                throw new BaselineException("Use a pre-build scan from the same target path.");
            if (!JsonUtil.TryObject(root, "coverage", out var coverage)
                || !coverage.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array
                || items.EnumerateArray().Any(i => JsonUtil.Str(i, "status") is not ("assessed" or "excluded"))
                || !projects.SetEquals(items.EnumerateArray().Where(i => JsonUtil.Str(i, "status") == "assessed").Select(i => JsonUtil.Str(i, "projectPath")))
                || HasEntries(coverage, "unresolvedItems") || HasEntries(coverage, "excludedPackages"))
                throw new BaselineException("Use a complete baseline with the same project scope and no unresolved or excluded packages.");

            if (!JsonUtil.TryObject(root, "licenses", out var licenses)
                || !licenses.TryGetProperty("packages", out var packages) || packages.ValueKind != JsonValueKind.Array
                || packages.GetArrayLength() == 0 || JsonUtil.Int(licenses, "totalPackages") != packages.GetArrayLength())
                throw new BaselineException("Capture the pre-build inventory with scan --licenses --report-scope full --format json.");
            foreach (var package in packages.EnumerateArray())
            {
                var eco = JsonUtil.Str(package, "ecosystem");
                var name = FeedCheck.Key(eco, JsonUtil.Str(package, "name"));
                var version = JsonUtil.Str(package, "resolvedVersion");
                var owners = JsonUtil.StringArray(package, "projects").ToList();
                if (eco is not (Ecosystems.NuGet or Ecosystems.Npm) || name.Length == 0 || version.Length == 0
                    || JsonUtil.Str(package, "license").Length == 0 || owners.Count == 0 || owners.Any(p => !projects.Contains(p)))
                    throw new BaselineException("Invalid package or project in the pre-build license inventory.");
                foreach (var project in owners)
                {
                    var key = (eco, name, project);
                    if (!result._previous.TryGetValue(key, out var list)) result._previous[key] = list = [];
                    list.Add(new(version, JsonUtil.Str(package, "license"), new(StringComparer.Ordinal)));
                }
            }
        });
        foreach (var f in prior.Findings)
        {
            foreach (var project in f.Projects)
            {
                var old = result.Find(f.Ecosystem, f.Package, project).FirstOrDefault(v => v.Version == f.ResolvedVersion);
                old?.Advisories.Add(ApprovalRequests.Describe(f.Severity, f.AdvisoryId, f.Aliases, f.KnownExploited));
            }
        }
        return result;
    }

    private static bool HasEntries(JsonElement obj, string key) =>
        obj.TryGetProperty(key, out var list) && (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > 0);
}
