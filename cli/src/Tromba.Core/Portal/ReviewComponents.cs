using Tromba.Discovery;

namespace Tromba.Portal;

internal sealed class ReviewComponents
{
    private readonly Dictionary<string, string> _overrides;
    private readonly Dictionary<string, (string Kind, bool Production)> _known = new(StringComparer.Ordinal);
    private readonly ILookup<string, string> _manifests;
    private readonly string _root;

    public ReviewComponents(string root, IEnumerable<string> paths, PrReviewOverride[] overrides)
    {
        _root = root;
        _overrides = overrides.ToDictionary(o => o.Path.Replace('\\', '/'), o => o.Classification, StringComparer.OrdinalIgnoreCase);
        _manifests = paths.Where(IsManifest).Concat(_overrides.Keys).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToLookup(DirectoryOf, StringComparer.Ordinal);
    }

    private static bool IsManifest(string path) => path.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) ||
        Path.GetFileName(path).Equals("package.json", StringComparison.OrdinalIgnoreCase) ||
        Path.GetFileName(path).Equals("packages.config", StringComparison.OrdinalIgnoreCase);

    private static string DirectoryOf(string path) => path.LastIndexOf('/') is >= 0 and var i ? path[..i] : "";

    public bool Include(string path, out string? kind)
    {
        kind = null;
        var directory = DirectoryOf(path);
        while (true)
        {
            var candidates = _manifests[directory];
            if (candidates.Any())
            {
                // In mixed .NET/npm folders prefer the file's own ecosystem and the exact manifest.
                var web = Path.GetExtension(path).ToLowerInvariant() is ".js" or ".ts" or ".jsx" or ".tsx" or ".vue" or ".mjs";
                var manifest = candidates.FirstOrDefault(m => m == path) ??
                    candidates.FirstOrDefault(m => web == m.EndsWith("package.json", StringComparison.OrdinalIgnoreCase)) ??
                    candidates.First();
                if (!_known.TryGetValue(manifest, out var component))
                {
                    component = ComponentDiscovery.ReviewComponent(_root, manifest);
                    _known[manifest] = component;
                }
                kind = component.Kind;
                if (_overrides.TryGetValue(manifest, out var forced)) return forced == "Production";
                if (!component.Production) return false;
                break;
            }
            if (directory.Length == 0) break;
            directory = DirectoryOf(directory);
        }
        return !path.Contains(".spec.", StringComparison.OrdinalIgnoreCase) &&
            ComponentDiscovery.ReviewComponent(_root, path, inspectManifest: false).Production;
    }
}
