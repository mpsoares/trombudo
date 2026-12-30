using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Validation, path normalization, tolerant parsing, coverage, and attribution helpers for monorepo components
/// (plan/specs/monorepo-components.md §3.1–§3.4, §5.1).
/// </summary>
internal static class ComponentIngestion
{
    public const int MaxComponents = 5000;
    public const int MaxPackageComponents = 5000;
    public const int MaxUncheckedComponents = 50_000;
    public const int MaxPathLength = 1024;
    public const string UnattributedName = "Unattributed (before components)";

    public sealed record NormalizedComponent(
        string Key,
        string Path,
        ComponentKind Kind,
        string? Ecosystem,
        string Name,
        string[] SolutionPaths,
        string? WorkspaceRoot,
        ComponentClassification SuggestedClassification,
        string? SuggestedReason);

    public sealed record NormalizedPackageComponentLink(
        string ComponentKey,
        bool IsTransitive,
        bool? IsDev,
        string[]? DependencyPath = null);

    public const int MaxDependencyPathHops = 16;
    public const int MaxDependencyPathHopLength = 200;

    public static string[]? NormalizeDependencyPath(IReadOnlyList<string>? raw)
    {
        if (raw is null || raw.Count == 0) return null;
        var list = new List<string>(Math.Min(raw.Count, MaxDependencyPathHops));
        foreach (var entry in raw)
        {
            if (list.Count >= MaxDependencyPathHops) break;
            if (string.IsNullOrWhiteSpace(entry)) continue;
            var clean = StripControlChars(entry).Trim();
            if (clean.Length == 0) continue;
            if (clean.Length > MaxDependencyPathHopLength) clean = clean[..MaxDependencyPathHopLength];
            list.Add(clean);
        }
        return list.Count == 0 ? null : [.. list];
    }

    public static string[]? PickShorterPath(string[]? a, string[]? b)
    {
        if (a is null || a.Length == 0) return b is { Length: > 0 } ? b : null;
        if (b is null || b.Length == 0) return a;
        return b.Length < a.Length ? b : a;
    }

    private static string StripControlChars(string value)
    {
        var hasControl = false;
        foreach (var ch in value)
        {
            if (char.IsControl(ch)) { hasControl = true; break; }
        }
        if (!hasControl) return value;
        return new string(value.Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray());
    }

    public sealed record NormalizedComponentPayload(
        string ScanRoot,
        Dictionary<string, NormalizedComponent> ComponentsByKey,
        Dictionary<PackageKey, List<NormalizedPackageComponentLink>> PackageLinks,
        HashSet<string> UncheckedKeys,
        List<string> Warnings);

    public static IEnumerable<(string Field, string Message)> Validate(CreateScanRequest request)
    {
        if (request.ScanRoot is not null && request.ScanRoot.Trim().Length > MaxPathLength)
        {
            yield return (nameof(request.ScanRoot), $"ScanRoot must be {MaxPathLength} characters or fewer.");
        }

        if (request.UncheckedComponents?.Count > MaxUncheckedComponents)
        {
            yield return (nameof(request.UncheckedComponents), $"UncheckedComponents cannot exceed {MaxUncheckedComponents} entries.");
        }

        if (request.Components is not null)
        {
            if (request.Components.Count > MaxComponents)
            {
                yield return (nameof(request.Components), $"Components cannot exceed {MaxComponents} entries.");
            }

            for (var i = 0; i < request.Components.Count; i++)
            {
                var c = request.Components[i];
                if (c.Path is not null && c.Path.Trim().Length > MaxPathLength)
                {
                    yield return ($"Components[{i}].Path", $"Component path must be {MaxPathLength} characters or fewer.");
                }
            }
        }

        if (request.Packages is not null)
        {
            for (var i = 0; i < request.Packages.Count; i++)
            {
                var pkg = request.Packages[i];
                if (pkg.Components is null) continue;

                if (pkg.Components.Count > MaxPackageComponents)
                {
                    yield return ($"Packages[{i}].Components", $"Package components cannot exceed {MaxPackageComponents} entries.");
                }

                for (var j = 0; j < pkg.Components.Count; j++)
                {
                    var pc = pkg.Components[j];
                    if (pc.Path is not null && pc.Path.Trim().Length > MaxPathLength)
                    {
                        yield return ($"Packages[{i}].Components[{j}].Path", $"Component path must be {MaxPathLength} characters or fewer.");
                    }
                }
            }
        }
    }

    public static bool TryNormalizePath(string? raw, bool allowEmpty, out string normalized)
    {
        normalized = string.Empty;
        if (raw is null)
        {
            return allowEmpty;
        }

        var path = raw.Trim().Replace('\\', '/');
        if (path.Length == 0)
        {
            return allowEmpty;
        }

        // Reject absolute paths (POSIX root, UNC, Windows drive letter).
        if (path.StartsWith('/')
            || (path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':'))
        {
            return false;
        }

        while (path.StartsWith("./", StringComparison.Ordinal))
        {
            path = path[2..];
        }

        if (path == ".")
        {
            path = string.Empty;
        }

        path = path.TrimEnd('/');
        if (path.Length == 0)
        {
            return allowEmpty;
        }

        if (path.Length > MaxPathLength)
        {
            return false;
        }

        var segments = path.Split('/');
        foreach (var seg in segments)
        {
            if (seg.Length == 0 || seg == "." || seg == "..")
            {
                return false;
            }
        }

        normalized = path;
        return true;
    }

    public static string NormalizeKey(string path) => path.ToLowerInvariant();

    public static bool IsUnderScanRoot(string componentPath, string scanRoot)
    {
        if (scanRoot.Length == 0)
        {
            return true;
        }

        // Unattributed ("") is never in a partial scan's coverage (§3.1 rule 5, §3.4 rule 1).
        if (componentPath.Length == 0)
        {
            return false;
        }

        return componentPath.Equals(scanRoot, StringComparison.OrdinalIgnoreCase)
            || componentPath.StartsWith(scanRoot + "/", StringComparison.OrdinalIgnoreCase);
    }

    public static NormalizedComponentPayload NormalizePayload(CreateScanRequest request)
    {
        var warnings = new List<string>();

        string scanRoot;
        if (request.ScanRoot is null)
        {
            scanRoot = string.Empty;
            warnings.Add("scanRoot was omitted on a component-aware scan; treated as repository root ('').");
        }
        else if (!TryNormalizePath(request.ScanRoot, allowEmpty: true, out scanRoot))
        {
            scanRoot = string.Empty;
            warnings.Add($"scanRoot '{Truncate(request.ScanRoot, 80)}' is not a valid repository-relative path; treated as repository root ('').");
        }

        var componentsByKey = new Dictionary<string, NormalizedComponent>(StringComparer.Ordinal);
        var droppedInvalidComponentPaths = 0;
        var unknownKinds = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var unknownClassifications = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var input in request.Components ?? [])
        {
            if (!TryNormalizePath(input.Path, allowEmpty: false, out var path))
            {
                droppedInvalidComponentPaths++;
                continue;
            }

            var kind = ParseKind(input.Kind, unknownKinds);
            var classification = ParseClassification(input.Classification, unknownClassifications);
            var ecosystem = string.IsNullOrWhiteSpace(input.Ecosystem) ? null : Truncate(input.Ecosystem.Trim().ToLowerInvariant(), 32);
            var name = !string.IsNullOrWhiteSpace(input.Name)
                ? Truncate(input.Name.Trim(), 256)!
                : DeriveNameFromPath(path);

            var solutions = (input.Solutions ?? [])
                .Select(s => TryNormalizePath(s, allowEmpty: false, out var np) ? np : null)
                .Where(s => s is not null)
                .Cast<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            string? workspaceRoot = null;
            if (!string.IsNullOrWhiteSpace(input.WorkspaceRoot)
                && TryNormalizePath(input.WorkspaceRoot, allowEmpty: false, out var wr))
            {
                workspaceRoot = wr;
            }

            var key = NormalizeKey(path);
            componentsByKey[key] = new NormalizedComponent(
                Key: key,
                Path: path,
                Kind: kind,
                Ecosystem: ecosystem,
                Name: name,
                SolutionPaths: solutions,
                WorkspaceRoot: workspaceRoot,
                SuggestedClassification: classification,
                SuggestedReason: Truncate(input.ClassificationReason, 128));
        }

        if (droppedInvalidComponentPaths > 0)
        {
            warnings.Add($"{droppedInvalidComponentPaths} component(s) with an invalid repository-relative path were dropped.");
        }

        foreach (var (raw, count) in unknownKinds.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"components[].kind: '{Truncate(raw, 60)}' is not a value this portal knows ({count}x); read as Other.");
        }

        foreach (var (raw, count) in unknownClassifications.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"components[].classification: '{Truncate(raw, 60)}' is not a value this portal knows ({count}x); read as Production.");
        }

        // Map packages[].components[] to known normalized components.
        var packageLinks = new Dictionary<PackageKey, Dictionary<string, NormalizedPackageComponentLink>>();
        var droppedPackageComponentRefs = 0;

        foreach (var pkg in request.Packages ?? [])
        {
            if (pkg.Components is not { Count: > 0 }) continue;
            var pkgKey = PackageKey.Normalize(pkg.Ecosystem, pkg.Name, pkg.Version);

            foreach (var link in pkg.Components)
            {
                if (!TryNormalizePath(link.Path, allowEmpty: false, out var linkPath))
                {
                    droppedPackageComponentRefs++;
                    continue;
                }

                var compKey = NormalizeKey(linkPath);
                if (!componentsByKey.ContainsKey(compKey))
                {
                    droppedPackageComponentRefs++;
                    continue;
                }

                if (!packageLinks.TryGetValue(pkgKey, out var perComp))
                {
                    perComp = new Dictionary<string, NormalizedPackageComponentLink>(StringComparer.Ordinal);
                    packageLinks[pkgKey] = perComp;
                }

                var normalizedPath = link.IsTransitive ? NormalizeDependencyPath(link.DependencyPath) : null;
                if (perComp.TryGetValue(compKey, out var existing))
                {
                    // Direct beats transitive; non-dev beats dev.
                    var isTransitive = existing.IsTransitive && link.IsTransitive;
                    bool? isDev = (existing.IsDev, link.IsDev) switch
                    {
                        (true, true) => true,
                        (false, _) or (_, false) => false,
                        (true, null) or (null, true) => true,
                        _ => null
                    };
                    var path = isTransitive ? PickShorterPath(existing.DependencyPath, normalizedPath) : null;
                    perComp[compKey] = new NormalizedPackageComponentLink(compKey, isTransitive, isDev, path);
                }
                else
                {
                    perComp[compKey] = new NormalizedPackageComponentLink(compKey, link.IsTransitive, link.IsDev, normalizedPath);
                }
            }
        }

        if (droppedPackageComponentRefs > 0)
        {
            warnings.Add($"{droppedPackageComponentRefs} package component reference(s) had an invalid path or did not match any entry in components[] and were dropped.");
        }

        var flattenedLinks = packageLinks.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value.Values.ToList());

        var uncheckedKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in request.UncheckedComponents ?? [])
        {
            if (TryNormalizePath(raw, allowEmpty: false, out var path)) uncheckedKeys.Add(NormalizeKey(path));
        }

        return new NormalizedComponentPayload(scanRoot, componentsByKey, flattenedLinks, uncheckedKeys, warnings);
    }

    public static bool ComputeIsNonProduction(IEnumerable<ComponentClassification> linkedClassifications)
    {
        var any = false;
        foreach (var cls in linkedClassifications)
        {
            any = true;
            if (cls == ComponentClassification.Production)
            {
                return false;
            }
        }

        return any;
    }

    public static (bool IsTestProject, bool? IsDev) DerivePackageScope(
        IEnumerable<(ComponentClassification Classification, bool? OccurrenceIsDev)> occurrences)
    {
        var list = occurrences.ToList();
        if (list.Count == 0)
        {
            return (false, null);
        }

        if (list.All(o => o.Classification == ComponentClassification.Test))
        {
            return (true, false);
        }

        if (list.All(o => o.Classification == ComponentClassification.DevOnly || o.OccurrenceIsDev == true))
        {
            return (false, true);
        }

        return (false, false);
    }

    private static ComponentKind ParseKind(string? raw, Dictionary<string, int> unknownCounts)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return ComponentKind.Other;
        }

        var trimmed = raw.Trim();
        return trimmed.ToLowerInvariant() switch
        {
            "dotnet-project" or "dotnetproject" => ComponentKind.DotnetProject,
            "npm-package" or "npmpackage" => ComponentKind.NpmPackage,
            "nuget-packages-config" or "nugetpackagesconfig" => ComponentKind.NuGetPackagesConfig,
            "other" => ComponentKind.Other,
            _ => RecordUnknown(trimmed, unknownCounts, ComponentKind.Other)
        };
    }

    private static ComponentClassification ParseClassification(string? raw, Dictionary<string, int> unknownCounts)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return ComponentClassification.Production;
        }

        var trimmed = raw.Trim();
        return trimmed.ToLowerInvariant() switch
        {
            "production" => ComponentClassification.Production,
            "test" => ComponentClassification.Test,
            "dev-only" or "devonly" => ComponentClassification.DevOnly,
            _ => RecordUnknown(trimmed, unknownCounts, ComponentClassification.Production)
        };
    }

    private static T RecordUnknown<T>(string raw, Dictionary<string, int> counts, T fallback)
    {
        counts[raw] = counts.GetValueOrDefault(raw) + 1;
        return fallback;
    }

    private static string DeriveNameFromPath(string path)
    {
        var lastSlash = path.LastIndexOf('/');
        var file = lastSlash >= 0 ? path[(lastSlash + 1)..] : path;
        if (file.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) && file.Length > 7)
        {
            return Truncate(file[..^7], 256)!;
        }

        if (file.Equals("package.json", StringComparison.OrdinalIgnoreCase) && lastSlash > 0)
        {
            var dir = path[..lastSlash];
            var prevSlash = dir.LastIndexOf('/');
            return Truncate(prevSlash >= 0 ? dir[(prevSlash + 1)..] : dir, 256)!;
        }

        return Truncate(file, 256)!;
    }

    private static string? Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }
}
