using System.Text.Json;
using System.Xml.Linq;
using Tromba.Advisory;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Reachability;

public sealed class ReachabilityInput
{
    public required string RootDir { get; init; }
    public required IReadOnlyList<PackageOccurrence> Occurrences { get; init; }
    public required QueryResult Query { get; init; }
    public IReadOnlyList<UserSymbolEntry> UserSymbols { get; init; } = [];
    public Action<string> Verbose { get; init; } = _ => { };
    /// <summary>Called before each project analysis with (analyses started, total analyses, project): large repos take minutes.</summary>
    public Action<int, int, string>? Progress { get; init; }
}

/// <summary>
/// Assigns a static reachability verdict to every location of every finding, and a rollup per finding.
/// NuGet: IL reference walk over the project's built assembly (see <see cref="IlCallGraph"/>).
/// npm: import/require graph of first-party sources plus the lockfile dependency closure of imported packages.
/// </summary>
public static class ReachabilityAnalyzer
{
    public const string Limitation =
        "Static reachability is best-effort and conservative: reflection by name, dynamic loading, framework conventions, and code inside npm packages are not fully modelled. 'unreachable' means no static path was found, not that exploitation is impossible.";

    public static void Apply(IReadOnlyList<Finding> findings, ReachabilityInput input, CancellationToken ct)
    {
        var occByProject = input.Occurrences
            .GroupBy(o => (o.Ecosystem, o.ProjectPath, o.InventoryPath))
            .ToDictionary(g => g.Key, g => g.ToList());

        // One analysis per (project, TFM) for NuGet and (project, context) for npm; the first location seen supplies the inputs.
        var gate = new object();
        void Verbose(string m)
        {
            lock (gate) input.Verbose(m);
        }

        var jobs = new Dictionary<(string Eco, string Project, string Ctx), Func<object>>();
        foreach (var f in findings)
        {
            foreach (var loc in f.Locations)
            {
                var occs = occByProject.GetValueOrDefault((f.Package.Ecosystem, loc.ProjectPath, loc.InventoryPath)) ?? [];
                if (f.Package.Ecosystem == Ecosystems.NuGet)
                {
                    var tfm = BaseTfm(loc.Context);
                    jobs.TryAdd((Ecosystems.NuGet, loc.ProjectPath, tfm), () =>
                    {
                        var t0 = System.Diagnostics.Stopwatch.GetTimestamp();
                        var a = NuGetProjectAnalysis.Run(input.RootDir, loc.ProjectPath, tfm, occs.Where(o => BaseTfm(o.Context) == tfm).ToList(), Verbose, ct);
                        Verbose($"reachability: {loc.ProjectPath} ({tfm}) analyzed in {System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalSeconds:F1}s");
                        return a;
                    });
                }
                else if (f.Package.Ecosystem == Ecosystems.Npm)
                {
                    jobs.TryAdd((Ecosystems.Npm, loc.ProjectPath, loc.Context), () => NpmProjectAnalysis.Run(input.RootDir, loc.ProjectPath, loc.Context, occs, Verbose, ct));
                }
            }
        }

        // Analyses are independent (each opens its own assemblies), so large repos run them in parallel.
        var results = new System.Collections.Concurrent.ConcurrentDictionary<(string, string, string), object>();
        var started = 0;
        Parallel.ForEach(jobs, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Environment.ProcessorCount }, job =>
        {
            input.Progress?.Invoke(Interlocked.Increment(ref started), jobs.Count, job.Key.Project);
            results[job.Key] = job.Value();
        });

        foreach (var f in findings)
        {
            ct.ThrowIfCancellationRequested();
            var symbols = SymbolsFor(f, input);
            var builtIn = BuiltInSymbolsFor(f);
            foreach (var loc in f.Locations)
            {
                if (f.Package.Ecosystem == Ecosystems.NuGet)
                {
                    loc.Reachability = ((NuGetProjectAnalysis)results[(Ecosystems.NuGet, loc.ProjectPath, BaseTfm(loc.Context))]).Verdict(f.Package.Name, symbols, builtIn);
                }
                else if (f.Package.Ecosystem == Ecosystems.Npm)
                {
                    loc.Reachability = ((NpmProjectAnalysis)results[(Ecosystems.Npm, loc.ProjectPath, loc.Context)]).Verdict(f.Package.Name, loc.LocalAlias, loc.IsDev == true, symbols);
                }
                else
                {
                    loc.Reachability = new ReachabilityInfo { Status = ReachabilityStatuses.Unknown, Reason = $"reachability is not supported for ecosystem {f.Package.Ecosystem}" };
                }
            }

            f.Reachability = Rollup(f.Locations, builtIn.Count == 0 ? symbols : VulnerableSymbols.Normalize(symbols.Concat(builtIn)));
        }
    }

    public static ReachabilityInfo Rollup(IReadOnlyList<FindingLocation> locations, IReadOnlyList<string> symbols)
    {
        var withVerdict = locations.Where(l => l.Reachability is not null).ToList();
        if (withVerdict.Count == 0)
        {
            return new ReachabilityInfo { Status = ReachabilityStatuses.Unknown, Symbols = symbols.Count > 0 ? [.. symbols] : null, Reason = "no locations to analyze" };
        }

        var top = withVerdict.Max(l => ReachabilityStatuses.Rank(l.Reachability!.Status));
        var winners = withVerdict.Where(l => ReachabilityStatuses.Rank(l.Reachability!.Status) == top).ToList();
        var first = winners[0].Reachability!;
        var multi = withVerdict.Select(l => l.ProjectPath + "\0" + l.Context).Distinct(StringComparer.Ordinal).Count() > 1;
        var evidence = winners
            .SelectMany(l => (l.Reachability!.Evidence ?? []).Select(e => multi ? $"{l.ProjectPath} ({l.Context}): {e}" : e))
            .Distinct(StringComparer.Ordinal)
            .Take(5)
            .ToList();
        return new ReachabilityInfo
        {
            Status = first.Status,
            Level = winners.Select(l => l.Reachability!.Level).FirstOrDefault(l => l == ReachabilityLevels.Symbol) ?? first.Level,
            Symbols = symbols.Count > 0 ? [.. symbols] : null,
            Evidence = evidence.Count > 0 ? evidence : null,
            Reason = first.Reason,
        };
    }

    /// <summary>Vulnerable symbols for a finding: advisory data for this package (all merged records) plus user entries.</summary>
    public static IReadOnlyList<string> SymbolsFor(Finding f, ReachabilityInput input)
    {
        var ids = new HashSet<string>(f.Advisory.Aliases.Prepend(f.Advisory.Id), StringComparer.OrdinalIgnoreCase);
        var cmp = Ecosystems.NameComparison(f.Package.Ecosystem);
        var list = new List<string>();
        foreach (var id in ids)
        {
            if (!input.Query.Advisories.TryGetValue(id, out var rec))
            {
                continue;
            }

            foreach (var af in rec.Affected)
            {
                if (string.Equals(af.Ecosystem, f.Package.Ecosystem, StringComparison.OrdinalIgnoreCase) && string.Equals(af.PackageName, f.Package.Name, cmp))
                {
                    list.AddRange(af.VulnerableSymbols);
                }
            }
        }

        foreach (var u in input.UserSymbols)
        {
            if (ids.Contains(u.AdvisoryId) && (u.Package is null || string.Equals(u.Package, f.Package.Name, cmp)))
            {
                list.AddRange(u.Symbols);
            }
        }

        return VulnerableSymbols.Normalize(list);
    }

    /// <summary>Built-in curated symbols for a NuGet finding, by advisory id or alias. Only ever used to raise a verdict.</summary>
    public static IReadOnlyList<string> BuiltInSymbolsFor(Finding f)
    {
        if (f.Package.Ecosystem != Ecosystems.NuGet)
        {
            return [];
        }

        var ids = new HashSet<string>(f.Advisory.Aliases.Prepend(f.Advisory.Id), StringComparer.OrdinalIgnoreCase);
        return VulnerableSymbols.Normalize(VulnerableSymbols.BuiltInDotNet.Entries
            .Where(e => ids.Contains(e.AdvisoryId) && (e.Package is null || string.Equals(e.Package, f.Package.Name, StringComparison.OrdinalIgnoreCase)))
            .SelectMany(e => e.Symbols));
    }

    internal static string BaseTfm(string context)
    {
        var slash = context.IndexOf('/', StringComparison.Ordinal);
        return slash >= 0 ? context[..slash] : context;
    }

    internal static string AbsPath(string rootDir, string display) => Path.GetFullPath(Path.Combine(rootDir, display.Replace('/', Path.DirectorySeparatorChar)));

    private static ReachabilityInfo Unknown(string reason) => new() { Status = ReachabilityStatuses.Unknown, Reason = reason };

    /// <summary>One NuGet project + target framework.</summary>
    private sealed class NuGetProjectAnalysis
    {
        private string? _unknownReason;
        private IlReachabilityResult? _il;
        private readonly Dictionary<string, List<string>> _packageAssemblies = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, bool> _packageNoRuntime = new(StringComparer.OrdinalIgnoreCase);
        private int _missingLibraries;
        private string _rootDisplay = "";

        public static NuGetProjectAnalysis Run(string rootDir, string projectDisplay, string tfm, List<PackageOccurrence> occs, Action<string> verbose, CancellationToken ct)
        {
            var a = new NuGetProjectAnalysis();
            var csproj = AbsPath(rootDir, projectDisplay);
            var projDir = Path.GetDirectoryName(csproj)!;
            var asmName = AssemblyName(csproj);
            var output = FindOutput(rootDir, projDir, Path.GetFileNameWithoutExtension(csproj), asmName, tfm);
            if (output is null)
            {
                a._unknownReason = $"no build output for {projectDisplay} ({tfm}): build the project (dotnet build) before scanning with --reachability";
                verbose($"reachability: {a._unknownReason}");
                return a;
            }

            var outDir = Path.GetDirectoryName(output)!;
            var outDlls = SafeFiles(outDir, "*.dll")
                .GroupBy(p => Path.GetFileNameWithoutExtension(p), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var libraries = new List<string>();
            var packageAsmNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var g in occs.GroupBy(o => o.Name, StringComparer.OrdinalIgnoreCase))
            {
                var o = g.First();
                List<string> names;
                if (o.AssemblyCandidates is { } cands)
                {
                    names = cands.Select(Path.GetFileNameWithoutExtension).Where(n => !string.IsNullOrEmpty(n)).Select(n => n!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    a._packageNoRuntime[g.Key] = names.Count == 0;
                    foreach (var n in names)
                    {
                        var onDisk = cands.FirstOrDefault(c => string.Equals(Path.GetFileNameWithoutExtension(c), n, StringComparison.OrdinalIgnoreCase) && File.Exists(c))
                            ?? outDlls.GetValueOrDefault(n);
                        if (onDisk is null)
                        {
                            a._missingLibraries++;
                        }
                        else
                        {
                            libraries.Add(onDisk);
                        }
                    }
                }
                else
                {
                    // packages.lock.json inventory: assume assembly name == package id; search the output folder.
                    names = [g.Key];
                    if (outDlls.GetValueOrDefault(g.Key) is { } p)
                    {
                        libraries.Add(p);
                    }
                }

                a._packageAssemblies[g.Key] = names;
                packageAsmNames.UnionWith(names);
            }

            // Roots: the project's assembly plus first-party siblings in the output folder (project references).
            var roots = new List<string> { output };
            foreach (var (name, path) in outDlls.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                if (!packageAsmNames.Contains(name) && !string.Equals(path, output, StringComparison.OrdinalIgnoreCase) && !IsPlatformName(name) && !name.EndsWith(".resources", StringComparison.OrdinalIgnoreCase))
                {
                    roots.Add(path);
                }
            }

            libraries.AddRange(outDlls.Where(kv => packageAsmNames.Contains(kv.Key)).Select(kv => kv.Value));
            a._rootDisplay = string.Join(", ", roots.Select(Path.GetFileName));
            try
            {
                a._il = IlCallGraph.Analyze(roots, libraries.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), ct);
                if (a._il.RootAssemblies.Count == 0)
                {
                    a._unknownReason = $"build output {Path.GetFileName(output)} for {projectDisplay} is not a readable managed assembly";
                    a._il = null;
                }
                else
                {
                    verbose($"reachability: {projectDisplay} ({tfm}) analyzed {a._il.LoadedAssemblies.Count} assemblies from {outDir} (roots: {a._rootDisplay}; missing package assemblies: {a._missingLibraries})");
                }
            }
            catch (Exception ex) when (ex is IOException or BadImageFormatException or InvalidOperationException or UnauthorizedAccessException)
            {
                a._unknownReason = $"IL analysis of {projectDisplay} failed: {ex.Message}";
            }

            return a;
        }

        /// <param name="builtIn">Built-in curated symbols: a hit raises the verdict to reachable; a miss never lowers it.</param>
        public ReachabilityInfo Verdict(string package, IReadOnlyList<string> symbols, IReadOnlyList<string> builtIn)
        {
            if (_il is null)
            {
                return Unknown(_unknownReason ?? "not analyzed");
            }

            if (_packageNoRuntime.GetValueOrDefault(package))
            {
                return Unknown("package ships no runtime assembly for this target (build-time, analyzer, or content-only package)");
            }

            var names = _packageAssemblies.GetValueOrDefault(package) ?? [package];
            var used = names.Where(n => _il.UsedAssemblies.Contains(n.ToLowerInvariant())).ToList();
            if (used.Count == 0)
            {
                if (_missingLibraries > 0)
                {
                    return Unknown($"{_missingLibraries} package assemblies were not found on disk (restore packages so the NuGet global packages folder is populated); references through them cannot be ruled out");
                }

                return new ReachabilityInfo
                {
                    Status = ReachabilityStatuses.Unreachable,
                    Level = ReachabilityLevels.Package,
                    Evidence = [$"no IL reference to {string.Join(", ", names.Select(n => n + ".dll"))} from {_rootDisplay} or from reachable library code"],
                };
            }

            var entry = used.Select(n => _il.EntryChain(n.ToLowerInvariant())).FirstOrDefault(c => c is not null);
            var hits = Hits(used, symbols);
            string? reason = null;
            if (hits.Count == 0 && builtIn.Count > 0)
            {
                hits = Hits(used, builtIn);
                reason = $"vulnerable symbols from the built-in .NET symbol map {VulnerableSymbols.BuiltInDotNet.Version}";
            }

            if (hits.Count > 0)
            {
                return new ReachabilityInfo { Status = ReachabilityStatuses.Reachable, Level = ReachabilityLevels.Symbol, Evidence = hits, Reason = reason };
            }

            if (symbols.Count == 0)
            {
                return new ReachabilityInfo
                {
                    Status = ReachabilityStatuses.PackageReachable,
                    Level = ReachabilityLevels.Package,
                    Evidence = entry is null ? null : [entry],
                    Reason = builtIn.Count == 0
                        ? "no vulnerable-symbol data for this advisory; package code is referenced"
                        : $"package code is referenced; none of {builtIn.Count} vulnerable symbol(s) from the built-in .NET symbol map is reached (built-in data never lowers a verdict)",
                };
            }

            return new ReachabilityInfo
            {
                Status = ReachabilityStatuses.Unreachable,
                Level = ReachabilityLevels.Symbol,
                Evidence = entry is null ? [$"package is referenced, but none of {symbols.Count} vulnerable symbol(s) is reached"] : [$"package is referenced ({entry}), but none of {symbols.Count} vulnerable symbol(s) is reached"],
            };
        }

        private List<string> Hits(List<string> usedAssemblies, IReadOnlyList<string> symbols)
        {
            var hits = new List<string>();
            var canon = symbols.Select(VulnerableSymbols.CanonicalDotNet).Where(s => s.Length > 0).ToList();
            if (canon.Count == 0)
            {
                return hits;
            }

            foreach (var n in usedAssemblies)
            {
                var lower = n.ToLowerInvariant();
                if (!_il!.ReachedMembers.TryGetValue(lower, out var members))
                {
                    continue;
                }

                foreach (var m in members.Order(StringComparer.Ordinal))
                {
                    if (canon.Any(c => VulnerableSymbols.MatchesDotNet(m, c)))
                    {
                        hits.Add(_il.Chain(lower, m) ?? m);
                        if (hits.Count >= 3)
                        {
                            break;
                        }
                    }
                }
            }

            return hits;
        }

        private static bool IsPlatformName(string n) =>
            n.StartsWith("System.", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase)
            || n.StartsWith("runtime.", StringComparison.OrdinalIgnoreCase) || n is "mscorlib" or "netstandard" or "WindowsBase";

        private static string AssemblyName(string csproj)
        {
            try
            {
                var xml = NuGetProjectInspector.LoadMsBuildXml(csproj);
                var v = xml.Descendants().Where(e => e.Name.LocalName == "AssemblyName").Select(e => e.Value.Trim()).LastOrDefault(v => v.Length > 0 && !v.Contains("$(", StringComparison.Ordinal));
                if (v is not null)
                {
                    return v;
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or System.Xml.XmlException)
            {
            }

            return Path.GetFileNameWithoutExtension(csproj);
        }

        /// <summary>Newest "{asm}.dll" under bin/ (preferred), obj/ or artifacts/{bin,obj}/{project}/, skipping reference-assembly folders; TFM folder match preferred.</summary>
        private static string? FindOutput(string rootDir, string projDir, string projName, string asmName, string tfm)
        {
            var searchRoots = new[]
            {
                (Path.Combine(projDir, "bin"), 0),
                (Path.Combine(rootDir, "artifacts", "bin", projName), 0),
                (Path.Combine(projDir, "obj"), 1),
                (Path.Combine(rootDir, "artifacts", "obj", projName), 1),
            };
            var candidates = new List<(string Path, int Pref, bool TfmMatch, DateTime Time)>();
            foreach (var (dir, pref) in searchRoots)
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }

                foreach (var f in Walk(dir, 6))
                {
                    var name = Path.GetFileName(f);
                    if (!string.Equals(name, asmName + ".dll", StringComparison.OrdinalIgnoreCase) && !string.Equals(name, asmName + ".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var segs = Path.GetRelativePath(dir, Path.GetDirectoryName(f)!).Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                    if (segs.Any(s => s is "ref" or "refint" or "publish"))
                    {
                        continue;
                    }

                    var tfmMatch = tfm.Length == 0 || segs.Any(s => string.Equals(s, tfm, StringComparison.OrdinalIgnoreCase));
                    candidates.Add((f, pref, tfmMatch, File.GetLastWriteTimeUtc(f)));
                }
            }

            return candidates
                .OrderByDescending(c => c.TfmMatch)
                .ThenBy(c => c.Pref)
                .ThenByDescending(c => c.Time)
                .ThenBy(c => c.Path, StringComparer.Ordinal)
                .Select(c => c.Path)
                .FirstOrDefault();
        }

        private static IEnumerable<string> Walk(string dir, int depth)
        {
            foreach (var f in SafeFiles(dir, "*"))
            {
                yield return f;
            }

            if (depth == 0)
            {
                yield break;
            }

            string[] subs;
            try
            {
                subs = Directory.GetDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                yield break;
            }

            foreach (var s in subs.Order(StringComparer.Ordinal))
            {
                if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                foreach (var f in Walk(s, depth - 1))
                {
                    yield return f;
                }
            }
        }
    }

    internal static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        try
        {
            return Directory.GetFiles(dir, pattern).Order(StringComparer.Ordinal).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>One npm project / workspace.</summary>
    private sealed class NpmProjectAnalysis
    {
        private const int MaxFiles = 20000;
        private const long MaxFileBytes = 2 * 1024 * 1024;

        private static readonly HashSet<string> SourceExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro",
        };

        private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
        {
            "node_modules", ".git", "bin", "obj", ".vs", ".idea", "coverage", ".next", ".nuxt", ".turbo", ".cache",
        };

        private string? _unknownReason;
        private int _fileCount;
        private readonly Dictionary<string, (JsPackageUse Use, string Site)> _imports = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _stringRefs = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _scriptRefs = new(StringComparer.Ordinal);
        private Dictionary<string, List<string>> _children = new(StringComparer.Ordinal);
        private Dictionary<string, string> _aliasToName = new(StringComparer.Ordinal);
        private Dictionary<string, string>? _closure;

        public static NpmProjectAnalysis Run(string rootDir, string projectDisplay, string context, List<PackageOccurrence> occs, Action<string> verbose, CancellationToken ct)
        {
            var a = new NpmProjectAnalysis();
            var pkgJson = AbsPath(rootDir, projectDisplay);
            var baseDir = Path.GetDirectoryName(pkgJson)!;
            var dir = context is "" or "." ? baseDir : Path.GetFullPath(Path.Combine(baseDir, context.Replace('/', Path.DirectorySeparatorChar)));
            if (!Directory.Exists(dir))
            {
                a._unknownReason = $"workspace directory {context} not found";
                return a;
            }

            foreach (var o in occs)
            {
                if (o.LocalAlias is { Length: > 0 } alias)
                {
                    a._aliasToName.TryAdd(alias, o.Name);
                }

                foreach (var d in o.Dependencies ?? [])
                {
                    var at = d.LastIndexOf('@');
                    var child = at > 0 ? d[..at] : d;
                    if (!a._children.TryGetValue(o.Name, out var l))
                    {
                        a._children[o.Name] = l = [];
                    }

                    if (!l.Contains(child, StringComparer.Ordinal))
                    {
                        l.Add(child);
                    }
                }
            }

            a.ScanDir(dir, dir, isRoot: true, ct);
            a.ReadScripts(Path.Combine(dir, "package.json"));
            verbose($"reachability: npm {projectDisplay} ({context}) scanned {a._fileCount} source files, {a._imports.Count} imported packages");
            if (a._fileCount == 0)
            {
                a._unknownReason = $"no JavaScript/TypeScript sources found under {(context is "" or "." ? FileUtilDisplay(projectDisplay) : context)}";
            }

            return a;
        }

        private static string FileUtilDisplay(string projectDisplay)
        {
            var slash = projectDisplay.LastIndexOf('/');
            return slash >= 0 ? projectDisplay[..slash] + "/" : "./";
        }

        private void ScanDir(string dir, string projectDir, bool isRoot, CancellationToken ct)
        {
            if (_fileCount >= MaxFiles)
            {
                return;
            }

            // A nested package.json is a separate project/workspace.
            if (!isRoot && File.Exists(Path.Combine(dir, "package.json")))
            {
                return;
            }

            foreach (var f in SafeFiles(dir, "*"))
            {
                ct.ThrowIfCancellationRequested();
                var name = Path.GetFileName(f);
                var ext = Path.GetExtension(f);
                var isSource = SourceExtensions.Contains(ext) && !name.EndsWith(".d.ts", StringComparison.OrdinalIgnoreCase) && !name.EndsWith(".min.js", StringComparison.OrdinalIgnoreCase);
                var isConfig = isRoot && !isSource && (name.StartsWith('.') && name.EndsWith("rc", StringComparison.Ordinal) || (ext.Equals(".json", StringComparison.OrdinalIgnoreCase) && name is not ("package.json" or "package-lock.json" or "npm-shrinkwrap.json")));
                if (!isSource && !isConfig)
                {
                    continue;
                }

                string text;
                try
                {
                    var fi = new FileInfo(f);
                    if (fi.Length > MaxFileBytes || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    text = File.ReadAllText(f);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                var rel = Path.GetRelativePath(projectDir, f).Replace('\\', '/');
                var imports = JsImportScanner.Scan(text);
                if (isSource)
                {
                    _fileCount++;
                    foreach (var (pkg, use) in imports.Packages)
                    {
                        if (!_imports.TryGetValue(pkg, out var agg))
                        {
                            _imports[pkg] = agg = (new JsPackageUse { Line = use.Line }, $"{rel}:{use.Line}");
                        }

                        agg.Use.Members.UnionWith(use.Members);
                        agg.Use.Subpaths.UnionWith(use.Subpaths);
                        agg.Use.Escaped |= use.Escaped;
                    }
                }

                foreach (var (s, line) in imports.Strings)
                {
                    if (JsImportScanner.PackageOf(s) is var (p, _) && p.Length > 0)
                    {
                        _stringRefs.TryAdd(p, $"{rel}:{line}");
                    }
                }

                if (_fileCount >= MaxFiles)
                {
                    return;
                }
            }

            string[] subs;
            try
            {
                subs = Directory.GetDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return;
            }

            foreach (var s in subs.Order(StringComparer.Ordinal))
            {
                if (SkipDirs.Contains(Path.GetFileName(s)) || (File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                ScanDir(s, projectDir, isRoot: false, ct);
            }
        }

        private void ReadScripts(string packageJson)
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(packageJson), JsonUtil.DocOptions);
                foreach (var (name, cmd) in JsonUtil.StringMap(doc.RootElement, "scripts"))
                {
                    foreach (var word in cmd.Split([' ', '\t', '&', '|', ';', '(', ')', '"', '\''], StringSplitOptions.RemoveEmptyEntries))
                    {
                        _scriptRefs.TryAdd(word, $"package.json script \"{name}\"");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        private string Canonical(string importName) => _aliasToName.GetValueOrDefault(importName, importName);

        /// <summary>Packages reachable at package level: imported/string-referenced/script-invoked plus their lockfile dependency closure (→ why).</summary>
        private Dictionary<string, string> Closure()
        {
            if (_closure is not null)
            {
                return _closure;
            }

            var why = new Dictionary<string, string>(StringComparer.Ordinal);
            var queue = new Queue<string>();
            foreach (var p in _imports.Keys.Concat(_stringRefs.Keys).Concat(_scriptRefs.Keys.Where(_children.ContainsKey)).Select(Canonical))
            {
                if (why.TryAdd(p, p))
                {
                    queue.Enqueue(p);
                }
            }

            while (queue.Count > 0)
            {
                var cur = queue.Dequeue();
                foreach (var c in _children.GetValueOrDefault(cur) ?? [])
                {
                    if (why.TryAdd(c, why[cur] == cur ? cur : why[cur]))
                    {
                        queue.Enqueue(c);
                    }
                }
            }

            return _closure = why;
        }

        public ReachabilityInfo Verdict(string package, string? alias, bool isDev, IReadOnlyList<string> symbols)
        {
            if (_unknownReason is not null)
            {
                return Unknown(_unknownReason);
            }

            var importName = alias ?? package;
            if (_imports.TryGetValue(importName, out var imp) || (alias is not null && _imports.TryGetValue(package, out imp)))
            {
                var site = $"imported at {imp.Site}";
                if (symbols.Count == 0)
                {
                    return new ReachabilityInfo { Status = ReachabilityStatuses.PackageReachable, Level = ReachabilityLevels.Package, Evidence = [site], Reason = "no vulnerable-symbol data for this advisory; package is imported by first-party code" };
                }

                var hits = new List<string>();
                foreach (var sym in symbols)
                {
                    var (sub, member) = VulnerableSymbols.CanonicalNpm(sym, importName);
                    if (sub is null && member is null)
                    {
                        continue;
                    }

                    if ((sub is not null && imp.Use.Subpaths.Contains(sub)) || (member is not null && (imp.Use.Members.Contains(member) || imp.Use.Subpaths.Contains(member))))
                    {
                        hits.Add($"{sym} used ({site})");
                    }
                }

                if (hits.Count > 0)
                {
                    return new ReachabilityInfo { Status = ReachabilityStatuses.Reachable, Level = ReachabilityLevels.Symbol, Evidence = hits.Take(3).ToList() };
                }

                if (imp.Use.Escaped)
                {
                    return new ReachabilityInfo { Status = ReachabilityStatuses.PackageReachable, Level = ReachabilityLevels.Package, Evidence = [site], Reason = "the package binding is passed around or imported dynamically, so vulnerable-symbol use cannot be ruled out" };
                }

                return new ReachabilityInfo
                {
                    Status = ReachabilityStatuses.Unreachable,
                    Level = ReachabilityLevels.Symbol,
                    Evidence = [$"{site}; used exports: {(imp.Use.Members.Count + imp.Use.Subpaths.Count == 0 ? "(side-effect import)" : string.Join(", ", imp.Use.Members.Concat(imp.Use.Subpaths).Order(StringComparer.Ordinal).Take(10)))}; none of {symbols.Count} vulnerable symbol(s)"],
                };
            }

            if (_stringRefs.TryGetValue(importName, out var sref))
            {
                return new ReachabilityInfo { Status = ReachabilityStatuses.PackageReachable, Level = ReachabilityLevels.Package, Evidence = [$"referenced by name at {sref} (plugin/config convention)"], Reason = symbols.Count > 0 ? "loaded by name; vulnerable-symbol use inside the loader is not analyzed" : null };
            }

            if (_scriptRefs.TryGetValue(importName, out var script))
            {
                return new ReachabilityInfo { Status = ReachabilityStatuses.PackageReachable, Level = ReachabilityLevels.Package, Evidence = [$"invoked from {script}"] };
            }

            var closure = Closure();
            if (closure.TryGetValue(package, out var via))
            {
                return new ReachabilityInfo
                {
                    Status = ReachabilityStatuses.PackageReachable,
                    Level = ReachabilityLevels.Package,
                    Evidence = [$"dependency of {via}, which first-party code uses"],
                    Reason = symbols.Count > 0 ? "code inside npm packages is not analyzed, so vulnerable-symbol use by the depending package cannot be ruled out" : null,
                };
            }

            if (isDev)
            {
                return Unknown("dev dependency not imported by first-party sources; it may still run as a build/test tool");
            }

            return new ReachabilityInfo
            {
                Status = ReachabilityStatuses.Unreachable,
                Level = ReachabilityLevels.Package,
                Evidence = [$"no import/require of {importName} or of any package depending on it in {_fileCount} source file(s)"],
            };
        }
    }
}
