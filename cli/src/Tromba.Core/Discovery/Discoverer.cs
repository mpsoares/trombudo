using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;
using Tromba.Text;

namespace Tromba.Discovery;

public sealed class DiscoveryOptions
{
    public required string Target { get; init; }
    /// <summary>all | nuget | npm.</summary>
    public string Ecosystem { get; init; } = "all";
    public IReadOnlyList<string> ExcludePaths { get; init; } = [];
    public CancellationToken CancellationToken { get; init; }
    public Action<int, int>? InventoryProgress { get; init; }
    public Action<string>? VerboseLog { get; init; }
    /// <summary>
    /// Opt-in restore (<c>--allow-restore</c>), invoked only for a supported .csproj lacking both project.assets.json and
    /// packages.lock.json. Receives the absolute .csproj path; returns null on success or an error message (isolated failure).
    /// </summary>
    public Func<string, string?>? Restore { get; init; }
}

public sealed class DiscoveryResult
{
    public string RootDir { get; set; } = "";
    public List<PackageOccurrence> Occurrences { get; } = [];
    public List<InventoryFile> AssessedFiles { get; } = [];
    public CoverageSummary Coverage { get; } = new();
    public List<OperationalError> OperationalErrors { get; } = [];
    internal List<string> WorkspaceManifests { get; } = [];
    /// <summary>Project files that --ecosystem left out. They have no coverage item.</summary>
    internal List<string> OtherEcosystemManifests { get; } = [];
    public List<ContextGraph> Graphs { get; } = [];
}

/// <summary>Target validation failure (inaccessible path, unrecognized file type): exit code 2, fail fast.</summary>
public sealed class TargetException(string message, Exception? inner = null) : Exception(message, inner);

public static class Discoverer
{
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase) { ".git", "node_modules", "bin", "obj", ".vs", ".idea" };

    /// <summary>Bounded entry-screen hint. Inspect names only, without parsing, restoring or following directory links.</summary>
    public static IEnumerable<string> Preview(string target)
    {
        if (File.Exists(target))
        {
            yield return Path.GetFileName(target);
            yield break;
        }

        var dirs = new Queue<string>();
        dirs.Enqueue(target);
        var remaining = 512;
        while (dirs.TryDequeue(out var dir))
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                if (--remaining < 0) yield break;
                var name = Path.GetFileName(path);
                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (!SkipDirs.Contains(name)) dirs.Enqueue(path);
                }
                else if (name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)) yield return "*.csproj";
                else if (name.ToLowerInvariant() is "packages.config" or "packages.lock.json" or "package.json"
                    or "package-lock.json" or "npm-shrinkwrap.json" or "pnpm-lock.yaml" or "yarn.lock") yield return name;
            }
        }
    }

    private sealed class Found
    {
        public List<string> Csproj { get; } = [];
        public List<string> PackageJson { get; } = [];
        public List<string> PackagesConfig { get; } = [];
        public List<string> YarnLock { get; } = [];
        public List<string> PnpmLock { get; } = [];
    }

    public static DiscoveryResult DiscoverAndParse(DiscoveryOptions opts)
    {
        opts.CancellationToken.ThrowIfCancellationRequested();
        var res = new DiscoveryResult();
        string absTarget;
        try
        {
            absTarget = Path.GetFullPath(opts.Target);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new TargetException($"resolve target path \"{opts.Target}\": {ex.Message}", ex);
        }

        var includeNuGet = opts.Ecosystem is "all" or "nuget";
        var includeNpm = opts.Ecosystem is "all" or "npm";
        var found = new Found();

        void Classify(string path)
        {
            var lower = Path.GetFileName(path).ToLowerInvariant();
            if (lower.EndsWith(".csproj", StringComparison.Ordinal)) Add(includeNuGet, found.Csproj);
            else if (lower == "package.json") Add(includeNpm, found.PackageJson);
            else if (lower == "packages.config") Add(includeNuGet, found.PackagesConfig);
            else if (lower == "yarn.lock") Add(includeNpm, found.YarnLock);
            else if (lower == "pnpm-lock.yaml") Add(includeNpm, found.PnpmLock);

            void Add(bool selected, List<string> list)
            {
                if (selected) list.Add(path);
                else res.OtherEcosystemManifests.Add(FileUtil.DisplayPath(res.RootDir, path));
            }
        }

        if (File.Exists(absTarget))
        {
            res.RootDir = Path.GetDirectoryName(absTarget)!;
            var lower = Path.GetFileName(absTarget).ToLowerInvariant();
            if (!(lower.EndsWith(".csproj", StringComparison.Ordinal) || lower is "package.json" or "packages.config" or "yarn.lock" or "pnpm-lock.yaml"))
            {
                throw new TargetException($"unsupported target file \"{opts.Target}\"; expected a directory, *.csproj, package.json, packages.config, yarn.lock or pnpm-lock.yaml");
            }

            Classify(absTarget);
        }
        else if (Directory.Exists(absTarget))
        {
            res.RootDir = absTarget;
            Walk(absTarget, absTarget, Classify, res, opts.CancellationToken);
        }
        else
        {
            throw new TargetException($"target path \"{opts.Target}\" is not accessible: no such file or directory");
        }

        foreach (var list in new[] { found.Csproj, found.PackageJson, found.PackagesConfig, found.YarnLock, found.PnpmLock })
        {
            list.Sort(StringComparer.Ordinal);
        }

        var root = res.RootDir;
        bool Excluded(string rel, string ecosystem)
        {
            var pat = Glob.MatchPathOrAncestor(opts.ExcludePaths, rel);
            if (pat is null)
            {
                return false;
            }

            res.Coverage.Add(new CoverageItem { ProjectPath = rel, Ecosystem = ecosystem, Status = CoverageStatuses.Excluded, Reason = $"excluded by --exclude-path \"{pat}\"" });
            return true;
        }

        var total = found.PackagesConfig.Count + found.Csproj.Count + found.PackageJson.Count + found.PnpmLock.Count + found.YarnLock.Count;
        var processed = 0;
        void Next()
        {
            opts.CancellationToken.ThrowIfCancellationRequested();
            opts.InventoryProgress?.Invoke(processed++, total);
        }

        var packagesConfigDirs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in found.PackagesConfig)
        {
            Next();
            var rel = FileUtil.DisplayPath(root, p);
            if (Excluded(rel, Ecosystems.NuGet)) continue;
            packagesConfigDirs.Add(Path.GetDirectoryName(p)!);
            ProcessPackagesConfig(p, root, res);
        }

        foreach (var csproj in found.Csproj)
        {
            Next();
            ProcessCsproj(csproj, root, res, packagesConfigDirs, Excluded, opts);
        }

        // Shallowest first so root workspace lockfiles register member directories before members are visited.
        found.PackageJson.Sort((a, b) =>
        {
            var da = FileUtil.ToSlash(a).Count(c => c == '/');
            var db = FileUtil.ToSlash(b).Count(c => c == '/');
            return da != db ? da.CompareTo(db) : string.CompareOrdinal(a, b);
        });

        var coveredWorkspaceDirs = new HashSet<string>(StringComparer.Ordinal);
        var handledNpmDirs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pkgJson in found.PackageJson)
        {
            Next();
            handledNpmDirs.Add(Path.GetDirectoryName(pkgJson)!);
            ProcessPackageJson(pkgJson, root, res, coveredWorkspaceDirs, Excluded);
        }

        // yarn.lock / pnpm-lock.yaml without a discovered package.json (single-file target, or lockfile-only directory).
        foreach (var lockFile in found.PnpmLock.Concat(found.YarnLock).Order(StringComparer.Ordinal))
        {
            Next();
            var dir = Path.GetDirectoryName(lockFile)!;
            if (!handledNpmDirs.Add(dir) || coveredWorkspaceDirs.Contains(Path.GetFullPath(dir)))
            {
                continue;
            }

            var siblingManifest = Path.Combine(dir, "package.json");
            var display = File.Exists(siblingManifest) ? siblingManifest : lockFile;
            if (Excluded(FileUtil.DisplayPath(root, display), Ecosystems.Npm))
            {
                continue;
            }

            ProcessNpmLock(display, File.Exists(siblingManifest) ? siblingManifest : null, lockFile, root, res, coveredWorkspaceDirs);
        }

        opts.InventoryProgress?.Invoke(total, total);
        res.Coverage.RecomputePercent();
        SortResult(res);
        return res;
    }

    private static void Walk(string dir, string root, Action<string> classify, DiscoveryResult res, CancellationToken ct)
    {
        string[] entries;
        try
        {
            entries = Directory.GetFileSystemEntries(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            res.OperationalErrors.Add(new OperationalError { Code = "DISCOVERY_READ_ERROR", Scope = FileUtil.DisplayPath(root, dir), Message = ex.Message });
            return;
        }

        Array.Sort(entries, StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(entry);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                res.OperationalErrors.Add(new OperationalError { Code = "DISCOVERY_READ_ERROR", Scope = FileUtil.DisplayPath(root, entry), Message = ex.Message });
                continue;
            }

            if ((attrs & FileAttributes.Directory) != 0)
            {
                // Never descend into symlinked/junction directories (loop safety; matches non-following walk semantics).
                if ((attrs & FileAttributes.ReparsePoint) != 0 || SkipDirs.Contains(Path.GetFileName(entry)))
                {
                    continue;
                }

                Walk(entry, root, classify, res, ct);
            }
            else
            {
                classify(entry);
            }
        }
    }

    private static void ProcessCsproj(string csproj, string root, DiscoveryResult res, HashSet<string> packagesConfigDirs, Func<string, string, bool> excluded, DiscoveryOptions opts)
    {
        var relProj = FileUtil.DisplayPath(root, csproj);
        if (excluded(relProj, Ecosystems.NuGet))
        {
            return;
        }

        NuGetProjectInfo info;
        try
        {
            info = NuGetProjectInspector.Inspect(csproj, root);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Failed, Reason = ex.Message });
            res.OperationalErrors.Add(new OperationalError { Code = "NUGET_PROJECT_PARSE_ERROR", Scope = relProj, Message = ex.Message });
            return;
        }

        var assetsPath = NuGetProjectInspector.ResolveProjectAssetsPath(info);
        var lockPath = NuGetProjectInspector.ResolvePackagesLockPath(info);
        var assetsExists = File.Exists(assetsPath);

        if (!info.IsSdkStyle && !info.HasPackageReferences && !assetsExists && lockPath is null)
        {
            if (packagesConfigDirs.Contains(info.ProjectDir))
            {
                return; // assessed through its packages.config
            }

            const string reason = "legacy non-SDK .csproj without PackageReference or packages.config is not supported (requires SDK-style, PackageReference or packages.config)";
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Unsupported, Reason = reason });
            return;
        }

        if (!assetsExists && lockPath is null && opts.Restore is not null)
        {
            opts.VerboseLog?.Invoke($"project.assets.json missing for {relProj}; invoking opt-in dotnet restore");
            if (opts.Restore(Path.GetFullPath(csproj)) is { } restoreError)
            {
                res.Coverage.Add(new CoverageItem { ProjectPath = relProj, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Failed, Reason = $"dotnet restore failed: {restoreError}" });
                res.OperationalErrors.Add(new OperationalError { Code = "DOTNET_RESTORE_FAILED", Scope = relProj, Message = restoreError });
                return;
            }

            assetsExists = File.Exists(assetsPath);
        }

        string inventoryPath;
        string errorCode;
        Func<string, string, string, InventoryParseResult> parse;
        if (assetsExists)
        {
            inventoryPath = assetsPath;
            errorCode = "NUGET_ASSETS_PARSE_ERROR";
            parse = ProjectAssetsParser.Parse;
        }
        else if (lockPath is not null)
        {
            inventoryPath = lockPath;
            errorCode = "NUGET_LOCK_PARSE_ERROR";
            parse = PackagesLockParser.Parse;
        }
        else
        {
            res.Coverage.Add(new CoverageItem
            {
                ProjectPath = relProj,
                Ecosystem = Ecosystems.NuGet,
                Status = CoverageStatuses.Unassessed,
                Reason = "missing project.assets.json and packages.lock.json",
                Instructions = $"Run 'dotnet restore \"{relProj}\"' (or re-run tromba with --allow-restore) to generate obj/project.assets.json, or enable packages.lock.json via <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>.",
            });
            return;
        }

        var relInv = FileUtil.DisplayPath(root, inventoryPath);
        InventoryParseResult parsed;
        try
        {
            parsed = parse(inventoryPath, relProj, relInv);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, InventoryPath = relInv, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Failed, Reason = ex.Message });
            res.OperationalErrors.Add(new OperationalError { Code = errorCode, Scope = relInv, Message = ex.Message });
            return;
        }

        if (info.IsTestProject)
        {
            parsed.Occurrences.ForEach(o => o.IsTestProject = true);
            parsed.Graphs.ForEach(g => g.IsTestProject = true);
        }
        else if (Engine.TestProjectDetector.IsTestPath(relProj))
        {
            parsed.Graphs.ForEach(g => g.IsTestProject = true);
        }

        res.AssessedFiles.Add(parsed.InventoryFile);
        res.Occurrences.AddRange(parsed.Occurrences);
        res.Graphs.AddRange(parsed.Graphs);
        res.Coverage.UnresolvedItems.AddRange(parsed.Unresolved);
        res.Coverage.Add(new CoverageItem
        {
            ProjectPath = relProj,
            InventoryPath = relInv,
            Ecosystem = Ecosystems.NuGet,
            Status = CoverageStatuses.Assessed,
            Reason = assetsExists && info.ManagePackageVersionsCentrally ? "assessed via project.assets.json (Central Package Management detected)" : null,
        });
    }

    private static void ProcessPackageJson(string pkgJson, string root, DiscoveryResult res, HashSet<string> coveredWorkspaceDirs, Func<string, string, bool> excluded)
    {
        var relProj = FileUtil.DisplayPath(root, pkgJson);
        if (excluded(relProj, Ecosystems.Npm))
        {
            return;
        }

        var dir = Path.GetDirectoryName(pkgJson)!;
        var lockPath = NpmLockfiles.Select(n => Path.Combine(dir, n)).FirstOrDefault(File.Exists);
        if (lockPath is null)
        {
            if (coveredWorkspaceDirs.Contains(Path.GetFullPath(dir)))
            {
                res.WorkspaceManifests.Add(relProj);
                return;
            }

            res.Coverage.Add(new CoverageItem
            {
                ProjectPath = relProj,
                Ecosystem = Ecosystems.Npm,
                Status = CoverageStatuses.Unassessed,
                Reason = "missing lockfile (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml or yarn.lock)",
                Instructions = $"Run 'npm install --package-lock-only' (or 'pnpm install --lockfile-only' / 'yarn install --mode=update-lockfile') in the directory containing \"{relProj}\" to generate a lockfile.",
            });
            return;
        }

        ProcessNpmLock(pkgJson, pkgJson, lockPath, root, res, coveredWorkspaceDirs);
    }

    /// <summary>Lockfile precedence within one directory: npm-shrinkwrap.json, package-lock.json, pnpm-lock.yaml, yarn.lock.</summary>
    private static readonly string[] NpmLockfiles = ["npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"];

    private static void ProcessNpmLock(string projectFile, string? pkgJson, string lockPath, string root, DiscoveryResult res, HashSet<string> coveredWorkspaceDirs)
    {
        var relProj = FileUtil.DisplayPath(root, projectFile);
        var relLock = FileUtil.DisplayPath(root, lockPath);
        var kind = Path.GetFileName(lockPath).ToLowerInvariant();
        if (kind == "yarn.lock" && pkgJson is null)
        {
            res.Coverage.Add(new CoverageItem
            {
                ProjectPath = relProj, InventoryPath = relLock, Ecosystem = Ecosystems.Npm, Status = CoverageStatuses.Unassessed,
                Reason = "yarn.lock without a sibling package.json (direct dependencies cannot be determined)",
                Instructions = "Scan the directory containing both package.json and yarn.lock.",
            });
            return;
        }

        InventoryParseResult parsed;
        try
        {
            parsed = kind switch
            {
                "pnpm-lock.yaml" => PnpmLockParser.Parse(lockPath, relProj, relLock),
                "yarn.lock" => YarnLockParser.Parse(lockPath, pkgJson, relProj, relLock),
                _ => NpmLockfileParser.Parse(lockPath, pkgJson, relProj, relLock, kind),
            };
        }
        catch (UnsupportedLockfileException ex)
        {
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, InventoryPath = relLock, Ecosystem = Ecosystems.Npm, Status = CoverageStatuses.Unsupported, Reason = ex.Message });
            return;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, InventoryPath = relLock, Ecosystem = Ecosystems.Npm, Status = CoverageStatuses.Failed, Reason = ex.Message });
            var code = kind switch { "pnpm-lock.yaml" => "PNPM_LOCK_PARSE_ERROR", "yarn.lock" => "YARN_LOCK_PARSE_ERROR", _ => "NPM_LOCK_PARSE_ERROR" };
            res.OperationalErrors.Add(new OperationalError { Code = code, Scope = relLock, Message = ex.Message });
            return;
        }

        foreach (var ws in parsed.WorkspaceDirs)
        {
            coveredWorkspaceDirs.Add(ws);
        }

        if (Engine.TestProjectDetector.IsTestPath(relProj))
        {
            parsed.Graphs.ForEach(g => g.IsTestProject = true);
        }

        res.AssessedFiles.Add(parsed.InventoryFile);
        res.Occurrences.AddRange(parsed.Occurrences);
        res.Graphs.AddRange(parsed.Graphs);
        res.Coverage.UnresolvedItems.AddRange(parsed.Unresolved);
        res.Coverage.Add(new CoverageItem { ProjectPath = relProj, InventoryPath = relLock, Ecosystem = Ecosystems.Npm, Status = CoverageStatuses.Assessed });
    }

    private static void ProcessPackagesConfig(string configPath, string root, DiscoveryResult res)
    {
        var dir = Path.GetDirectoryName(configPath)!;
        string[] siblings;
        try
        {
            siblings = Directory.GetFiles(dir, "*.csproj").Order(StringComparer.Ordinal).ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            siblings = [];
        }

        var csproj = siblings.FirstOrDefault();
        var relInv = FileUtil.DisplayPath(root, configPath);
        var relProj = csproj is null ? relInv : FileUtil.DisplayPath(root, csproj);
        var isTest = false;
        if (csproj is not null)
        {
            try
            {
                isTest = NuGetProjectInspector.Inspect(csproj, root).IsTestProject;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or System.Xml.XmlException)
            {
                // Test detection is best-effort; the packages.config stays authoritative for the inventory.
            }
        }

        InventoryParseResult parsed;
        try
        {
            parsed = PackagesConfigParser.Parse(configPath, root, relProj, relInv, isTest);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            res.Coverage.Add(new CoverageItem { ProjectPath = relProj, InventoryPath = relInv, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Failed, Reason = ex.Message });
            res.OperationalErrors.Add(new OperationalError { Code = "NUGET_PACKAGES_CONFIG_PARSE_ERROR", Scope = relInv, Message = ex.Message });
            return;
        }

        if (isTest || Engine.TestProjectDetector.IsTestPath(relProj))
        {
            parsed.Graphs.ForEach(g => g.IsTestProject = true);
        }

        res.AssessedFiles.Add(parsed.InventoryFile);
        res.Occurrences.AddRange(parsed.Occurrences);
        res.Graphs.AddRange(parsed.Graphs);
        res.Coverage.UnresolvedItems.AddRange(parsed.Unresolved);
        res.Coverage.Add(new CoverageItem
        {
            ProjectPath = relProj, InventoryPath = relInv, Ecosystem = Ecosystems.NuGet, Status = CoverageStatuses.Assessed,
            Reason = "assessed via legacy packages.config (flat list: every package is reported as direct)",
        });
    }

    private static void SortResult(DiscoveryResult res)
    {
        res.AssessedFiles.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        var items = res.Coverage.Items.OrderBy(a => a.ProjectPath, StringComparer.Ordinal).ThenBy(a => a.InventoryPath ?? "", StringComparer.Ordinal).ToList();
        res.Coverage.Items.Clear();
        res.Coverage.Items.AddRange(items);
        var unresolved = res.Coverage.UnresolvedItems.OrderBy(a => a.ProjectPath, StringComparer.Ordinal).ThenBy(a => a.Name, StringComparer.Ordinal).ToList();
        res.Coverage.UnresolvedItems.Clear();
        res.Coverage.UnresolvedItems.AddRange(unresolved);
        // Stable sort (List.Sort is unstable): order by composite key, then original index.
        var ordered = res.Occurrences
            .Select((o, i) => (o, i))
            .OrderBy(x => x.o.Ecosystem, StringComparer.Ordinal)
            .ThenBy(x => x.o.Name, StringComparer.Ordinal)
            .ThenBy(x => x.o.ResolvedVersion, StringComparer.Ordinal)
            .ThenBy(x => x.o.ProjectPath, StringComparer.Ordinal)
            .ThenBy(x => x.o.Context, StringComparer.Ordinal)
            .ThenBy(x => x.i)
            .Select(x => x.o)
            .ToList();
        res.Occurrences.Clear();
        res.Occurrences.AddRange(ordered);
        var orderedGraphs = res.Graphs
            .OrderBy(g => g.Ecosystem, StringComparer.Ordinal)
            .ThenBy(g => g.ProjectPath, StringComparer.Ordinal)
            .ThenBy(g => g.Context, StringComparer.Ordinal)
            .ThenBy(g => g.InventoryPath, StringComparer.Ordinal)
            .ToList();
        res.Graphs.Clear();
        res.Graphs.AddRange(orderedGraphs);
    }
}
