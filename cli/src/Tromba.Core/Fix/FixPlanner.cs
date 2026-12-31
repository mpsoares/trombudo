using Tromba.Model;
using Tromba.Render;
using Tromba.Versioning;

namespace Tromba.Fix;

public sealed record FixOptions
{
    /// <summary>Largest version jump applied automatically: patch | minor | major.</summary>
    public string MaxUpgrade { get; init; } = "minor";
    /// <summary>Pin / override transitive packages (CPM PackageVersion, explicit PackageReference, npm/pnpm overrides, yarn resolutions).</summary>
    public bool Transitive { get; init; } = true;

    internal bool AllowsUpgrade(string upgradeType) => MaxUpgrade switch
    {
        "patch" => upgradeType == "patch",
        "minor" => upgradeType is "patch" or "minor",
        "major" => upgradeType is "patch" or "minor" or "major",
        _ => false,
    };
}

/// <summary>One edit to one file.</summary>
public sealed record FixChange(string Ecosystem, string Package, string From, string To, string File, string How);

/// <summary>A fixable package the tool will not edit, with the reason and the commands a human can run.</summary>
public sealed record FixManual(string Ecosystem, string Package, string Version, string? Target, string Reason, IReadOnlyList<string> Commands);

/// <summary>A package left out by policy (no fix published, above --max-upgrade, transitive with --no-transitive).</summary>
public sealed record FixSkip(string Ecosystem, string Package, string Version, string? Target, string Reason);

/// <summary>A (package, vulnerable version, project) that must be gone after verification, plus its intended replacement version when targeted.</summary>
public sealed record FixTarget(string Ecosystem, string Package, string ResolvedVersion, string ProjectPath, string? TargetVersion = null);

// A direct dependency is identified by its manifest and local key, even when several keys resolve to one package.
internal readonly record struct NpmDeclaration(string ProjectPath, string Context, string Package, string LocalName);

/// <summary>A verification command; <see cref="WorkingDirectory"/> is relative to the scan root.</summary>
public sealed record VerifyStep(string Tool, IReadOnlyList<string> Args, string WorkingDirectory)
{
    public string Display => string.Join(' ', new[] { Tool }.Concat(Args.Select(a => a.Contains(' ', StringComparison.Ordinal) ? $"\"{a}\"" : a)));
}

public sealed class FixPlan
{
    public required string Root { get; init; }
    public List<TextDoc> Files { get; } = [];
    public List<FixChange> Changes { get; } = [];
    public List<FixManual> Manual { get; } = [];
    public List<FixSkip> Skipped { get; } = [];
    public List<FixTarget> Targets { get; } = [];
    internal Dictionary<NpmDeclaration, FixTarget> DirectNpmTargets { get; } = [];
    internal HashSet<FixTarget> NpmOverrides { get; } = [];
    /// <summary>Locations of a planned package@version this plan does not fix (manual items); verification does not require them gone.</summary>
    public List<FixTarget> Untargeted { get; } = [];
    public List<VerifyStep> Steps { get; } = [];
    /// <summary>Generated files a verification run may rewrite (lockfiles, restore outputs); snapshotted for rollback.</summary>
    public List<string> Snapshots { get; } = [];
    /// <summary>Pre-scan active finding keys so verification only flags findings newly introduced by the upgrade.</summary>
    public HashSet<string> PreExistingFindings { get; } = new(StringComparer.Ordinal);
    public List<string> Notes { get; } = [];
}

/// <summary>
/// Turns a scan's action plan into concrete file edits. Nothing is written here: the plan holds edited in-memory copies of
/// each file and <see cref="FixExecutor"/> applies them. Versions are only ever raised; anything ambiguous (ranges, floating
/// versions, multiply-defined properties, non-registry specs) becomes a manual item instead of a guess.
/// </summary>
public sealed class FixPlanner
{
    private static readonly string[] NpmSections = ["dependencies", "devDependencies", "optionalDependencies"];
    private readonly string _root;
    private readonly IManifestLocator _locator;
    private readonly IReadOnlyList<PackageOccurrence> _occurrences;
    private readonly FixOptions _opts;
    private readonly Dictionary<string, TextDoc> _docs = new(StringComparer.Ordinal);
    private readonly FixPlan _plan;
    private readonly HashSet<string> _nugetProjects = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, string> _npmRoots = new(StringComparer.Ordinal);

    private FixPlanner(string root, IManifestLocator locator, IReadOnlyList<PackageOccurrence> occurrences, FixOptions opts)
    {
        _root = root;
        _locator = locator;
        _occurrences = occurrences;
        _opts = opts;
        _plan = new FixPlan { Root = root };
    }

    public static FixPlan Build(AssessmentReport report, IReadOnlyList<PackageOccurrence> occurrences, FixOptions opts, IReadOnlyList<Finding>? allActiveFindings = null)
    {
        var target = Path.GetFullPath(report.Metadata.TargetPath);
        var root = Path.TrimEndingDirectorySeparator(File.Exists(target) ? Path.GetDirectoryName(target)! : target);
        var locator = FileManifestLocator.ForTarget(root) ?? throw new FixFileException($"target \"{report.Metadata.TargetPath}\" is not a local directory");
        var p = new FixPlanner(root, locator, occurrences, opts);
        var preExisting = allActiveFindings is { Count: > 0 } ? allActiveFindings : report.Findings;
        foreach (var f in preExisting)
        {
            var advIds = f.Advisory.Aliases.Prepend(f.Advisory.Id);
            if (f.Locations.Count == 0)
            {
                foreach (var id in advIds)
                {
                    p._plan.PreExistingFindings.Add(FindingKey(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, "", f.DependencyContext.Relationship, id));
                }
            }
            else
            {
                foreach (var l in f.Locations)
                {
                    foreach (var id in advIds)
                    {
                        p._plan.PreExistingFindings.Add(FindingKey(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, l.ProjectPath, l.DependencyContext, id));
                    }
                }
            }
        }

        p.Run(ActionPlan.Build(report, locator));
        return p._plan;
    }

    internal static string FindingKey(string ecosystem, string package, string version, string projectPath, string dependencyContext, string advisoryId) =>
        $"{ecosystem.Trim().ToLowerInvariant()}|{package.Trim().ToLowerInvariant()}|{version.Trim()}|{projectPath.Trim().Replace('\\', '/')}|{dependencyContext.Trim().ToLowerInvariant()}|{advisoryId.Trim().ToUpperInvariant()}";

    private void Run(ActionPlan action)
    {
        foreach (var item in action.Items)
        {
            var g = item.Group;
            if (g.TargetFix is null && g.Findings[0].FeedFix is { } blocked)
            {
                _plan.Manual.Add(new FixManual(g.Ecosystem, g.Name, g.ResolvedVersion, blocked.Published, blocked.Reason, []));
                continue;
            }

            if (g.TargetFix is null)
            {
                _plan.Skipped.Add(new FixSkip(g.Ecosystem, g.Name, g.ResolvedVersion, null,
                    g.FixableCount > 0 ? "no single fixed version avoids all active advisories" : "no published fixed version"));
                continue;
            }

            if (!_opts.AllowsUpgrade(item.UpgradeType))
            {
                var reason = item.UpgradeType == "upgrade"
                    ? $"unclassified upgrade cannot be checked against --max-upgrade {_opts.MaxUpgrade}"
                    : $"{item.UpgradeType} upgrade exceeds --max-upgrade {_opts.MaxUpgrade}";
                _plan.Skipped.Add(new FixSkip(g.Ecosystem, g.Name, g.ResolvedVersion, g.TargetFix, reason));
                continue;
            }

            var locs = g.Findings.SelectMany(f => f.Locations)
                .DistinctBy(l => (l.ProjectPath, l.Context, l.InventoryPath, l.LocalAlias, l.DependencyContext, l.DependencyPath is { Count: > 1 } dp ? dp[1] : ""))
                .ToList();
            try
            {
                if (g.Ecosystem == Ecosystems.NuGet)
                {
                    PlanNuGet(item, locs);
                }
                else
                {
                    PlanNpm(item, locs);
                }
            }
            catch (FixFileException ex)
            {
                Manual(item, ex.Message);
            }

            // Every other location of this package@version is left to a human; verification ignores exactly those.
            foreach (var proj in locs.Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
            {
                var t = new FixTarget(g.Ecosystem, g.Name, g.ResolvedVersion, proj);
                if (!_plan.Targets.Any(x => SameTargetLocation(x, t)) && !_plan.Untargeted.Any(x => SameTargetLocation(x, t)))
                {
                    _plan.Untargeted.Add(t);
                }
            }
        }

        foreach (var proj in _nugetProjects.Order(StringComparer.Ordinal))
        {
            _plan.Steps.Add(new VerifyStep("dotnet", ["restore", Path.GetFullPath(Path.Combine(_root, proj)), "--force-evaluate"], Dir(proj)));
            _plan.Steps.Add(new VerifyStep("dotnet", ["build", Path.GetFullPath(Path.Combine(_root, proj)), "--no-restore", "-nologo", "-v", "q"], Dir(proj)));
        }

        foreach (var (dir, tool) in _npmRoots)
        {
            _plan.Steps.Add(tool switch
            {
                "pnpm" => new VerifyStep("pnpm", ["install", "--lockfile-only", "--ignore-scripts"], dir),
                "yarn-berry" => new VerifyStep("yarn", ["install", "--mode=update-lockfile"], dir),
                "yarn" => new VerifyStep("yarn", ["install", "--ignore-scripts", "--non-interactive"], dir),
                _ => new VerifyStep("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], dir),
            });
            if (tool == "yarn")
            {
                _plan.Notes.Add($"{dir}: Yarn classic has no lockfile-only mode; verification updates node_modules, which is not rolled back.");
            }
        }

        // Restoring one project restores its whole ProjectReference closure, so every NuGet project's restore outputs are
        // snapshotted; lockfiles of every touched npm root likewise.
        if (_nugetProjects.Count > 0)
        {
            foreach (var proj in _occurrences.Where(o => o.Ecosystem == Ecosystems.NuGet).Select(o => o.ProjectPath).Distinct(StringComparer.Ordinal))
            {
                _plan.Snapshots.AddRange(RestoreOutputs(proj));
            }
        }

        foreach (var dir in _npmRoots.Keys)
        {
            foreach (var f in new[] { "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock" })
            {
                _plan.Snapshots.Add(Join(dir, f));
            }
        }

        _plan.Files.AddRange(_docs.Values.Where(d => d.Changed).OrderBy(d => d.RelativePath, StringComparer.Ordinal));
        var dedup = _plan.Snapshots.Distinct(StringComparer.Ordinal).Except(_plan.Files.Select(f => f.RelativePath), StringComparer.Ordinal).ToList();
        _plan.Snapshots.Clear();
        _plan.Snapshots.AddRange(dedup);
    }

    // ---------------------------------------------------------------- NuGet

    private void PlanNuGet(ActionItem item, List<FindingLocation> locs)
    {
        var g = item.Group;
        var target = g.TargetFix!;
        var legacy = locs.Where(l => Kind(l.InventoryPath) == "packages.config").ToList();
        if (legacy.Count > 0)
        {
            Manual(item, "packages.config project: NuGet 2 tooling must update packages.config and the packages/ folder together", item.FixCommands);
            locs = locs.Except(legacy).ToList();
        }

        var directProjects = locs.Where(l => l.DependencyContext == DependencyRelationships.Direct).Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var handled = false;
        var notDeclared = new List<string>();
        foreach (var proj in directProjects)
        {
            var r = NuGetDirect(g, proj, target);
            if (r == Outcome.NotDeclared)
            {
                notDeclared.Add(proj);
                continue;
            }

            if (r is Outcome.Changed or Outcome.Already)
            {
                handled = true;
                _nugetProjects.Add(proj);
                AddTarget(new FixTarget(g.Ecosystem, g.Name, g.ResolvedVersion, proj, target));
            }
        }

        // A direct location with no declaration in the csproj or Directory.Build.* inherits it through a ProjectReference.
        if (notDeclared.Count > 0 && !handled)
        {
            Manual(item, $"no PackageReference for {g.Name} found in {string.Join(", ", notDeclared)} or its Directory.Build.props/targets", item.FixCommands);
        }

        var transitive = locs.Where(l => l.DependencyContext != DependencyRelationships.Direct && !directProjects.Contains(l.ProjectPath, StringComparer.Ordinal)).ToList();
        if (transitive.Count == 0)
        {
            return;
        }

        if (!_opts.Transitive)
        {
            _plan.Skipped.Add(new FixSkip(g.Ecosystem, g.Name, g.ResolvedVersion, target, "transitive (--no-transitive)"));
            return;
        }

        // A pin flows to every project that references the pinned one, so a project that reaches the package through a
        // ProjectReference (path[1] is a project label, not "Pkg@ver") is covered when that referenced project is fixed in this
        // plan. Otherwise (the referenced project does not itself resolve the vulnerable version, or is left manual) it is pinned
        // too. Projects are decided closest-to-the-package first so chains (Tests -> Api -> Infrastructure) resolve in order.
        var fixedHere = new HashSet<string>(_plan.Targets.Where(t => SameGroup(t, g)).Select(t => t.ProjectPath), StringComparer.Ordinal);
        var ordered = transitive
            .GroupBy(l => l.ProjectPath, StringComparer.Ordinal)
            .Select(grp => (Project: grp.Key, Via: grp.Select(ProjectHop).ToList(), Depth: grp.Min(l => l.DependencyPath?.Count ?? 0)))
            .OrderBy(x => x.Via.Any(v => v is null) ? 0 : 1)
            .ThenBy(x => x.Depth)
            .ThenBy(x => x.Project, StringComparer.Ordinal)
            .ToList();
        foreach (var (proj, via, _) in ordered)
        {
            var coveredBy = via.All(v => v is not null)
                ? via.Select(v => ProjectByLabel(v!)).FirstOrDefault(q => q is not null && fixedHere.Contains(q))
                : null;
            if (coveredBy is null)
            {
                NuGetPin(g, proj, target);
            }
            else
            {
                _plan.Notes.Add($"{proj}: {g.Name}@{g.ResolvedVersion} arrives through {coveredBy}, which is fixed by this plan");
            }

            // Restoring a project never re-restores the projects that reference it, so covered projects are restored too.
            _nugetProjects.Add(proj);
            fixedHere.Add(proj);
            AddTarget(new FixTarget(g.Ecosystem, g.Name, g.ResolvedVersion, proj, target));
        }
    }

    /// <summary>The ProjectReference a transitive location enters through, or null when the first hop is a package.</summary>
    private static string? ProjectHop(FindingLocation l) =>
        l.DependencyPath is { Count: > 2 } dp && !dp[1].Contains('@', StringComparison.Ordinal) ? dp[1] : null;

    /// <summary>The scanned NuGet project whose file stem matches a project label from the restore graph; null when absent or ambiguous.</summary>
    private string? ProjectByLabel(string label)
    {
        var hits = _occurrences.Where(o => o.Ecosystem == Ecosystems.NuGet).Select(o => o.ProjectPath).Distinct(StringComparer.Ordinal)
            .Where(p => string.Equals(Stem(p), label, StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
        return hits.Count == 1 ? hits[0] : null;
    }

    private static string Stem(string path)
    {
        var n = path.Replace('\\', '/');
        n = n[(n.LastIndexOf('/') + 1)..];
        var dot = n.LastIndexOf('.');
        return dot > 0 ? n[..dot] : n;
    }

    private static bool SameGroup(FixTarget t, PackageGroup g) =>
        t.Ecosystem == g.Ecosystem && string.Equals(t.Package, g.Name, StringComparison.OrdinalIgnoreCase) && t.ResolvedVersion == g.ResolvedVersion;

    private static bool SameTargetLocation(FixTarget a, FixTarget b) =>
        a.Ecosystem == b.Ecosystem
        && string.Equals(a.Package, b.Package, StringComparison.OrdinalIgnoreCase)
        && a.ResolvedVersion == b.ResolvedVersion
        && a.ProjectPath == b.ProjectPath;

    private void AddTarget(FixTarget t)
    {
        if (!_plan.Targets.Any(x => SameTargetLocation(x, t)))
        {
            _plan.Targets.Add(t);
        }
    }

    private enum Outcome
    {
        Changed,
        Already,
        Manual,
        NotDeclared,
    }

    private Outcome NuGetDirect(PackageGroup g, string proj, string target)
    {
        var candidates = new List<string> { proj };
        if (Nearest(proj, "Directory.Build.props") is { } dbp) candidates.Add(dbp);
        if (Nearest(proj, "Directory.Build.targets") is { } dbt) candidates.Add(dbt);
        foreach (var file in candidates)
        {
            var doc = Doc(file);
            if (MsBuildText.Tag(doc.Text, "PackageReference", g.Name) is not { } tag)
            {
                continue;
            }

            var slot = MsBuildText.ItemVersion(doc.Text, tag, "PackageReference");
            if (slot is null)
            {
                if (_locator.CentralPackagesFile(proj) is not { } props)
                {
                    ManualG(g, $"{file}: PackageReference {g.Name} has no Version and no Directory.Packages.props applies");
                    return Outcome.Manual;
                }

                return Central(g, props, proj, target, insert: false, how: "central PackageVersion");
            }

            return Slot(g, doc, slot, proj, target, $"PackageReference {slot.Kind}");
        }

        return Outcome.NotDeclared;
    }

    private void NuGetPin(PackageGroup g, string proj, string target)
    {
        if (_locator.CentralPackagesFile(proj) is { } props)
        {
            var pinning = PinningState(proj, props);
            if (pinning == "false")
            {
                // Transitive pinning explicitly disabled: promote the package to a (version-less) direct reference instead.
                var csproj = Doc(proj);
                if (MsBuildText.Tag(csproj.Text, "PackageReference", g.Name) is null)
                {
                    csproj.Text = MsBuildText.InsertItem(csproj.Text, "PackageReference", g.Name, $"<PackageReference Include=\"{g.Name}\" />");
                    _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, g.ResolvedVersion, target, proj, "add PackageReference (CentralPackageTransitivePinningEnabled is false)"));
                }

                Central(g, props, proj, target, insert: true, how: "central PackageVersion");
                return;
            }

            Central(g, props, proj, target, insert: true, how: "central PackageVersion (transitive pin)");
            if (pinning is null)
            {
                var doc = Doc(props);
                var before = doc.Text;
                doc.Text = MsBuildText.SetOrAddProperty(doc.Text, "CentralPackageTransitivePinningEnabled", "true");
                if (!string.Equals(before, doc.Text, StringComparison.Ordinal))
                {
                    _plan.Changes.Add(new FixChange(g.Ecosystem, "(property)", "", "true", props, "enable CentralPackageTransitivePinningEnabled"));
                }
            }

            return;
        }

        var c = Doc(proj);
        if (MsBuildText.Tag(c.Text, "PackageReference", g.Name) is { } existing && MsBuildText.ItemVersion(c.Text, existing, "PackageReference") is { } slot)
        {
            Slot(g, c, slot, proj, target, "PackageReference Version (pin)");
            return;
        }

        c.Text = MsBuildText.InsertItem(c.Text, "PackageReference", g.Name, $"<PackageReference Include=\"{g.Name}\" Version=\"{target}\" />");
        _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, g.ResolvedVersion, target, proj, "add PackageReference (transitive pin)"));
    }

    /// <summary>"true" | "false" | null (not set) for CentralPackageTransitivePinningEnabled across the files that can define it.</summary>
    private string? PinningState(string proj, string props)
    {
        var files = new List<string> { props, proj };
        if (Nearest(proj, "Directory.Build.props") is { } dbp) files.Add(dbp);
        foreach (var f in files)
        {
            var defs = MsBuildText.PropertyDefinitions(Doc(f).Text, "CentralPackageTransitivePinningEnabled");
            if (defs.Count > 0)
            {
                return defs[^1].Value.Trim().Equals("true", StringComparison.OrdinalIgnoreCase) ? "true" : "false";
            }
        }

        return null;
    }

    private Outcome Central(PackageGroup g, string props, string proj, string target, bool insert, string how)
    {
        var doc = Doc(props);
        if (MsBuildText.Tag(doc.Text, "PackageVersion", g.Name) is { } tag)
        {
            if (MsBuildText.ItemVersion(doc.Text, tag, "PackageVersion") is not { } slot)
            {
                ManualG(g, $"{props}: PackageVersion {g.Name} has no Version");
                return Outcome.Manual;
            }

            return Slot(g, doc, slot, proj, target, how);
        }

        if (!insert)
        {
            ManualG(g, $"{props}: no PackageVersion for {g.Name}");
            return Outcome.Manual;
        }

        doc.Text = MsBuildText.InsertItem(doc.Text, "PackageVersion", g.Name, $"<PackageVersion Include=\"{g.Name}\" Version=\"{target}\" />");
        _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, g.ResolvedVersion, target, props, "add " + how));
        return Outcome.Changed;
    }

    private Outcome Slot(PackageGroup g, TextDoc doc, VersionSlot slot, string proj, string target, string how)
    {
        if (MsBuildText.PropertyReference(slot.Value) is { } prop)
        {
            var files = new List<string> { doc.RelativePath };
            if (Nearest(proj, "Directory.Build.props") is { } dbp) files.Add(dbp);
            if (_locator.CentralPackagesFile(proj) is { } props) files.Add(props);
            foreach (var f in files.Distinct(StringComparer.Ordinal))
            {
                var pd = Doc(f);
                var defs = MsBuildText.PropertyDefinitions(pd.Text, prop);
                if (defs.Count == 0)
                {
                    continue;
                }

                if (defs.Count > 1)
                {
                    ManualG(g, $"{f}: property {prop} is defined {defs.Count} times (conditional versions are not edited)");
                    return Outcome.Manual;
                }

                return Literal(g, pd, defs[0], target, $"property $({prop})");
            }

            ManualG(g, $"{doc.RelativePath}: property $({prop}) used by {g.Name} is not defined in a file this tool edits");
            return Outcome.Manual;
        }

        return Literal(g, doc, slot, target, how);
    }

    private Outcome Literal(PackageGroup g, TextDoc doc, VersionSlot slot, string target, string how)
    {
        var current = slot.Value.Trim();
        if (!MsBuildText.IsLiteralVersion(current))
        {
            ManualG(g, $"{doc.RelativePath}: version \"{current}\" of {g.Name} is a range or floating version");
            return Outcome.Manual;
        }

        if (SemVer.Compare(current, target) >= 0)
        {
            return Outcome.Already;
        }

        doc.Text = MsBuildText.SetSlot(doc.Text, slot, target);
        _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, current, target, doc.RelativePath, how));
        return Outcome.Changed;
    }

    // ---------------------------------------------------------------- npm

    private void PlanNpm(ActionItem item, List<FindingLocation> locs)
    {
        var g = item.Group;
        var target = g.TargetFix!;
        var directEdited = new HashSet<string>(StringComparer.Ordinal);
        foreach (var loc in locs.Where(l => l.DependencyContext == DependencyRelationships.Direct))
        {
            var tool = Tool(loc.InventoryPath);
            if (!loc.ProjectPath.EndsWith("package.json", StringComparison.Ordinal))
            {
                Manual(item, $"{loc.InventoryPath}: lockfile scanned without a package.json", item.FixCommands);
                continue;
            }

            var manifest = loc.Context is "." or "" ? loc.ProjectPath : Join(Join(Dir(loc.ProjectPath), loc.Context), "package.json");
            var key = loc.LocalAlias ?? g.Name;
            var doc = Doc(manifest);
            var root = JsonText.Parse(doc.Text);
            JsonText.Str? spec = null;
            foreach (var section in NpmSections)
            {
                if (JsonText.Find(root, [section])?.Get(key)?.Value is JsonText.Str s)
                {
                    spec = s;
                    break;
                }
            }

            if (spec is null)
            {
                Manual(item, $"{manifest}: {key} is not declared in dependencies/devDependencies/optionalDependencies", item.FixCommands);
                continue;
            }

            if (!NpmSpec.AtLeast(NpmSpec.FloorVersion(spec.Value), target))
            {
                var rewritten = NpmSpec.Rewrite(spec.Value, target);
                if (rewritten is null)
                {
                    Manual(item, $"{manifest}: spec \"{spec.Value}\" for {key} is not a plain version or ^/~ range", item.FixCommands);
                    continue;
                }

                doc.Text = JsonText.ReplaceString(doc.Text, spec, rewritten);
                _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, spec.Value, rewritten, manifest, "dependency spec"));
            }

            Track(loc, tool, g);
            directEdited.Add(manifest + "\n" + g.Name);
        }

        var transitive = locs.Where(l => l.DependencyContext != DependencyRelationships.Direct).ToList();
        if (transitive.Count == 0)
        {
            return;
        }

        if (!_opts.Transitive)
        {
            _plan.Skipped.Add(new FixSkip(g.Ecosystem, g.Name, g.ResolvedVersion, target, "transitive (--no-transitive)"));
            return;
        }

        foreach (var loc in transitive.DistinctBy(l => (l.ProjectPath, l.InventoryPath)))
        {
            var tool = Tool(loc.InventoryPath);
            if (!loc.ProjectPath.EndsWith("package.json", StringComparison.Ordinal))
            {
                Manual(item, $"{loc.InventoryPath}: lockfile scanned without a package.json", item.FixCommands);
                continue;
            }

            var manifest = loc.ProjectPath;
            var doc = Doc(manifest);
            var root = JsonText.Parse(doc.Text);
            if (NpmSections.Append("peerDependencies").Any(s => JsonText.Find(root, [s])?.Get(g.Name) is not null))
            {
                if (!directEdited.Contains(manifest + "\n" + g.Name))
                {
                    Manual(item, $"{manifest}: {g.Name} is also a direct dependency; an override would conflict with it", item.FixCommands);
                }

                continue;
            }

            string[] path;
            string key;
            switch (tool)
            {
                case "pnpm":
                    if (File.Exists(Full(Join(Dir(loc.InventoryPath), "pnpm-workspace.yaml")))
                        && File.ReadAllLines(Full(Join(Dir(loc.InventoryPath), "pnpm-workspace.yaml"))).Any(l => l.StartsWith("overrides:", StringComparison.Ordinal)))
                    {
                        Manual(item, $"{Join(Dir(loc.InventoryPath), "pnpm-workspace.yaml")} declares overrides; add {g.Name}@{g.ResolvedVersion}: {target} there", item.FixCommands);
                        continue;
                    }

                    path = ["pnpm", "overrides"];
                    key = $"{g.Name}@{g.ResolvedVersion}";
                    break;
                case "yarn" or "yarn-berry":
                    var versions = _occurrences.Where(o => o.InventoryPath == loc.InventoryPath && o.Name == g.Name).Select(o => o.ResolvedVersion).Distinct(StringComparer.Ordinal).Count();
                    if (versions > 1)
                    {
                        Manual(item, $"{loc.InventoryPath}: {versions} versions of {g.Name} are installed; a single resolutions entry would force all of them", item.FixCommands);
                        continue;
                    }

                    path = ["resolutions"];
                    key = g.Name;
                    break;
                default:
                    path = ["overrides"];
                    key = $"{g.Name}@{g.ResolvedVersion}";
                    break;
            }

            var obj = JsonText.Find(root, path);
            var existing = obj?.Get(key) ?? obj?.Get(g.Name);
            if (existing is not null)
            {
                if (existing.Value is not JsonText.Str es || NpmSpec.FloorVersion(es.Value) is null)
                {
                    Manual(item, $"{manifest}: existing {string.Join('.', path)} entry \"{existing.Key}\" is not a plain version", item.FixCommands);
                    continue;
                }

                Track(loc, tool, g);
                if (NpmSpec.AtLeast(NpmSpec.FloorVersion(es.Value), target))
                {
                    continue;
                }

                doc.Text = JsonText.ReplaceString(doc.Text, es, target);
                _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, es.Value, target, manifest, $"{string.Join('.', path)}[\"{existing.Key}\"]"));
                continue;
            }

            Track(loc, tool, g);
            doc.Text = JsonText.SetString(doc.Text, path, key, target);
            _plan.Changes.Add(new FixChange(g.Ecosystem, g.Name, g.ResolvedVersion, target, manifest, $"add {string.Join('.', path)}[\"{key}\"]"));
        }
    }

    private void Track(FindingLocation loc, string tool, PackageGroup g)
    {
        _npmRoots[Dir(loc.InventoryPath)] = tool;
        var target = new FixTarget(g.Ecosystem, g.Name, g.ResolvedVersion, loc.ProjectPath, g.TargetFix);
        AddTarget(target);
        if (loc.DependencyContext == DependencyRelationships.Direct)
        {
            _plan.DirectNpmTargets[new NpmDeclaration(loc.ProjectPath, loc.Context, g.Name, loc.LocalAlias ?? g.Name)] = target;
        }
        else
        {
            _plan.NpmOverrides.Add(target);
        }
    }

    private string Tool(string inventoryPath) => Kind(inventoryPath) switch
    {
        "pnpm-lock.yaml" => "pnpm",
        "yarn.lock" => IsBerry(inventoryPath) ? "yarn-berry" : "yarn",
        _ => "npm",
    };

    private bool IsBerry(string lockRel)
    {
        try
        {
            using var r = new StreamReader(Full(lockRel));
            for (var i = 0; i < 20 && r.ReadLine() is { } line; i++)
            {
                if (line.StartsWith("__metadata:", StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        return false;
    }

    // ---------------------------------------------------------------- helpers

    private void Manual(ActionItem item, string reason, IReadOnlyList<string>? commands = null) =>
        _plan.Manual.Add(new FixManual(item.Group.Ecosystem, item.Group.Name, item.Group.ResolvedVersion, item.Group.TargetFix, reason, commands ?? item.FixCommands));

    private void ManualG(PackageGroup g, string reason) =>
        _plan.Manual.Add(new FixManual(g.Ecosystem, g.Name, g.ResolvedVersion, g.TargetFix, reason, []));

    private TextDoc Doc(string relative)
    {
        var rel = Normalize(relative);
        if (!_docs.TryGetValue(rel, out var doc))
        {
            _docs[rel] = doc = TextDoc.Load(rel, Full(rel));
        }

        return doc;
    }

    private string Full(string relative)
    {
        var full = Path.GetFullPath(Path.Combine(_root, Normalize(relative)));
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!full.StartsWith(_root + Path.DirectorySeparatorChar, cmp))
        {
            throw new FixFileException($"{relative}: outside the scan root");
        }

        return full;
    }

    private string? Nearest(string projectRel, string fileName)
    {
        for (var d = Dir(Normalize(projectRel)); ; d = Dir(d))
        {
            var candidate = Join(d, fileName);
            if (File.Exists(Full(candidate)))
            {
                return candidate;
            }

            if (d is "" or ".")
            {
                return null;
            }
        }
    }

    private static string Kind(string inventoryPath)
    {
        var p = inventoryPath.Replace('\\', '/');
        return p[(p.LastIndexOf('/') + 1)..].ToLowerInvariant();
    }

    private static string Normalize(string path)
    {
        var p = path.Replace('\\', '/');
        while (p.StartsWith("./", StringComparison.Ordinal))
        {
            p = p[2..];
        }

        return p.TrimStart('/');
    }

    internal static IEnumerable<string> RestoreOutputs(string project)
    {
        var dir = Dir(project);
        var stem = Path.GetFileName(project);
        yield return Join(dir, "packages.lock.json");
        yield return Join(dir, "obj/project.assets.json");
        yield return Join(dir, "obj/project.nuget.cache");
        yield return Join(dir, $"obj/{stem}.nuget.g.props");
        yield return Join(dir, $"obj/{stem}.nuget.g.targets");
        yield return Join(dir, $"obj/{stem}.nuget.dgspec.json");
    }

    internal static string Dir(string path)
    {
        var p = Normalize(path);
        var i = p.LastIndexOf('/');
        return i <= 0 ? "" : p[..i];
    }

    internal static string Join(string dir, string name) => dir is "" or "." ? name : dir.TrimEnd('/') + "/" + name;
}
