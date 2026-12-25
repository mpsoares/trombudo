using Tromba.Engine;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Render;

public sealed record ActionAdvisory(string Id, string? Cve, string? Url, string Severity, double? RawScore, bool KnownExploited, double? EpssScore, string Summary);

public sealed record ActionProject(string ProjectPath, IReadOnlyList<string> Contexts, bool IsTestProject);

/// <summary>How a package is remediated. Orthogonal to the size of the version change (<see cref="ActionItem.UpgradeType"/>).</summary>
public static class FixKinds
{
    /// <summary>Direct dependency with a published fix: bump the reference.</summary>
    public const string Upgrade = "upgrade";
    /// <summary>Transitive dependency with a published fix: upgrade the parent or pin/override the package.</summary>
    public const string Pin = "pin";
    /// <summary>No published fixed version.</summary>
    public const string NoFix = "no-fix";
    /// <summary>Published fix exists, but the private feed has neither it nor an approved alternative.</summary>
    public const string Approval = "approval";
}

/// <summary>One developer-assignable package remediation task.</summary>
public sealed class ActionItem
{
    /// <summary>1-based position in the risk-ordered queue (the whole plan, not per category).</summary>
    public required int Rank { get; init; }
    /// <summary>P0 (KEV or critical) | P1 (high) | P2 (medium) | P3.</summary>
    public required string Priority { get; init; }
    /// <summary><see cref="FixKinds"/>: upgrade | pin | no-fix.</summary>
    public required string FixKind { get; init; }
    public required PackageGroup Group { get; init; }
    /// <summary>patch | minor | major | upgrade | none.</summary>
    public required string UpgradeType { get; init; }
    /// <summary>Published fix reachable with a patch/minor change (same rule as <c>--quick-wins-only</c>).</summary>
    public bool IsQuickWin => Remediation.IsQuickWin(FixKind is FixKinds.Upgrade or FixKinds.Pin, UpgradeType);
    public bool IsDev => Group.IsDev == true;
    /// <summary>Every advisory of the package, worst first.</summary>
    public required IReadOnlyList<ActionAdvisory> Advisories { get; init; }
    public required IReadOnlyList<ActionProject> ProdProjects { get; init; }
    public required IReadOnlyList<ActionProject> TestProjects { get; init; }
    public required IReadOnlyList<string> FixCommands { get; init; }
    public required string Guidance { get; init; }

    /// <summary>Short human tag, e.g. "patch upgrade", "minor pin", "major upgrade", "no fix".</summary>
    public string FixLabel => FixKind switch { FixKinds.NoFix => "no fix", FixKinds.Approval => "feed approval needed", _ => $"{UpgradeType} {FixKind}" };
}

/// <summary>
/// Remediation queue: every affected package once, ordered by risk (KEV, severity, CVSS, EPSS, advisory count). The order is
/// the work order; quick-win / major / transitive / no-fix are tags and counts, never separate sections.
/// </summary>
public sealed class ActionPlan
{
    public List<ActionItem> Items { get; } = [];
    public int TotalPackages => Items.Count;
    public int QuickWins => Items.Count(i => i.IsQuickWin);
    public int MajorUpgrades => Items.Count(i => i.FixKind is FixKinds.Upgrade or FixKinds.Pin && !i.IsQuickWin);
    public int NoFix => Items.Count(i => i.FixKind == FixKinds.NoFix);
    public int Pins => Items.Count(i => i.FixKind == FixKinds.Pin);
    public int ProdProjectCount { get; set; }
    public int TestProjectCount { get; set; }
    public required string VerifyCommand { get; init; }

    public IEnumerable<ActionItem> All => Items;

    /// <summary>Package groups ordered by remediation urgency (KEV, severity, CVSS, EPSS, advisory count).</summary>
    public static ActionPlan Build(AssessmentReport report) => Build(report, null);

    /// <summary>As <see cref="Build(AssessmentReport)"/>; with a locator, fix commands target the files that declare the package.</summary>
    public static ActionPlan Build(AssessmentReport report, IManifestLocator? manifests)
    {
        var plan = new ActionPlan { VerifyCommand = VerifyCommandFor(report) };
        if (report.Findings.Count == 0)
        {
            return plan;
        }

        var groups = Grouping.ByPackage(report.Findings, "cvss")
            .Select((g, i) => (g, i))
            .OrderByDescending(x => x.g.HasKev)
            .ThenByDescending(x => Severities.Rank(x.g.MaxSeverity))
            .ThenByDescending(x => x.g.MaxRawScore ?? -1)
            .ThenByDescending(x => x.g.MaxEpss ?? -1)
            .ThenByDescending(x => x.g.AdvisoryCount)
            .ThenBy(x => x.i)
            .Select(x => x.g)
            .ToList();

        var prod = new HashSet<string>(StringComparer.Ordinal);
        var test = new HashSet<string>(StringComparer.Ordinal);
        foreach (var g in groups)
        {
            var item = BuildItem(g, plan.Items.Count + 1, manifests);
            prod.UnionWith(item.ProdProjects.Select(p => p.ProjectPath));
            test.UnionWith(item.TestProjects.Select(p => p.ProjectPath));
            plan.Items.Add(item);
        }

        plan.ProdProjectCount = prod.Count;
        plan.TestProjectCount = test.Count;
        return plan;
    }

    public static string PriorityTier(bool hasKev, string severity) =>
        hasKev || severity == Severities.Critical ? "P0" : severity switch { Severities.High => "P1", Severities.Medium => "P2", _ => "P3" };

    private static ActionItem BuildItem(PackageGroup g, int rank, IManifestLocator? manifests)
    {
        var upType = g.DisplayFix is not { } shown ? "none" : SemVer.ClassifyUpgrade(g.ResolvedVersion, shown) ?? "upgrade";
        var direct = g.Relationship == DependencyRelationships.Direct;
        var kind = g.NeedsFeedApproval ? FixKinds.Approval : g.TargetFix is null ? FixKinds.NoFix : direct ? FixKinds.Upgrade : FixKinds.Pin;

        var ctxs = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        var isTest = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var loc in g.Findings.SelectMany(f => f.Locations))
        {
            if (!ctxs.TryGetValue(loc.ProjectPath, out var set))
            {
                ctxs[loc.ProjectPath] = set = new SortedSet<string>(StringComparer.Ordinal);
            }

            if (loc.Context.Length > 0) set.Add(loc.Context);
            isTest[loc.ProjectPath] = loc.IsTestProject;
        }

        var projects = ctxs.Select(kv => new ActionProject(kv.Key, kv.Value.ToList(), isTest[kv.Key])).ToList();
        var prodProjects = projects.Where(p => !p.IsTestProject).ToList();
        var testProjects = projects.Where(p => p.IsTestProject).ToList();

        var advisories = g.Findings
            .OrderByDescending(f => f.ThreatIntel?.KnownExploited == true)
            .ThenByDescending(f => Severities.Rank(f.Severity.Normalized))
            .ThenByDescending(f => f.Severity.RawScore ?? -1)
            .ThenBy(f => f.Advisory.Id, StringComparer.Ordinal)
            .Select(f => new ActionAdvisory(
                f.Advisory.Id,
                f.Advisory.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                    ?? (f.Advisory.Id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) ? f.Advisory.Id : null),
                BestAdvisoryUrl(f.Advisory),
                f.Severity.Normalized,
                f.Severity.RawScore,
                f.ThreatIntel?.KnownExploited == true,
                f.ThreatIntel?.EpssScore,
                TerminalText.Sanitize(f.Advisory.Summary)))
            .ToList();

        var all = prodProjects.Concat(testProjects).ToList();
        var (cmds, guidance) = g.TargetFix is { } fix && !(IsPlainName(g.Name) && IsPlainVersion(fix))
            ? ([], "The package name or version has characters that are not safe in a command. Update the package by hand.")
            : manifests is not null && g.Ecosystem == Ecosystems.NuGet && g.TargetFix is not null
            ? NuGetCommands(g, upType, all, manifests)
            : Commands(g, upType, all);
        return new ActionItem
        {
            Rank = rank,
            Priority = PriorityTier(g.HasKev, g.MaxSeverity),
            FixKind = kind,
            Group = g,
            UpgradeType = upType,
            Advisories = advisories,
            ProdProjects = prodProjects,
            TestProjects = testProjects,
            FixCommands = cmds,
            Guidance = guidance,
        };
    }

    /// <summary>ADVISORY-typed reference, then any advisory/NVD page, then GHSA/OSV canonical pages; http(s) only.</summary>
    public static string? BestAdvisoryUrl(FindingAdvisory adv)
    {
        var refs = adv.References.Where(r => ReportText.SafeUrl(r.Url) is not null).ToList();
        var typed = refs.FirstOrDefault(r => string.Equals(r.Type, "ADVISORY", StringComparison.OrdinalIgnoreCase));
        if (typed is not null) return typed.Url.Trim();
        var page = refs.FirstOrDefault(r => r.Url.Contains("/advisories/", StringComparison.Ordinal) || r.Url.Contains("nvd.nist.gov/vuln/detail/", StringComparison.Ordinal));
        if (page is not null) return page.Url.Trim();
        var id = Uri.EscapeDataString(adv.Id);
        if (adv.Id.StartsWith("GHSA-", StringComparison.Ordinal)) return "https://github.com/advisories/" + id;
        if (adv.Id.Length > 0) return "https://osv.dev/vulnerability/" + id;
        return refs.FirstOrDefault()?.Url.Trim();
    }

    /// <summary>
    /// NuGet fix commands aimed at the declaring files. Direct: only projects whose csproj declares the reference are
    /// edited (projects inheriting it through a ProjectReference are left alone); under Central Package Management with a
    /// version-less reference the Directory.Packages.props <c>PackageVersion</c> is the single edit. Transitive: pin in the
    /// root projects (the ones that reach the package through a package, not through another project), centrally when CPM
    /// applies (transitive pinning), otherwise with an explicit reference.
    /// </summary>
    private static (IReadOnlyList<string>, string) NuGetCommands(PackageGroup g, string upType, List<ActionProject> projects, IManifestLocator m)
    {
        var name = TerminalText.Sanitize(g.Name);
        var target = TerminalText.Sanitize(g.TargetFix!);
        var cmds = new List<string>();
        var centralFiles = new SortedSet<string>(StringComparer.Ordinal);
        var addTo = new List<string>();

        var legacy = g.Findings.SelectMany(f => f.Locations).Where(l => InventoryKind(l.InventoryPath) == "packages.config").Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (legacy.Count > 0)
        {
            // packages.config has no PackageReference to edit: NuGet 2 tooling updates the file and the packages/ folder.
            cmds.AddRange(legacy.Select(p => $"Update-Package {name} -Version {target} -ProjectName \"{Q(Path.GetFileNameWithoutExtension(p))}\"   # Package Manager Console"));
            cmds.Add($"# or: nuget update <solution>.sln -Id {name} -Version {target}");
            return (cmds, $"Legacy packages.config {upType} upgrade ({g.ResolvedVersion} -> {target}). packages.config lists every installed package, so bump it in place; consider migrating to PackageReference.");
        }

        if (g.Relationship == DependencyRelationships.Direct)
        {
            var owners = projects.Where(p => m.Declaration(p.ProjectPath, Ecosystems.NuGet, g.Name) is not null).Select(p => p.ProjectPath).ToList();
            var inherited = projects.Select(p => p.ProjectPath).Except(owners, StringComparer.Ordinal).ToList();
            if (owners.Count == 0)
            {
                return Commands(g, upType, projects);
            }

            foreach (var o in owners)
            {
                if (!m.DeclaresVersion(o, g.Name) && m.CentralVersion(o, g.Name) is { } cv)
                {
                    centralFiles.Add(cv.Path);
                }
                else
                {
                    addTo.Add(o);
                }
            }

            foreach (var f in centralFiles)
            {
                cmds.Add($"# \"{Q(f)}\" (Central Package Management): set the central version");
                cmds.Add($"<PackageVersion Include=\"{name}\" Version=\"{target}\" />");
            }

            cmds.AddRange(addTo.Select(p => $"dotnet add \"{Q(p)}\" package {name} --version {target}"));

            var guidance = $"Direct NuGet {upType} upgrade ({g.ResolvedVersion} -> {target}).";
            if (upType == "major") guidance += " Review release notes for breaking API changes before merging.";
            if (inherited.Count > 0) guidance += $" Inherited through a project reference (no edit needed): {string.Join(", ", inherited)}.";
            return (cmds, guidance);
        }

        // Transitive: root projects reach the package through a package (path[1] is "Pkg@ver"), not through another project.
        var roots = projects.Where(p => g.Findings.SelectMany(f => f.Locations)
                .Any(l => l.ProjectPath == p.ProjectPath && (l.DependencyPath is not { Count: > 1 } dp || dp[1].Contains('@', StringComparison.Ordinal))))
            .Select(p => p.ProjectPath).ToList();
        if (roots.Count == 0) roots = projects.Select(p => p.ProjectPath).ToList();
        if (roots.Count > 0) cmds.Add($"dotnet nuget why \"{Q(roots[0])}\" {name}   # shows which package pulls it in");
        foreach (var r in roots)
        {
            if (m.CentralPackagesFile(r) is { } props) centralFiles.Add(props);
            else addTo.Add(r);
        }

        foreach (var f in centralFiles)
        {
            cmds.Add($"# \"{Q(f)}\" (Central Package Management): pin the transitive version");
            cmds.Add($"<PackageVersion Include=\"{name}\" Version=\"{target}\" />");
            cmds.Add("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>   <!-- in a PropertyGroup, if not already set -->");
        }

        cmds.AddRange(addTo.Select(p => $"dotnet add \"{Q(p)}\" package {name} --version {target}   # explicit pin"));
        return (cmds, $"Transitive NuGet dependency. Prefer upgrading the parent package that pulls in {name}; otherwise pin {name} >= {target} as shown and re-run dotnet restore.");
    }

    /// <summary>
    /// A path for use inside double quotes. Folder names come from the scanned repository and the commands are pasted into a shell, so the
    /// characters that end the quotes or run code there are left out. PowerShell also ends them at a curly quote, and a POSIX shell reads
    /// a backslash before the closing quote as part of the text.
    /// </summary>
    private static string Q(string path) => string.Concat(TerminalText.Sanitize(path).Replace('\\', '/')
        .Where(c => c is not ('"' or '\u201C' or '\u201D' or '\u201E' or '$' or '`')));

    /// <summary>Names are written without quotes, so only the characters npm and NuGet allow in a package name pass.</summary>
    private static bool IsPlainName(string? name) => name is { Length: > 0 }
        && (name[0] is '@' or '_' || char.IsAsciiLetterOrDigit(name[0]))
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '@' or '/' or '.' or '_' or '~' or '-');

    private static bool IsPlainVersion(string version) => version.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+');

    private static string InventoryKind(string inventoryPath)
    {
        var p = inventoryPath.Replace('\\', '/');
        return p[(p.LastIndexOf('/') + 1)..].ToLowerInvariant();
    }

    private static (IReadOnlyList<string>, string) Commands(PackageGroup g, string upType, List<ActionProject> projects)
    {
        var target = g.TargetFix;
        var name = TerminalText.Sanitize(g.Name);
        if (target is null)
        {
            if (g.NeedsFeedApproval)
            {
                var fix = TerminalText.Sanitize(g.PublishedFix!);
                return ([], $"Published fix {fix} is not in the private feed and no approved alternative qualifies. Request approval for {TerminalText.Sanitize(g.Name)} {fix}.");
            }
            if (g.Findings[0].FeedFix is { } feed) return ([], "Private feed review required: " + feed.Reason + (feed.Detail is null ? "" : $" ({feed.Detail})"));
            return ([], "No published fixed version is listed by the advisory source. Evaluate whether the vulnerable code path is reachable, apply vendor mitigations, or replace the package.");
        }

        target = TerminalText.Sanitize(target);
        static string Dir(string projectPath)
        {
            var p = projectPath.Replace('\\', '/');
            var i = p.LastIndexOf('/');
            return i <= 0 ? "." : p[..i];
        }

        if (g.Ecosystem == Ecosystems.NuGet)
        {
            if (g.Relationship == DependencyRelationships.Transitive)
            {
                var cmds = new List<string>();
                if (projects.Count > 0) cmds.Add($"dotnet list \"{Q(projects[0].ProjectPath)}\" package --include-transitive");
                cmds.Add($"<PackageVersion Include=\"{name}\" Version=\"{target}\" />  <!-- if using Directory.Packages.props -->");
                return (cmds, $"Transitive NuGet dependency. Upgrade the parent package pulling in {name}, or add a direct pin/central PackageVersion >= {target} and re-run dotnet restore.");
            }

            var direct = projects.Count <= 3
                ? projects.Select(p => $"dotnet add \"{Q(p.ProjectPath)}\" package {name} --version {target}").ToList()
                :
                [
                    "# If using Central Package Management (Directory.Packages.props):",
                    $"<PackageVersion Include=\"{name}\" Version=\"{target}\" />",
                    $"# Or update affected .csproj files ({projects.Count} projects) to Version=\"{target}\" and run: dotnet restore",
                ];
            var guidance = $"Direct NuGet {upType} upgrade ({g.ResolvedVersion} -> {target}).";
            return (direct, upType == "major" ? guidance + " Review release notes for breaking API changes before merging." : guidance);
        }

        var spec = IsPlainName(g.LocalAlias) ? $"{g.LocalAlias}@npm:{name}@{target}" : $"{name}@{target}";
        var kinds = g.Findings.SelectMany(f => f.Locations).Select(l => InventoryKind(l.InventoryPath)).ToHashSet(StringComparer.Ordinal);
        var folders = projects.Select(p => Dir(p.ProjectPath)).DefaultIfEmpty(".").Distinct(StringComparer.Ordinal).ToList();
        if (kinds.Count == 1 && kinds.Single() is "pnpm-lock.yaml" or "yarn.lock")
        {
            var pnpm = kinds.Single() == "pnpm-lock.yaml";
            if (g.Relationship == DependencyRelationships.Transitive)
            {
                return pnpm
                    ? ([.. folders.Select(d => $"pnpm {(d is "." ? "" : $"--dir \"{Q(d)}\" ")}update --recursive {name}"), $"// Or force it in package.json \"pnpm\": {{ \"overrides\": {{ \"{name}\": \">={target}\" }} }} then run: pnpm install"],
                        $"Transitive pnpm dependency. Update the parent dependency or add a pnpm override >= {target} and regenerate pnpm-lock.yaml.")
                    : ([.. folders.Select(d => $"{(d is "." ? "" : $"cd \"{Q(d)}\" && ")}yarn up -R {name}   # Yarn Berry; classic: yarn upgrade {name}"), $"// Or force it in package.json \"resolutions\": {{ \"{name}\": \"^{target}\" }} then run: yarn install"],
                        $"Transitive yarn dependency. Update the parent dependency or add a resolutions entry >= {target} and regenerate yarn.lock.");
            }

            var devFlag = g.IsDev == true ? (pnpm ? " --save-dev" : " --dev") : "";
            // Workspace members are contexts of the root project: run the add inside the member directory.
            var dirs = projects.SelectMany(p => p.Contexts.DefaultIfEmpty(".").Select(c => c is "." or "" ? Dir(p.ProjectPath) : Dir(p.ProjectPath) is "." ? c : Dir(p.ProjectPath) + "/" + c))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var cmd = dirs.Select(d => d is "." or "" ? $"{(pnpm ? "pnpm add" : "yarn add")}{devFlag} {spec}" : pnpm
                ? $"pnpm --dir \"{Q(d)}\" add{devFlag} {spec}"
                : $"cd \"{Q(d)}\" && yarn add{devFlag} {spec}").ToList();
            var g2 = $"Direct {(pnpm ? "pnpm" : "yarn")} {upType} upgrade ({g.ResolvedVersion} -> {target}).";
            return (cmd, upType == "major" ? g2 + " Review changelog for breaking changes before merging." : g2);
        }

        if (g.Relationship == DependencyRelationships.Transitive)
        {
            return (
            [
                .. folders.Select(d => $"npm {(d is "." ? "" : $"--prefix \"{Q(d)}\" ")}update {name}"),
                $"// Or pin in package.json \"overrides\": {{ \"{name}\": \">={target}\" }} then run: npm install",
            ], $"Transitive npm dependency. Update parent dependency or add an npm override >= {target} and regenerate package-lock.json.");
        }

        var flag = g.IsDev == true ? " --save-dev" : "";
        var npm = projects.Select(p => Dir(p.ProjectPath) is "." ? $"npm install{flag} {spec}" : $"npm --prefix \"{Q(Dir(p.ProjectPath))}\" install{flag} {spec}").ToList();
        var npmGuidance = $"Direct npm {upType} upgrade ({g.ResolvedVersion} -> {target}).";
        return (npm, upType == "major" ? npmGuidance + " Review changelog for breaking changes before merging." : npmGuidance);
    }

    private static string VerifyCommandFor(AssessmentReport r)
    {
        var o = r.Metadata.EffectiveOptions;
        var parts = new List<string> { ToolInfo.Name + " scan", $"\"{TerminalText.Sanitize(r.Metadata.TargetPath).Replace("\"", "", StringComparison.Ordinal)}\"" };
        if (o.MinSeverity is { Length: > 0 } ms)
        {
            parts.Add("--min-severity");
            parts.Add(ms);
        }
        else if (o.FailOn is { Length: > 0 } fo && fo != "none")
        {
            parts.Add("--fail-on");
            parts.Add(fo);
        }

        if (o.ProdOnly) parts.Add("--prod-only");
        if (o.ExcludeTestProjects) parts.Add("--exclude-test-projects");
        parts.Add("--no-tui");
        return string.Join(' ', parts);
    }
}
