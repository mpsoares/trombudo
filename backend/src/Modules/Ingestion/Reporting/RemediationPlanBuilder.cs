using System.Globalization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public sealed record RemediationPlan(
    RemediationPlanSummary Summary,
    IReadOnlyList<RemediationPackageItem> Items,
    bool HasNvdRatings);

public sealed record RemediationPlanSummary(
    int TotalPackages,
    int CriticalPackages,
    int HighPackages,
    int MediumPackages,
    int LowPackages,
    int KevPackages,
    int QuickWins,
    int MajorUpgrades,
    int NoFix,
    int OverdueSlaPackages,
    int TotalFindings);

public sealed record RemediationComponentLocation(
    string ProjectSlug,
    string ProjectName,
    string Path,
    string Name,
    string Classification,
    bool IsDirect,
    IReadOnlyList<string>? DependencyPath);

public sealed record RemediationAdvisoryItem(
    Guid FindingId,
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    string ExternalId,
    IReadOnlyList<string> Aliases,
    IReadOnlyList<ExternalReferenceLink> Links,
    string Severity,
    string? SeveritySource,
    decimal? CvssScore,
    decimal? EpssScore,
    bool IsKev,
    string? Summary,
    string? FixedVersion,
    string Status,
    string Reachability,
    string? ReachabilityLevel,
    IReadOnlyList<string> ReachabilityEvidence,
    string? VexKind,
    string? VexJustification,
    DateTimeOffset? VexExpiresAt,
    string? SlaStatus,
    DateTimeOffset? SlaDueAt,
    string? WorkItemId,
    DateTimeOffset FirstSeenAt,
    IReadOnlyList<RemediationComponentLocation> Locations);

public sealed record RemediationPackageItem(
    int Rank,
    string Priority,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string? PackageLicense,
    string MaxSeverity,
    decimal? MaxCvssScore,
    decimal? MaxEpssScore,
    bool HasKev,
    string Reachability,
    bool IsDirect,
    string DependencyScope,
    string? TargetFix,
    string UpgradeType,
    string UpgradeLabel,
    string FixKind,
    string? SlaStatus,
    DateTimeOffset? EarliestSlaDueAt,
    int AdvisoryCount,
    int CriticalCount,
    int HighCount,
    int MediumCount,
    int LowCount,
    int UnknownCount,
    IReadOnlyList<string> ProjectSlugs,
    IReadOnlyList<RemediationComponentLocation> Locations,
    IReadOnlyList<string> HealthSignals,
    IReadOnlyList<IReadOnlyList<string>> DependencyPaths,
    string Guidance,
    IReadOnlyList<string> FixCommands,
    IReadOnlyList<RemediationAdvisoryItem> Advisories);

/// <summary>
/// Shared package-grouped remediation plan projection used by both the Interactive HTML report (<c>REP-09</c>)
/// and the in-app Remediation Plan API (<c>REP-10</c>).
/// </summary>
public static partial class RemediationPlanBuilder
{
    public static RemediationPlan Build(IReadOnlyList<ReportTechnicalFinding> findings)
    {
        var vulnFindings = findings
            .Where(f => !string.Equals(f.Type, nameof(FindingType.License), StringComparison.OrdinalIgnoreCase))
            .ToList();

        var hasNvd = vulnFindings.Any(f => string.Equals(f.SeveritySource, nameof(FindingSeveritySource.Nvd), StringComparison.OrdinalIgnoreCase));

        var grouped = vulnFindings
            .GroupBy(f => (
                Ecosystem: f.Ecosystem.Trim().ToLowerInvariant(),
                Name: f.PackageName.Trim(),
                Version: f.PackageVersion.Trim()),
                PackageGroupKeyComparer.Instance)
            .Select(g => BuildUnrankedItem(g.Key.Ecosystem, g.Key.Name, g.Key.Version, g.ToList()))
            .OrderBy(i => PriorityRank(i.Priority))
            .ThenByDescending(i => i.HasKev)
            .ThenByDescending(i => SeverityRank(i.MaxSeverity))
            .ThenByDescending(i => i.MaxCvssScore ?? -1m)
            .ThenByDescending(i => i.MaxEpssScore ?? -1m)
            .ThenByDescending(i => ReachabilityRank(i.Reachability))
            .ThenByDescending(i => i.AdvisoryCount)
            .ThenBy(i => i.PackageName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(i => i.PackageVersion, StringComparer.OrdinalIgnoreCase)
            .Select((item, idx) => item with { Rank = idx + 1 })
            .ToList();

        var summary = new RemediationPlanSummary(
            TotalPackages: grouped.Count,
            CriticalPackages: grouped.Count(i => i.MaxSeverity == nameof(FindingSeverity.Critical)),
            HighPackages: grouped.Count(i => i.MaxSeverity == nameof(FindingSeverity.High)),
            MediumPackages: grouped.Count(i => i.MaxSeverity == nameof(FindingSeverity.Medium)),
            LowPackages: grouped.Count(i => i.MaxSeverity == nameof(FindingSeverity.Low)),
            KevPackages: grouped.Count(i => i.HasKev),
            QuickWins: grouped.Count(i => i.UpgradeType == "QuickWin"),
            MajorUpgrades: grouped.Count(i => i.UpgradeType == "MajorUpgrade"),
            NoFix: grouped.Count(i => i.UpgradeType == "NoFix"),
            OverdueSlaPackages: grouped.Count(i => i.SlaStatus == nameof(SlaStatus.Breached)),
            TotalFindings: vulnFindings.Count);

        return new RemediationPlan(summary, grouped, hasNvd);
    }

    private static RemediationPackageItem BuildUnrankedItem(
        string ecosystem,
        string packageName,
        string packageVersion,
        List<ReportTechnicalFinding> groupFindings)
    {
        var hasKev = groupFindings.Any(f => f.IsKev);
        var maxSeverity = groupFindings
            .OrderByDescending(f => SeverityRank(f.Severity))
            .Select(f => f.Severity)
            .First();
        var priority = hasKev || maxSeverity == nameof(FindingSeverity.Critical)
            ? "P0"
            : maxSeverity switch
            {
                nameof(FindingSeverity.High) => "P1",
                nameof(FindingSeverity.Medium) => "P2",
                _ => "P3"
            };

        decimal? maxCvss = groupFindings.Where(f => f.CvssScore.HasValue).Select(f => f.CvssScore!.Value).DefaultIfEmpty(-1m).Max();
        if (maxCvss < 0m) maxCvss = null;
        decimal? maxEpss = groupFindings.Where(f => f.EpssScore.HasValue).Select(f => f.EpssScore!.Value).DefaultIfEmpty(-1m).Max();
        if (maxEpss < 0m) maxEpss = null;

        var worstReach = groupFindings
            .OrderByDescending(f => ReachabilityRank(f.Reachability))
            .Select(f => f.Reachability)
            .First();

        var locationsMap = new Dictionary<(string ProjectSlug, string Path), RemediationComponentLocation>(LocationKeyComparer.Instance);
        var allPaths = new List<IReadOnlyList<string>>();
        var seenPathKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void RecordPath(IReadOnlyList<string>? path)
        {
            if (path is not { Count: >= 2 }) return;
            var key = string.Join(" -> ", path);
            if (seenPathKeys.Add(key)) allPaths.Add(path);
        }

        var advisories = new List<RemediationAdvisoryItem>(groupFindings.Count);
        foreach (var f in groupFindings
            .OrderByDescending(x => x.IsKev)
            .ThenByDescending(x => SeverityRank(x.Severity))
            .ThenByDescending(x => x.CvssScore ?? -1m)
            .ThenByDescending(x => x.EpssScore ?? -1m)
            .ThenBy(x => x.ExternalId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.ProjectSlug, StringComparer.OrdinalIgnoreCase))
        {
            var advLocs = new List<RemediationComponentLocation>();
            if (f.ComponentDetails is { Count: > 0 } compDetails)
            {
                foreach (var c in compDetails)
                {
                    var loc = new RemediationComponentLocation(
                        f.ProjectSlug,
                        f.ProjectName,
                        c.Path,
                        c.Name,
                        c.Classification,
                        c.IsDirect,
                        c.DependencyPath);
                    advLocs.Add(loc);
                    RecordPath(c.DependencyPath);

                    var locKey = (f.ProjectSlug, c.Path);
                    if (locationsMap.TryGetValue(locKey, out var existingLoc))
                    {
                        var mergedDirect = existingLoc.IsDirect || loc.IsDirect;
                        var depPath = mergedDirect ? null : PickShorter(existingLoc.DependencyPath, loc.DependencyPath);
                        locationsMap[locKey] = existingLoc with { IsDirect = mergedDirect, DependencyPath = depPath };
                    }
                    else
                    {
                        locationsMap[locKey] = loc;
                    }
                }
            }
            else
            {
                var loc = new RemediationComponentLocation(
                    f.ProjectSlug,
                    f.ProjectName,
                    "",
                    f.ProjectName,
                    f.DependencyScope,
                    IsDirect: f.PackageDependencyPath is not { Count: >= 2 },
                    f.PackageDependencyPath);
                advLocs.Add(loc);
                RecordPath(f.PackageDependencyPath);
                locationsMap.TryAdd((f.ProjectSlug, ""), loc);
            }

            advisories.Add(new RemediationAdvisoryItem(
                FindingId: f.Id,
                ProjectId: f.ProjectId,
                ProjectSlug: f.ProjectSlug,
                ProjectName: f.ProjectName,
                ExternalId: f.ExternalId,
                Aliases: f.Aliases ?? [],
                Links: ReferenceLinks.ForAdvisory(f.ExternalId, f.Aliases),
                Severity: f.Severity,
                SeveritySource: f.SeveritySource,
                CvssScore: f.CvssScore,
                EpssScore: f.EpssScore,
                IsKev: f.IsKev,
                Summary: f.Summary,
                FixedVersion: f.FixedVersion,
                Status: f.Status,
                Reachability: f.Reachability,
                ReachabilityLevel: f.ReachabilityLevel,
                ReachabilityEvidence: f.ReachabilityEvidence ?? [],
                VexKind: f.VexKind,
                VexJustification: f.VexJustification,
                VexExpiresAt: f.VexExpiresAt,
                SlaStatus: f.SlaStatus,
                SlaDueAt: f.SlaDueAt,
                WorkItemId: f.WorkItemId,
                FirstSeenAt: f.FirstSeenAt,
                Locations: advLocs));
        }

        var locations = locationsMap.Values
            .OrderBy(l => l.ProjectSlug, StringComparer.OrdinalIgnoreCase)
            .ThenBy(l => l.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var isDirect = locations.Any(l => l.IsDirect);
        var depScope = groupFindings.Any(f => f.DependencyScope == nameof(DependencyScope.Production))
            ? nameof(DependencyScope.Production)
            : groupFindings.Any(f => f.DependencyScope == nameof(DependencyScope.Dev))
                ? nameof(DependencyScope.Dev)
                : nameof(DependencyScope.Test);

        // Highest required fixed version among open findings (falling back to all findings in group if none open).
        var fixCandidates = groupFindings
            .Where(f => f.Status == nameof(FindingStatus.Open) && !string.IsNullOrWhiteSpace(f.FixedVersion))
            .Select(f => f.FixedVersion!.Trim())
            .ToList();
        if (fixCandidates.Count == 0)
        {
            fixCandidates = groupFindings
                .Where(f => !string.IsNullOrWhiteSpace(f.FixedVersion))
                .Select(f => f.FixedVersion!.Trim())
                .ToList();
        }
        var targetFix = SelectHighestVersion(fixCandidates);
        var (upgradeType, upgradeLabel) = ClassifyUpgrade(packageVersion, targetFix);
        var fixKind = targetFix is null ? "no-fix" : isDirect ? "upgrade" : "pin";

        var slaStatus = groupFindings
            .Where(f => !string.IsNullOrWhiteSpace(f.SlaStatus))
            .OrderByDescending(f => SlaRank(f.SlaStatus))
            .Select(f => f.SlaStatus)
            .FirstOrDefault();
        var earliestDue = groupFindings
            .Where(f => f.SlaDueAt.HasValue)
            .Select(f => f.SlaDueAt)
            .Min();

        var distinctAdvisories = groupFindings
            .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderByDescending(x => SeverityRank(x.Severity)).First())
            .ToList();

        var projectSlugs = groupFindings
            .Select(f => f.ProjectSlug)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var healthSignals = groupFindings
            .SelectMany(f => f.HealthSignals ?? [])
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var (guidance, commands) = BuildFixGuidance(ecosystem, packageName, packageVersion, targetFix, upgradeType, isDirect, locations);

        return new RemediationPackageItem(
            Rank: 0,
            Priority: priority,
            Ecosystem: ecosystem,
            PackageName: packageName,
            PackageVersion: packageVersion,
            PackageLicense: groupFindings.Select(f => f.PackageLicense).FirstOrDefault(l => !string.IsNullOrWhiteSpace(l)),
            MaxSeverity: maxSeverity,
            MaxCvssScore: maxCvss,
            MaxEpssScore: maxEpss,
            HasKev: hasKev,
            Reachability: worstReach,
            IsDirect: isDirect,
            DependencyScope: depScope,
            TargetFix: targetFix,
            UpgradeType: upgradeType,
            UpgradeLabel: upgradeLabel,
            FixKind: fixKind,
            SlaStatus: slaStatus,
            EarliestSlaDueAt: earliestDue,
            AdvisoryCount: distinctAdvisories.Count,
            CriticalCount: distinctAdvisories.Count(a => a.Severity == nameof(FindingSeverity.Critical)),
            HighCount: distinctAdvisories.Count(a => a.Severity == nameof(FindingSeverity.High)),
            MediumCount: distinctAdvisories.Count(a => a.Severity == nameof(FindingSeverity.Medium)),
            LowCount: distinctAdvisories.Count(a => a.Severity == nameof(FindingSeverity.Low)),
            UnknownCount: distinctAdvisories.Count(a => a.Severity == nameof(FindingSeverity.Unknown)),
            ProjectSlugs: projectSlugs,
            Locations: locations,
            HealthSignals: healthSignals,
            DependencyPaths: allPaths.OrderBy(p => p.Count).Take(6).ToList(),
            Guidance: guidance,
            FixCommands: commands,
            Advisories: advisories);
    }

    private static (string Guidance, IReadOnlyList<string> Commands) BuildFixGuidance(
        string ecosystem,
        string packageName,
        string currentVersion,
        string? targetFix,
        string upgradeType,
        bool isDirect,
        List<RemediationComponentLocation> locations)
    {
        if (targetFix is null)
        {
            return (
                "No published fixed version is listed by the advisory source. Check reachability, evaluate mitigations/workarounds, or plan a package replacement.",
                []);
        }

        if (!IsSafePackageToken(packageName) || !IsSafeVersionToken(targetFix))
        {
            return (
                $"Upgrade {packageName} from {currentVersion} to >= {targetFix} manually (identifier contains characters not safe for copy-paste shell commands).",
                []);
        }

        var commands = new List<string>();
        var manifestPaths = locations
            .Where(l => !string.IsNullOrWhiteSpace(l.Path))
            .Select(l => l.Path)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .ToList();

        if (ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase))
        {
            if (isDirect)
            {
                if (manifestPaths.Count > 0)
                {
                    foreach (var path in manifestPaths)
                        commands.Add($"dotnet add \"{SafeQuotePath(path)}\" package {packageName} --version {targetFix}");
                }
                else
                {
                    commands.Add($"dotnet add package {packageName} --version {targetFix}");
                }
                var note = upgradeType == "MajorUpgrade"
                    ? " Review release notes for breaking changes before merging."
                    : "";
                return (
                    $"Direct NuGet upgrade ({currentVersion} -> >= {targetFix}). If the repository uses Central Package Management (Directory.Packages.props), update the PackageVersion entry there instead.{note}",
                    commands);
            }

            if (manifestPaths.Count > 0)
            {
                commands.Add($"dotnet nuget why \"{SafeQuotePath(manifestPaths[0])}\" {packageName}");
                commands.Add($"dotnet add \"{SafeQuotePath(manifestPaths[0])}\" package {packageName} --version {targetFix}   # explicit transitive pin");
            }
            else
            {
                commands.Add($"dotnet nuget why {packageName}");
                commands.Add($"dotnet add package {packageName} --version {targetFix}   # explicit transitive pin");
            }
            return (
                $"Transitive NuGet dependency ({currentVersion} -> >= {targetFix}). Prefer upgrading the parent package that introduces {packageName}; otherwise pin {packageName} >= {targetFix} (or via Directory.Packages.props with CentralPackageTransitivePinningEnabled) and run dotnet restore.",
                commands);
        }

        if (ecosystem.Equals("npm", StringComparison.OrdinalIgnoreCase))
        {
            if (isDirect)
            {
                commands.Add($"npm install {packageName}@{targetFix}");
                var note = upgradeType == "MajorUpgrade"
                    ? " Review release notes for breaking changes before merging."
                    : "";
                return ($"Direct npm upgrade ({currentVersion} -> >= {targetFix}) and regenerate the lockfile.{note}", commands);
            }

            commands.Add($"npm explain {packageName}");
            commands.Add($"# Or add to package.json \"overrides\": {{ \"{packageName}\": \">={targetFix}\" }} and run npm install");
            return (
                $"Transitive npm dependency ({currentVersion} -> >= {targetFix}). Prefer updating the parent dependency shown in Introduced By; otherwise add an npm override >= {targetFix} and regenerate package-lock.json.",
                commands);
        }

        var genericGuidance = isDirect
            ? $"Direct {ecosystem} upgrade ({currentVersion} -> >= {targetFix}) and regenerate the lockfile."
            : $"Transitive {ecosystem} dependency ({currentVersion} -> >= {targetFix}). Upgrade the parent dependency or pin {packageName} >= {targetFix}.";
        return (genericGuidance, commands);
    }

    internal static (string UpgradeType, string Label) ClassifyUpgrade(string currentVersion, string? targetFix)
    {
        if (string.IsNullOrWhiteSpace(targetFix)) return ("NoFix", "No fix");
        if (TryParseSemVer(currentVersion, out var cur) && TryParseSemVer(targetFix, out var fix))
        {
            if (fix.Major > cur.Major) return ("MajorUpgrade", "Major upgrade");
            return ("QuickWin", "Quick win");
        }
        return ("Upgrade", "Upgrade");
    }

    private static string? SelectHighestVersion(List<string> candidates)
    {
        if (candidates.Count == 0) return null;
        string best = candidates[0];
        var bestParsed = TryParseSemVer(best, out var bestSemVer);
        for (var i = 1; i < candidates.Count; i++)
        {
            var c = candidates[i];
            var cParsed = TryParseSemVer(c, out var cSemVer);
            if (cParsed && bestParsed)
            {
                if (cSemVer.CompareTo(bestSemVer) > 0)
                {
                    best = c;
                    bestSemVer = cSemVer;
                }
            }
            else if (cParsed && !bestParsed)
            {
                best = c;
                bestSemVer = cSemVer;
                bestParsed = true;
            }
            else if (!cParsed && !bestParsed && string.Compare(c, best, StringComparison.OrdinalIgnoreCase) > 0)
            {
                best = c;
            }
        }
        return best;
    }

    private readonly record struct SimpleSemVer(int Major, int Minor, int Patch, bool IsPreRelease) : IComparable<SimpleSemVer>
    {
        public int CompareTo(SimpleSemVer other)
        {
            var c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;
            // Stable > pre-release for same numeric core.
            return (!IsPreRelease).CompareTo(!other.IsPreRelease);
        }
    }

    private static bool TryParseSemVer(string raw, out SimpleSemVer version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var m = SemVerRegex().Match(raw.Trim());
        if (!m.Success) return false;
        if (!int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var major)) return false;
        var minor = m.Groups[2].Success && int.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var mn) ? mn : 0;
        var patch = m.Groups[3].Success && int.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var pt) ? pt : 0;
        var pre = m.Groups[4].Success && m.Groups[4].Length > 0;
        version = new SimpleSemVer(major, minor, patch, pre);
        return true;
    }

    private static int PriorityRank(string p) => p switch { "P0" => 0, "P1" => 1, "P2" => 2, _ => 3 };

    private static int SeverityRank(string s) => s switch
    {
        nameof(FindingSeverity.Critical) => 5,
        nameof(FindingSeverity.High) => 4,
        nameof(FindingSeverity.Medium) => 3,
        nameof(FindingSeverity.Low) => 2,
        _ => 1
    };

    private static int ReachabilityRank(string? r) => r?.ToLowerInvariant() switch
    {
        "reachable" => 3,
        "unknown" => 2,
        "unreachable" => 1,
        _ => 2
    };

    private static int SlaRank(string? s) => s switch
    {
        nameof(SlaStatus.Breached) => 3,
        nameof(SlaStatus.AtRisk) => 2,
        nameof(SlaStatus.OnTrack) => 1,
        _ => 0
    };

    private static IReadOnlyList<string>? PickShorter(IReadOnlyList<string>? a, IReadOnlyList<string>? b)
    {
        if (a is null || a.Count == 0) return b is { Count: > 0 } ? b : null;
        if (b is null || b.Count == 0) return a;
        return b.Count < a.Count ? b : a;
    }

    private static bool IsSafePackageToken(string s) =>
        s.Length > 0 && (char.IsAsciiLetterOrDigit(s[0]) || s[0] is '@' or '_')
        && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '@' or '/' or '.' or '_' or '~' or '-');

    private static bool IsSafeVersionToken(string s) =>
        s.Length > 0 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+');

    private static string SafeQuotePath(string path) =>
        string.Concat(path.Replace('\\', '/').Where(c => !char.IsControl(c) && c is not ('"' or '\u201C' or '\u201D' or '\u201E' or '$' or '`')));

    [GeneratedRegex(@"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.\d+)?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex SemVerRegex();

    private sealed class PackageGroupKeyComparer : IEqualityComparer<(string Ecosystem, string Name, string Version)>
    {
        public static readonly PackageGroupKeyComparer Instance = new();
        public bool Equals((string Ecosystem, string Name, string Version) x, (string Ecosystem, string Name, string Version) y) =>
            string.Equals(x.Ecosystem, y.Ecosystem, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Name, y.Name, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Version, y.Version, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Ecosystem, string Name, string Version) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Ecosystem),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Name),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Version));
    }

    private sealed class LocationKeyComparer : IEqualityComparer<(string ProjectSlug, string Path)>
    {
        public static readonly LocationKeyComparer Instance = new();
        public bool Equals((string ProjectSlug, string Path) x, (string ProjectSlug, string Path) y) =>
            string.Equals(x.ProjectSlug, y.ProjectSlug, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string ProjectSlug, string Path) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ProjectSlug),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Path));
    }
}
