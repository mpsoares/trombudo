using System.Text.Json;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Engine;

public sealed class BaselineException : Exception
{
    public BaselineException()
    {
    }

    public BaselineException(string message) : base(message)
    {
    }

    public BaselineException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The fields of a prior report that baseline comparison needs (tolerant of extra/missing optional fields).</summary>
public sealed record BaselineFinding(string AdvisoryId, string Ecosystem, string Package, string ResolvedVersion, string Severity, IReadOnlyList<string> Projects, bool KnownExploited,
    IReadOnlyList<string>? Aliases = null);

public sealed record BaselineManagedRun(string Engine, string Category, string Target, string? ResolvedTarget, string Status);

public sealed record BaselineManagedFinding(string Engine, string Category, string Id, string RuleId, string Severity, string Target,
    string? Resource = null, string? PackageType = null, string? PackageName = null, string? InstalledVersion = null);

public sealed record BaselineData(List<BaselineFinding> Findings, List<BaselineManagedRun>? ManagedRuns, List<BaselineManagedFinding>? ManagedFindings);

public static class Baseline
{
    // A conventional snapshot can be unrelated to a nested scan. Explicit baselines
    // retain cross-checkout support and the existing full-report validation.
    public sealed record Scope(string Target, HashSet<(string Ecosystem, string Project, string Status)> Projects)
    {
        public bool Matches(string target, CoverageSummary coverage) =>
            Path.TrimEndingDirectorySeparator(Target).Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(target)),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)
            && Projects.SetEquals(coverage.Items.Select(i => (i.Ecosystem, i.ProjectPath, i.Status)));
    }

    public static BaselineData LoadForScan(string path, bool automatic, out Scope? scope)
    {
        Scope? captured = null;
        var data = LoadFull(path, automatic ? Capture : null);
        scope = captured;
        return data;

        void Capture(JsonElement root)
        {
            var target = JsonUtil.Str(root.GetProperty("metadata"), "targetPath");
            if (target.Length == 0 || !JsonUtil.TryObject(root, "coverage", out var coverage)
                || !coverage.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
                throw new BaselineException($"automatic baseline \"{path}\" lacks target or project coverage");
            captured = new(target, items.EnumerateArray().Select(i =>
                (JsonUtil.Str(i, "ecosystem"), JsonUtil.Str(i, "projectPath"), JsonUtil.Str(i, "status"))).ToHashSet());
        }
    }

    public static List<BaselineFinding> Load(string path) => LoadFull(path).Findings;

    public static BaselineData LoadFull(string path) => LoadFull(path, null);

    internal static BaselineData LoadFull(string path, Action<JsonElement>? readInventory)
    {
        ReadOnlyMemory<byte> raw;
        try
        {
            raw = FileUtil.ReadStripped(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BaselineException($"read baseline \"{path}\": {ex.Message}", ex);
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(raw, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new BaselineException($"malformed baseline JSON \"{path}\": {ex.Message}", ex);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("findings", out var findings))
            {
                throw new BaselineException($"invalid baseline report \"{path}\": missing 'findings' array");
            }

            if (!root.TryGetProperty("metadata", out var md) || md.ValueKind != JsonValueKind.Object)
            {
                throw new BaselineException($"invalid baseline report \"{path}\": missing 'metadata' object");
            }

            if (findings.ValueKind != JsonValueKind.Array)
            {
                throw new BaselineException($"invalid baseline report \"{path}\": 'findings' must be a JSON array");
            }

            if (!FullView(root, md, findings.GetArrayLength()))
            {
                throw new BaselineException($"invalid baseline report \"{path}\": filtered, split or inconsistent view. Export the full assessment with --report-scope full.");
            }

            if (!Complete(root))
            {
                throw new BaselineException($"invalid baseline report \"{path}\": assessmentStatus must be complete.");
            }

            var list = new List<BaselineFinding>();
            foreach (var f in findings.EnumerateArray())
            {
                JsonUtil.TryObject(f, "advisory", out var adv);
                JsonUtil.TryObject(f, "package", out var pkg);
                JsonUtil.TryObject(f, "severity", out var sev);
                JsonUtil.TryObject(f, "threatIntel", out var ti);
                var projects = new List<string>();
                if (f.ValueKind == JsonValueKind.Object && f.TryGetProperty("locations", out var locs) && locs.ValueKind == JsonValueKind.Array)
                {
                    projects.AddRange(locs.EnumerateArray().Select(l => JsonUtil.Str(l, "projectPath")));
                }

                var id = JsonUtil.Str(adv, "id");
                if (id.Trim().Length == 0)
                {
                    throw new BaselineException($"invalid baseline report \"{path}\": finding without advisory.id");
                }

                list.Add(new BaselineFinding(id, JsonUtil.Str(pkg, "ecosystem"), JsonUtil.Str(pkg, "name"), JsonUtil.Str(pkg, "resolvedVersion"),
                    JsonUtil.Str(sev, "normalized"), projects, JsonUtil.Bool(ti, "knownExploited"), JsonUtil.StringArray(adv, "aliases").ToList()));
            }

            List<BaselineManagedRun>? managedRuns = null;
            List<BaselineManagedFinding>? managedFindings = null;
            if (JsonUtil.TryObject(root, "managed", out var managedEl))
            {
                managedRuns = [];
                if (managedEl.TryGetProperty("runs", out var runsEl) && runsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var r in runsEl.EnumerateArray())
                    {
                        var engine = JsonUtil.Str(r, "engine");
                        var category = JsonUtil.Str(r, "category");
                        var target = JsonUtil.Str(r, "target");
                        var status = JsonUtil.Str(r, "status");
                        if (engine.Length > 0 && category.Length > 0)
                        {
                            var resolvedTarget = JsonUtil.Str(r, "resolvedTarget");
                            managedRuns.Add(new BaselineManagedRun(engine, category, target, resolvedTarget.Length > 0 ? resolvedTarget : null, status));
                        }
                    }
                }

                managedFindings = [];
                if (managedEl.TryGetProperty("findings", out var mFindingsEl) && mFindingsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var mf in mFindingsEl.EnumerateArray())
                    {
                        var disp = JsonUtil.Str(mf, "disposition");
                        if (string.Equals(disp, ManagedDispositions.Suppressed, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var mid = JsonUtil.Str(mf, "id");
                        var mRule = JsonUtil.Str(mf, "ruleId");
                        if (mid.Length == 0 || mRule.Length == 0)
                        {
                            continue;
                        }

                        static string? OptStr(JsonElement e, string prop)
                        {
                            var v = JsonUtil.Str(e, prop);
                            return v.Length > 0 ? v : null;
                        }

                        managedFindings.Add(new BaselineManagedFinding(
                            JsonUtil.Str(mf, "engine"),
                            JsonUtil.Str(mf, "category"),
                            mid,
                            mRule,
                            JsonUtil.Str(mf, "severity"),
                            JsonUtil.Str(mf, "target"),
                            OptStr(mf, "resource"),
                            OptStr(mf, "packageType"),
                            OptStr(mf, "packageName"),
                            OptStr(mf, "installedVersion")));
                    }
                }
            }

            readInventory?.Invoke(root);
            return new BaselineData(list, managedRuns, managedFindings);
        }
    }

    private static bool Complete(JsonElement root) =>
        string.Equals(JsonUtil.Str(root, "assessmentStatus"), AssessmentStatuses.Complete, StringComparison.Ordinal);

    private static bool FullView(JsonElement root, JsonElement metadata, int count)
    {
        if (JsonUtil.TryObject(root, "metrics", out var metrics)
            && (JsonUtil.Int(metrics, "filteredOutFindings") > 0
                || JsonUtil.Int(metrics, "displayedFindings") < JsonUtil.Int(metrics, "totalFindings"))) return false;

        if (JsonUtil.TryObject(root, "managed", out var managed)
            && JsonUtil.TryObject(managed, "metrics", out var mMetrics)
            && (JsonUtil.Int(mMetrics, "filteredOutFindings") > 0
                || JsonUtil.Int(mMetrics, "displayedFindings") < JsonUtil.Int(mMetrics, "totalFindings"))) return false;

        if (metadata.TryGetProperty("reportView", out var view))
        {
            return view.ValueKind == JsonValueKind.Object && JsonUtil.Str(view, "kind") == "full"
                && JsonUtil.Int(view, "visible") == count && JsonUtil.Int(view, "total") == count
                && !view.TryGetProperty("splitKey", out _)
                && view.TryGetProperty("filters", out var filters) && filters.ValueKind == JsonValueKind.Array && filters.GetArrayLength() == 0;
        }

        // Earlier reports could discard locations without changing the number of findings.
        return !JsonUtil.TryObject(metadata, "effectiveOptions", out var options)
            || (!JsonUtil.Bool(options, "excludeTestProjects") && string.IsNullOrEmpty(JsonUtil.Str(options, "splitBy")));
    }

    /// <summary>Only full, complete assessments may replace the last successful organization baseline.</summary>
    public static bool IsCompleteReport(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            using var doc = JsonDocument.Parse(FileUtil.ReadStripped(path), JsonUtil.DocOptions);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && JsonUtil.TryObject(doc.RootElement, "metadata", out var metadata)
                && doc.RootElement.TryGetProperty("findings", out var findings) && findings.ValueKind == JsonValueKind.Array
                && FullView(doc.RootElement, metadata, findings.GetArrayLength())
                && Complete(doc.RootElement);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Classifies findings as new/existing by location keys (ecosystem, package, version, projectPath) where the advisory IDs
    /// overlap (primary ID or any alias, so a primary-ID switch between sources is not churn), flags existing findings that
    /// newly entered CISA KEV, and lists baseline findings that are confirmed resolved. When the advisory assessment failed or
    /// was incomplete, a project was not reassessed, or a finding was newly suppressed or excluded from scope, missing baseline
    /// findings are kept separate from confirmed resolutions (<c>suppressed</c> or <c>unconfirmed</c>).
    /// </summary>
    public static BaselineSummary Apply(IReadOnlyList<Finding> current, IReadOnlyList<BaselineFinding> baseline, string baselinePath,
        string assessmentStatus = AssessmentStatuses.Complete, bool advisoryIncomplete = false, IReadOnlySet<string>? assessedProjects = null,
        IReadOnlyList<Finding>? suppressed = null, IReadOnlyList<Finding>? excluded = null, IReadOnlyList<ExcludedPackageItem>? excludedPackages = null)
    {
        var baseByKey = new Dictionary<string, List<(HashSet<string> Ids, bool Kev)>>(StringComparer.Ordinal);
        foreach (var bf in baseline)
        {
            var ids = Ids(bf.AdvisoryId, bf.Aliases ?? []);
            foreach (var k in Keys(bf.Ecosystem, bf.Package, bf.ResolvedVersion, bf.Projects))
            {
                (baseByKey.TryGetValue(k, out var l) ? l : baseByKey[k] = []).Add((ids, bf.KnownExploited));
            }
        }

        var summary = new BaselineSummary { BaselinePath = baselinePath };
        var currentByKey = new Dictionary<string, List<HashSet<string>>>(StringComparer.Ordinal);
        foreach (var f in current)
        {
            var ids = Ids(f.Advisory.Id, f.Advisory.Aliases);
            var keys = Keys(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, f.Locations.Select(l => l.ProjectPath).ToList());
            var allExisting = keys.Count > 0;
            var wasKev = false;
            foreach (var k in keys)
            {
                (currentByKey.TryGetValue(k, out var l) ? l : currentByKey[k] = []).Add(ids);
                var matches = baseByKey.TryGetValue(k, out var b) ? b.Where(e => e.Ids.Overlaps(ids)).ToList() : [];
                if (matches.Count > 0)
                {
                    wasKev |= matches.Any(e => e.Kev);
                }
                else
                {
                    allExisting = false;
                }
            }

            if (allExisting)
            {
                f.BaselineStatus = "existing";
                summary.ExistingCount++;
                if (f.ThreatIntel?.KnownExploited == true && !wasKev)
                {
                    f.NewlyKev = true;
                    summary.NewlyKevCount++;
                }
            }
            else
            {
                f.BaselineStatus = "new";
                summary.NewCount++;
            }
        }

        var suppressedByKey = IndexFindings(suppressed);
        var excludedByKey = IndexFindings(excluded);
        var excludedPkgKeys = new HashSet<string>(StringComparer.Ordinal);
        if (excludedPackages is { Count: > 0 })
        {
            foreach (var ep in excludedPackages)
            {
                foreach (var k in Keys(ep.Ecosystem, ep.Name, ep.ResolvedVersion, string.IsNullOrEmpty(ep.ProjectPath) ? [] : [ep.ProjectPath]))
                {
                    excludedPkgKeys.Add(k);
                }

                foreach (var k in Keys(ep.Ecosystem, ep.Name, ep.ResolvedVersion, []))
                {
                    excludedPkgKeys.Add(k);
                }
            }
        }

        var missing = baseline
            .Where(bf =>
            {
                var ids = Ids(bf.AdvisoryId, bf.Aliases ?? []);
                return !Keys(bf.Ecosystem, bf.Package, bf.ResolvedVersion, bf.Projects)
                    .Any(k => currentByKey.TryGetValue(k, out var c) && c.Any(ids.Overlaps));
            })
            .ToList();

        var cannotConfirmAny = advisoryIncomplete || assessmentStatus == AssessmentStatuses.Failed;
        var resolved = new List<ResolvedFindingSummary>();
        var suppressedCount = 0;
        var unconfirmed = 0;
        var unconfirmedIncomplete = 0;
        var unconfirmedUnassessed = 0;
        var unconfirmedExcluded = 0;

        foreach (var bf in missing)
        {
            var ids = Ids(bf.AdvisoryId, bf.Aliases ?? []);
            var keys = Keys(bf.Ecosystem, bf.Package, bf.ResolvedVersion, bf.Projects);
            if (keys.Any(k => suppressedByKey.TryGetValue(k, out var s) && s.Any(ids.Overlaps)))
            {
                suppressedCount++;
                continue;
            }

            if (keys.Any(k => (excludedByKey.TryGetValue(k, out var ex) && ex.Any(ids.Overlaps)) || excludedPkgKeys.Contains(k)))
            {
                unconfirmed++;
                unconfirmedExcluded++;
                continue;
            }

            var projects = bf.Projects.Where(p => p.Length > 0).Select(p => p.Trim().Replace('\\', '/')).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var projectReassessed = assessedProjects is null
                || projects.Count == 0
                || projects.All(assessedProjects.Contains);
            if (cannotConfirmAny)
            {
                unconfirmed++;
                unconfirmedIncomplete++;
                continue;
            }

            if (!projectReassessed)
            {
                unconfirmed++;
                unconfirmedUnassessed++;
                continue;
            }

            resolved.Add(new ResolvedFindingSummary
            {
                AdvisoryId = bf.AdvisoryId,
                Ecosystem = bf.Ecosystem,
                Package = bf.Package,
                ResolvedVersion = bf.ResolvedVersion,
                Severity = bf.Severity,
                Projects = projects.Count > 0 ? projects : null,
            });
        }

        resolved = resolved
            .OrderBy(r => r.AdvisoryId, StringComparer.Ordinal).ThenBy(r => r.Ecosystem, StringComparer.Ordinal)
            .ThenBy(r => r.Package, StringComparer.Ordinal).ThenBy(r => r.ResolvedVersion, StringComparer.Ordinal)
            .ToList();
        summary.ResolvedCount = resolved.Count;
        summary.ResolvedFindings = resolved.Count > 0 ? resolved : null;
        summary.SuppressedCount = suppressedCount;
        summary.UnconfirmedCount = unconfirmed;
        if (unconfirmed > 0)
        {
            var reasons = new List<string>();
            if (unconfirmedIncomplete > 0) reasons.Add($"assessment was {assessmentStatus} (advisory query incomplete) for {unconfirmedIncomplete} finding(s)");
            if (unconfirmedUnassessed > 0) reasons.Add($"{unconfirmedUnassessed} finding(s) belong to project(s) not reassessed in this scan");
            if (unconfirmedExcluded > 0) reasons.Add($"{unconfirmedExcluded} finding(s) were excluded from scan scope");
            summary.UnconfirmedReason = string.Join("; ", reasons) + " and could not be confirmed as resolved";
        }

        return summary;
    }

    private static Dictionary<string, List<HashSet<string>>> IndexFindings(IReadOnlyList<Finding>? list)
    {
        var map = new Dictionary<string, List<HashSet<string>>>(StringComparer.Ordinal);
        if (list is not { Count: > 0 })
        {
            return map;
        }

        foreach (var f in list)
        {
            var ids = Ids(f.Advisory.Id, f.Advisory.Aliases);
            foreach (var k in Keys(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, f.Locations.Select(l => l.ProjectPath).ToList()))
            {
                (map.TryGetValue(k, out var entries) ? entries : map[k] = []).Add(ids);
            }
        }

        return map;
    }

    private static HashSet<string> Ids(string id, IEnumerable<string> aliases) =>
        aliases.Prepend(id).Select(a => a.Trim().ToUpperInvariant()).Where(a => a.Length > 0).ToHashSet(StringComparer.Ordinal);

    internal static List<string> Keys(string ecosystem, string package, string version, IReadOnlyList<string> projects)
    {
        var eco = ecosystem.Trim().ToLowerInvariant();
        var name = package.Trim();
        if (string.Equals(ecosystem.Trim(), Ecosystems.NuGet, StringComparison.OrdinalIgnoreCase))
        {
            name = name.ToLowerInvariant();
        }

        var prefix = $"{eco}|{name}|{version.Trim()}|";
        if (projects.Count == 0)
        {
            return [prefix];
        }

        return projects.Select(p => prefix + p.Trim().Replace('\\', '/')).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
    }

    private static (string Engine, string Category, string TargetKey) ManagedScopeKey(string engine, string category, string target) =>
        (engine.Trim().ToLowerInvariant(), category.Trim().ToLowerInvariant(),
            ManagedCategories.IsFilesystem(category.Trim().ToLowerInvariant()) ? "" : target.Trim());

    private static string DescribeManagedScope(string engine, string category, string target) =>
        ManagedCategories.IsFilesystem(category) ? $"{engine}/{category}" : $"{engine}/{category} ({target})";

    /// <summary>Returns descriptions of requested managed scopes missing complete/inapplicable evidence in the baseline.</summary>
    public static List<string> CheckManagedComparability(IReadOnlyList<(string Engine, string Category, string Target)> requested, BaselineData baseline)
    {
        var missing = new List<string>();
        var comparable = (baseline.ManagedRuns ?? [])
            .Where(r => r.Status is ManagedRunStatuses.Complete or ManagedRunStatuses.Inapplicable)
            .Select(r => ManagedScopeKey(r.Engine, r.Category, r.Target))
            .ToHashSet();
        foreach (var (engine, category, target) in requested)
        {
            if (!comparable.Contains(ManagedScopeKey(engine, category, target)))
            {
                missing.Add(DescribeManagedScope(engine, category, target));
            }
        }

        return missing;
    }

    /// <summary>
    /// Compares managed findings against a prior complete full baseline report. Only comparable (engine, category, target)
    /// scopes classify findings as new/existing or confirm resolutions; new scopes, removed scopes, and failed current
    /// runs never claim missing baseline findings were resolved.
    /// </summary>
    public static ManagedBaselineSummary ApplyManaged(
        IReadOnlyList<ManagedRun> currentRuns,
        IReadOnlyList<ManagedFinding> activeManaged,
        IReadOnlyList<ManagedSuppressedFinding>? suppressedManaged,
        BaselineData baseline)
    {
        var summary = new ManagedBaselineSummary();
        var comparableBaselineScopes = (baseline.ManagedRuns ?? [])
            .Where(r => r.Status is ManagedRunStatuses.Complete or ManagedRunStatuses.Inapplicable)
            .Select(r => ManagedScopeKey(r.Engine, r.Category, r.Target))
            .ToHashSet();

        var missingFromBaseline = new List<string>();
        var currentScopeStatus = new Dictionary<(string Engine, string Category, string TargetKey), string>();
        var runById = new Dictionary<string, ManagedRun>(StringComparer.Ordinal);
        foreach (var run in currentRuns)
        {
            runById[run.Id] = run;
            var key = ManagedScopeKey(run.Engine, run.Category, run.Target);
            currentScopeStatus[key] = run.Status;
            if (!comparableBaselineScopes.Contains(key))
            {
                missingFromBaseline.Add(DescribeManagedScope(run.Engine, run.Category, run.Target));
            }
        }

        if (missingFromBaseline.Count > 0)
        {
            summary.Comparable = false;
            summary.IncomparableReason = baseline.ManagedRuns is null
                ? $"baseline has no managed scan evidence for {string.Join(", ", missingFromBaseline)}"
                : $"baseline lacks comparable managed runs for {string.Join(", ", missingFromBaseline)}";
        }

        var baselineById = (baseline.ManagedFindings ?? [])
            .Select(f => f.Id)
            .ToHashSet(StringComparer.Ordinal);

        var currentActiveIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var mf in activeManaged)
        {
            currentActiveIds.Add(mf.Id);
            var scope = runById.TryGetValue(mf.RunId, out var run)
                ? ManagedScopeKey(run.Engine, run.Category, run.Target)
                : ManagedScopeKey(mf.Engine, mf.Category, mf.Target);

            if (!comparableBaselineScopes.Contains(scope))
            {
                mf.BaselineStatus = null;
                continue;
            }

            if (baselineById.Contains(mf.Id))
            {
                mf.BaselineStatus = "existing";
                summary.ExistingCount++;
            }
            else
            {
                mf.BaselineStatus = "new";
                summary.NewCount++;
            }
        }

        var suppressedIds = (suppressedManaged ?? [])
            .Select(s => s.Finding.Id)
            .ToHashSet(StringComparer.Ordinal);

        var resolved = new List<ManagedResolvedFindingSummary>();
        var suppressedCount = 0;
        var unconfirmed = 0;
        var unconfirmedFailed = 0;
        var unconfirmedScopeChanged = 0;

        foreach (var bf in baseline.ManagedFindings ?? [])
        {
            if (currentActiveIds.Contains(bf.Id))
            {
                continue;
            }

            if (suppressedIds.Contains(bf.Id))
            {
                suppressedCount++;
                continue;
            }

            var scope = ManagedScopeKey(bf.Engine, bf.Category, bf.Target);
            if (!currentScopeStatus.TryGetValue(scope, out var status))
            {
                unconfirmed++;
                unconfirmedScopeChanged++;
                continue;
            }

            if (status == ManagedRunStatuses.Failed)
            {
                unconfirmed++;
                unconfirmedFailed++;
                continue;
            }

            resolved.Add(new ManagedResolvedFindingSummary
            {
                Engine = bf.Engine,
                Category = bf.Category,
                RuleId = bf.RuleId,
                Target = bf.Target,
                Severity = bf.Severity,
                Resource = bf.Resource,
                PackageName = bf.PackageName,
                InstalledVersion = bf.InstalledVersion,
            });
        }

        resolved = resolved
            .OrderBy(r => r.Category, StringComparer.Ordinal)
            .ThenBy(r => r.Target, StringComparer.Ordinal)
            .ThenBy(r => r.RuleId, StringComparer.Ordinal)
            .ThenBy(r => r.PackageName ?? r.Resource ?? "", StringComparer.Ordinal)
            .ToList();

        summary.ResolvedCount = resolved.Count;
        summary.ResolvedFindings = resolved.Count > 0 ? resolved : null;
        summary.SuppressedCount = suppressedCount;
        summary.UnconfirmedCount = unconfirmed;
        if (unconfirmed > 0)
        {
            var reasons = new List<string>();
            if (unconfirmedFailed > 0) reasons.Add($"{unconfirmedFailed} finding(s) belong to managed check(s) that failed in this scan");
            if (unconfirmedScopeChanged > 0) reasons.Add($"{unconfirmedScopeChanged} finding(s) belong to managed scope(s) not reassessed in this scan");
            summary.UnconfirmedReason = string.Join("; ", reasons) + " and could not be confirmed as resolved";
        }

        return summary;
    }
}
