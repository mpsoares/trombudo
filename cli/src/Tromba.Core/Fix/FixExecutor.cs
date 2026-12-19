using Tromba.IO;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Fix;

public sealed record StepResult(VerifyStep Step, ToolResult Result);

public sealed class FixRunResult
{
    public bool Applied { get; set; }
    public bool Verified { get; set; }
    public bool RolledBack { get; set; }
    public string? Failure { get; set; }
    public List<StepResult> Steps { get; } = [];
    /// <summary>Targeted findings still present after the verification re-scan.</summary>
    public List<FixTarget> Remaining { get; } = [];
    /// <summary>Findings on packages this run changed that the re-scan reports at the new version.</summary>
    public List<string> NewFindings { get; } = [];
}

/// <summary>
/// Applies a <see cref="FixPlan"/> transactionally. Every edited file and every generated file a verification may rewrite is
/// snapshotted first; an IO error while writing, a failing restore/build/install step, a failed re-scan or a targeted
/// finding that survives the re-scan restores all snapshots (deleting files that did not exist before).
/// </summary>
public static class FixExecutor
{
    public static async Task<FixRunResult> RunAsync(
        FixPlan plan, bool verify, IToolRunner runner, TimeSpan stepTimeout,
        Func<CancellationToken, Task<ScanOutcome>> rescan, Action<string> progress, CancellationToken ct)
    {
        var result = new FixRunResult();
        if (plan.Files.Count == 0)
        {
            return result;
        }

        var snapshots = new List<(string Full, byte[]? Content)>();
        foreach (var f in plan.Files)
        {
            snapshots.Add((f.FullPath, f.OriginalBytes));
        }

        if (verify)
        {
            foreach (var rel in plan.Snapshots)
            {
                var full = Path.GetFullPath(Path.Combine(plan.Root, rel));
                snapshots.Add((full, File.Exists(full) ? await File.ReadAllBytesAsync(full, ct).ConfigureAwait(false) : null));
            }
        }

        // Refuse to overwrite a file that changed on disk since it was planned (checked for all files before any write).
        foreach (var f in plan.Files)
        {
            var now = File.Exists(f.FullPath) ? await File.ReadAllBytesAsync(f.FullPath, ct).ConfigureAwait(false) : null;
            if (f.OriginalBytes is null || now is null || !now.AsSpan().SequenceEqual(f.OriginalBytes))
            {
                result.Failure = $"{f.RelativePath} changed on disk after planning; nothing was written";
                return result;
            }
        }

        var done = false;
        var wrote = false;
        try
        {
            foreach (var f in plan.Files)
            {
                wrote = true;
                AtomicFile.Write(f.FullPath, f.Encode());
                progress($"edited {f.RelativePath}");
            }

            result.Applied = true;
            if (!verify)
            {
                done = true;
                return result;
            }

            foreach (var step in plan.Steps)
            {
                var cwd = step.WorkingDirectory is "" or "." ? plan.Root : Path.GetFullPath(Path.Combine(plan.Root, step.WorkingDirectory));
                progress($"verify: {step.Display}  (in {(step.WorkingDirectory is "" ? "." : step.WorkingDirectory)})");
                var r = await runner.RunAsync(step.Tool, step.Args, cwd, stepTimeout, ct).ConfigureAwait(false);
                result.Steps.Add(new StepResult(step, r));
                if (!r.Success)
                {
                    result.Failure = r.NotFound ? $"{step.Tool} not found on PATH"
                        : r.TimedOut ? $"{step.Display} timed out after {Config.GoDuration.FormatGo(stepTimeout)}"
                        : $"{step.Display} exited with code {r.ExitCode}";
                    return result;
                }
            }

            progress("verify: re-scanning");
            var outcome = await rescan(ct).ConfigureAwait(false);
            if (outcome.FatalError is not null)
            {
                result.Failure = "re-scan failed: " + outcome.FatalError;
                return result;
            }

            if (outcome.Report.Feeds is { ExitCode: not 0 } feeds)
            {
                result.Failure = "Post-restore private feed check failed. " + feeds.Summary();
                return result;
            }

            if (outcome.Report.AssessmentStatus != AssessmentStatuses.Complete)
            {
                result.Failure = $"re-scan assessment was {outcome.Report.AssessmentStatus} (expected complete); cannot confirm fixes";
                return result;
            }

            var assessedProjects = outcome.Report.Coverage.Items
                .Where(i => i.Status == CoverageStatuses.Assessed)
                .Select(i => i.ProjectPath)
                .ToHashSet(StringComparer.Ordinal);
            var unassessedTargets = plan.Targets
                .Select(t => t.ProjectPath)
                .Distinct(StringComparer.Ordinal)
                .Where(p => !assessedProjects.Contains(p))
                .Order(StringComparer.Ordinal)
                .ToList();
            if (unassessedTargets.Count > 0)
            {
                result.Failure = $"re-scan did not assess targeted project(s): {string.Join(", ", unassessedTargets)}";
                return result;
            }

            var findings = outcome.AllActiveFindings.Count > 0 ? outcome.AllActiveFindings : outcome.Report.Findings;
            // Every occurrence of a targeted package@version counts, not only the projects the plan edited: a pin that does not
            // flow to a project reached through a ProjectReference must fail verification.
            foreach (var t in plan.Targets)
            {
                if (Present(findings, t))
                {
                    result.Remaining.Add(t);
                }
            }

            foreach (var group in plan.Targets.DistinctBy(t => (t.Ecosystem, t.Package.ToLowerInvariant(), t.ResolvedVersion)))
            {
                foreach (var f in findings.Where(f => Same(f.Package.Ecosystem, f.Package.Name, group.Ecosystem, group.Package) && f.Package.ResolvedVersion == group.ResolvedVersion))
                {
                    foreach (var proj in f.Locations.Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
                    {
                        var t = group with { ProjectPath = proj };
                        if (!result.Remaining.Any(r => SameTarget(r, t)) && !plan.Untargeted.Any(u => SameTarget(u, t)))
                        {
                            result.Remaining.Add(t);
                        }
                    }
                }
            }

            // A rewritten range specifies a floor. Resolve each edited key independently, including aliases
            // and workspace members sharing a lockfile, before exempting any pre-existing advisory.
            // The same package can also be pinned by a transitive override in the workspace root.
            var replacements = plan.Targets.Except(plan.DirectNpmTargets.Values).Union(plan.NpmOverrides).ToHashSet();
            if (plan.DirectNpmTargets.Count > 0)
            {
                var resolved = outcome.Occurrences
                    .Where(o => o.Ecosystem == Ecosystems.Npm && o.DependencyContext == DependencyRelationships.Direct)
                    .ToLookup(o => new NpmDeclaration(o.ProjectPath, o.Context, o.Name, o.LocalAlias ?? o.Name), o => o.ResolvedVersion);
                foreach (var (declaration, target) in plan.DirectNpmTargets)
                {
                    if (!resolved.Contains(declaration))
                    {
                        result.Failure = $"re-scan did not resolve {declaration.LocalName} in {declaration.ProjectPath} [{declaration.Context}]";
                        return result;
                    }

                    foreach (var version in resolved[declaration])
                    {
                        if (target.TargetVersion is { } floor && !NpmSpec.AtLeast(version, floor))
                        {
                            result.Failure = $"re-scan resolved {declaration.LocalName}@{version} below {floor} in {declaration.ProjectPath} [{declaration.Context}]";
                            return result;
                        }

                        replacements.Add(target with { TargetVersion = version });
                    }
                }
            }

            var changed = plan.Targets.Select(t => (t.Ecosystem, t.Package.ToLowerInvariant())).ToHashSet();
            var newFindings = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var f in findings)
            {
                if (!changed.Contains((f.Package.Ecosystem, f.Package.Name.ToLowerInvariant())))
                {
                    continue;
                }

                if (plan.Targets.Any(t => Same(f.Package.Ecosystem, f.Package.Name, t.Ecosystem, t.Package) && t.ResolvedVersion == f.Package.ResolvedVersion))
                {
                    continue;
                }

                var advIds = f.Advisory.Aliases.Prepend(f.Advisory.Id).ToList();
                var affectsReplacement = f.Locations.Count == 0
                    ? replacements.Any(t => Same(f.Package.Ecosystem, f.Package.Name, t.Ecosystem, t.Package)
                        && string.Equals(t.TargetVersion, f.Package.ResolvedVersion, StringComparison.Ordinal))
                      || !advIds.Any(id => plan.PreExistingFindings.Contains(FixPlanner.FindingKey(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, "", f.DependencyContext.Relationship, id)))
                    : f.Locations.Any(l =>
                        replacements.Any(t => Same(f.Package.Ecosystem, f.Package.Name, t.Ecosystem, t.Package)
                            && string.Equals(t.TargetVersion, f.Package.ResolvedVersion, StringComparison.Ordinal)
                            && string.Equals(l.ProjectPath.Replace('\\', '/'), t.ProjectPath.Replace('\\', '/'), StringComparison.Ordinal))
                        || !advIds.Any(id => plan.PreExistingFindings.Contains(FixPlanner.FindingKey(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion, l.ProjectPath, l.DependencyContext, id))));
                if (affectsReplacement)
                {
                    newFindings.Add($"{f.Package.Name}@{f.Package.ResolvedVersion} {f.Advisory.Id}");
                }
            }

            result.NewFindings.AddRange(newFindings);

            if (result.Remaining.Count > 0)
            {
                result.Failure = $"{result.Remaining.Count} targeted finding(s) still present after restore";
                return result;
            }

            if (result.NewFindings.Count > 0)
            {
                result.Failure = $"{result.NewFindings.Count} advisory finding(s) still affect the upgraded package version(s)";
                return result;
            }

            result.Verified = true;
            done = true;
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FixFileException)
        {
            result.Failure = ex.Message;
            return result;
        }
        finally
        {
            if (!done && wrote)
            {
                Rollback(snapshots, progress);
                result.RolledBack = true;
            }
        }
    }

    private static bool Present(IReadOnlyList<Finding> findings, FixTarget t) =>
        findings.Any(f => Same(f.Package.Ecosystem, f.Package.Name, t.Ecosystem, t.Package)
            && f.Package.ResolvedVersion == t.ResolvedVersion
            && f.Locations.Any(l => l.ProjectPath == t.ProjectPath));

    private static bool SameTarget(FixTarget a, FixTarget b) =>
        Same(a.Ecosystem, a.Package, b.Ecosystem, b.Package) && a.ResolvedVersion == b.ResolvedVersion && a.ProjectPath == b.ProjectPath;

    private static bool Same(string eco1, string name1, string eco2, string name2) =>
        eco1 == eco2 && string.Equals(name1, name2, eco1 == Ecosystems.NuGet ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static void Rollback(List<(string Full, byte[]? Content)> snapshots, Action<string> progress)
    {
        foreach (var (full, content) in snapshots)
        {
            try
            {
                if (content is null)
                {
                    if (File.Exists(full)) File.Delete(full);
                }
                else if (!File.Exists(full) || !File.ReadAllBytes(full).AsSpan().SequenceEqual(content))
                {
                    AtomicFile.Write(full, content);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                progress($"rollback: could not restore {full}: {ex.Message}");
            }
        }

        progress("rolled back all edits");
    }
}
