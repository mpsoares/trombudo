using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;

namespace Tromba.Fix;

public sealed record AiFixDiffItem(
    string Path,
    string Kind,
    string Diff,
    IReadOnlyList<string> Rationales);

public sealed record AiFixApprovalRequest(
    string Phase,
    int Attempt,
    string Destination,
    string? Model,
    long? RemainingUserMonthlyTokens,
    IReadOnlyList<AiFixDiffItem> Diffs,
    string Warning);

public sealed record AiFixCheckResult(
    string Command,
    string WorkingDirectory,
    string Status,
    int? ExitCode,
    bool Skipped,
    long DurationMs,
    IReadOnlyList<string>? OutputTail = null);

public sealed class AiFixPhaseResult
{
    public required string Name { get; init; }
    public bool Succeeded { get; set; }
    public bool Verified { get; set; }
    public bool RolledBack { get; set; }
    public List<string> IncompleteRollbackPaths { get; } = [];
    public int Attempts { get; set; }
    public int InputTokens { get; set; }
    public int OutputTokens { get; set; }
    public decimal? EstimatedCostUsd { get; set; }
    public List<AiFixCheckResult> Checks { get; } = [];
    public List<string> ChangedPaths { get; } = [];
    public List<AiFixDiffItem> PreviewDiffs { get; } = [];
    public List<AiFixLocalFindingItem> LocalFindings { get; } = [];
    public bool ManualSecurityReviewRequired { get; set; }
    public List<string> ManualReviewNotes { get; } = [];
    public string? Reason { get; set; }
}

public sealed class AiFixRunReport
{
    public required string Provider { get; init; }
    public required string Destination { get; init; }
    public required string Scope { get; init; }
    public string? SecuritySource { get; set; }
    public string? Model { get; set; }
    public long? RemainingUserMonthlyTokens { get; set; }
    public AiFixBudgetDto? Budget { get; set; }
    public List<AiFixPhaseResult> Phases { get; } = [];
    public List<string> Notes { get; } = [];
    public bool Succeeded { get; set; }
    public string? Error { get; set; }
}

/// <summary>
/// Shared CLI + TUI orchestrator for AI-assisted local auto-fix (<c>AI-15</c>).
/// Keeps dependency version selection deterministic, requires explicit diff approval before writing or executing
/// AI-generated source edits, runs build/test/re-scan verification, and rolls back each phase independently.
/// </summary>
public static partial class AiFixOrchestrator
{
    private const string LocalExecWarning =
        "Approving will write these source edits and execute local build/test commands on your machine.";

    [GeneratedRegex(@"\x1B\[[0-9;?]*[ -/]*[@-~]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex AnsiEscapeRegex();

    [GeneratedRegex(@"((?:[A-Za-z]:[\\/])?[A-Za-z0-9_@.\[\]/\\-]+\.(?:cshtml|razor|tsx|jsx|mjs|cjs|mts|cts|vue|cs|js|ts))(?![A-Za-z0-9_])(?:\(([0-9]+)(?:,[0-9]+)?\)|:([0-9]+)(?::[0-9]+)?)?", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex DiagnosticLocationRegex();

    public static async Task<AiFixRunReport> RunAsync(
        string repoRoot,
        FixPlan? deterministicPlan,
        ScanOutcome baselineScan,
        AiFixOptions options,
        ResolvedAiFixRouting routing,
        bool verify,
        IAiFixClient client,
        IToolRunner runner,
        Func<CancellationToken, Task<ScanOutcome>> rescan,
        Func<AiFixApprovalRequest, CancellationToken, Task<bool>> confirmAsync,
        Action<string> progress,
        CancellationToken ct)
    {
        var report = new AiFixRunReport
        {
            Provider = routing.Provider == AiFixProviderKind.Portal ? "portal" : "direct",
            Destination = routing.DisplayDestination,
            Scope = options.Scope switch
            {
                AiFixScope.Upgrades => "upgrades",
                AiFixScope.Security => "security",
                _ => "all",
            },
            Model = routing.Model,
        };

        progress($"AI provider: {routing.DisplayDestination}");

        int maxPatchFiles = AiFixRouting.DefaultMaxPatchFiles;
        int maxPayloadBytes = AiFixRouting.DefaultMaxPayloadBytes;

        if (routing.Provider == AiFixProviderKind.Portal)
        {
            var budget = await client.GetBudgetAsync(ct).ConfigureAwait(false);
            report.Budget = budget;
            if (budget is null)
            {
                report.Error = "Portal returned an empty budget response.";
                return report;
            }

            report.Model = budget.Model;
            report.RemainingUserMonthlyTokens = budget.UserMonthlyTokensRemaining;
            maxPatchFiles = Math.Min(AiFixRouting.DefaultMaxPatchFiles, Math.Max(1, budget.MaxPatchFiles));
            maxPayloadBytes = Math.Min(AiFixRouting.DefaultMaxPayloadBytes, Math.Max(4096, budget.MaxPayloadBytes));

            if (budget.PreflightError() is { } error)
            {
                report.Error = error;
                return report;
            }

            progress(string.Create(CultureInfo.InvariantCulture, $"Portal AI budget: {budget.UserMonthlyTokensRemaining:N0} monthly tokens remaining (model: {budget.Model ?? "default"})"));
        }

        var baselineVulns = SnapshotVulnerabilityKeys(baselineScan);

        // Phase 1: upgrades (when scope is Upgrades or All)
        if (options.Scope is AiFixScope.Upgrades or AiFixScope.All)
        {
            var phase = await RunUpgradesPhaseAsync(
                repoRoot,
                deterministicPlan,
                baselineVulns,
                options,
                routing,
                verify,
                client,
                runner,
                rescan,
                confirmAsync,
                progress,
                maxPatchFiles,
                maxPayloadBytes,
                report,
                ct).ConfigureAwait(false);

            report.Phases.Add(phase);
            if (!phase.Succeeded)
            {
                report.Error = phase.Reason ?? "Upgrade phase failed.";
                report.Succeeded = false;
                return report;
            }
        }

        // Phase 2: security (when scope is Security or All)
        if (options.Scope is AiFixScope.Security or AiFixScope.All)
        {
            var phase = await RunSecurityPhaseAsync(
                repoRoot,
                options,
                routing,
                verify,
                client,
                runner,
                rescan,
                confirmAsync,
                progress,
                maxPatchFiles,
                maxPayloadBytes,
                baselineVulns,
                report,
                ct).ConfigureAwait(false);

            report.Phases.Add(phase);
            if (!phase.Succeeded)
            {
                report.Error = phase.Reason ?? "Security phase failed.";
                report.Succeeded = false;
                return report;
            }
        }

        report.Succeeded = true;
        return report;
    }

    private static async Task<AiFixPhaseResult> RunUpgradesPhaseAsync(
        string repoRoot,
        FixPlan? plan,
        HashSet<string> baselineVulns,
        AiFixOptions options,
        ResolvedAiFixRouting routing,
        bool verify,
        IAiFixClient client,
        IToolRunner runner,
        Func<CancellationToken, Task<ScanOutcome>> rescan,
        Func<AiFixApprovalRequest, CancellationToken, Task<bool>> confirmAsync,
        Action<string> progress,
        int maxPatchFiles,
        int maxPayloadBytes,
        AiFixRunReport report,
        CancellationToken ct)
    {
        var phase = new AiFixPhaseResult { Name = "upgrades" };

        if (plan is null || plan.Files.Count == 0)
        {
            phase.Succeeded = true;
            phase.Reason = "No deterministic dependency upgrades planned.";
            return phase;
        }

        foreach (var f in plan.Files)
        {
            phase.PreviewDiffs.Add(new AiFixDiffItem(
                f.RelativePath,
                "manifest",
                UnifiedDiff.Create(f.RelativePath, f.OriginalText, f.Text),
                plan.Changes.Where(c => c.File == f.RelativePath).Select(c => $"{c.Package} {c.From} -> {c.To}").ToList()));
        }

        if (!verify)
        {
            phase.Succeeded = true;
            phase.Reason = "Preview only: deterministic upgrade diffs shown. Re-run with --verify to run build/tests and trigger AI compile repair if needed.";
            return phase;
        }

        var snapshot = new AiFixPhaseSnapshot();
        var generatedFiles = plan.Snapshots
            .Select(rel => (rel, Path.GetFullPath(Path.Combine(repoRoot, rel))))
            .ToList();
        foreach (var (rel, full) in generatedFiles)
        {
            snapshot.CaptureIfAbsent(rel, full);
        }

        var manifestWrites = plan.Files
            .Select(f => (f.RelativePath, f.FullPath, f.OriginalBytes, f.Encode()))
            .ToList();

        var committed = false;
        try
        {
            if (!snapshot.TryWriteEdits(manifestWrites, out var writeConflict))
            {
                phase.Reason = writeConflict;
                return phase;
            }

            var aiTouchedFiles = new HashSet<string>(StringComparer.Ordinal);
            var aiChangedLines = 0;
            var upgradeDeltas = plan.Changes
                .Where(c => c.Package != "(property)")
                .Select(c => new AiFixUpgradeDeltaDto(c.Ecosystem, c.Package, c.From, c.To))
                .Distinct()
                .ToArray();

            var restoreSteps = plan.Steps.Where(IsRestoreOrInstallStep).ToList();
            var plannedBuilds = plan.Steps.Where(s => !IsRestoreOrInstallStep(s)).ToList();
            var manifests = plan.Files.Select(f => f.RelativePath).ToList();

            // Step 1: Deterministic restore/install steps. AI NEVER fixes restore/install errors.
            foreach (var step in restoreSteps)
            {
                ToolResult stepRes;
                try
                {
                    stepRes = await RunStepAsync(repoRoot, step, runner, options.VerifyTimeout, progress, phase, ct).ConfigureAwait(false);
                }
                finally
                {
                    snapshot.RefreshGeneratedSnapshots(generatedFiles);
                }
                if (!stepRes.Success)
                {
                    phase.Reason = FormatStepFailure(step, stepRes, options.VerifyTimeout) + " (restore/install failures stop the upgrade phase)";
                    return phase;
                }
            }

            // Step 2: Build + test verification loop with bounded AI repair retries.
            for (var attempt = 0; ; attempt++)
            {
                var affected = manifests.Concat(aiTouchedFiles).ToList();
                var buildSteps = DiscoverSourceBuildSteps(repoRoot, affected, plannedBuilds);
                var testSteps = DiscoverTestSteps(repoRoot, affected, options, phase);
                var (checksOk, failureText, failedCwd) = await RunBuildAndTestsAsync(
                    repoRoot, buildSteps, testSteps, snapshot, runner, options.VerifyTimeout, progress, phase, ct).ConfigureAwait(false);

                if (checksOk)
                {
                    break;
                }

                if (attempt >= options.MaxRetries)
                {
                    phase.Reason = $"Verification failed after {attempt} AI repair attempt(s): {FirstLine(failureText)}";
                    return phase;
                }

                var nextAttempt = attempt + 1;
                progress($"AI upgrade repair attempt {nextAttempt}/{options.MaxRetries} via {routing.DisplayDestination}...");
                var scrubbedDiag = ExtractDiagnostics(failureText);
                var excerpts = ExtractExcerptsFromDiagnostics(repoRoot, failedCwd, failureText, maxPatchFiles, maxPayloadBytes);
                if (excerpts.Count == 0)
                {
                    phase.Reason = "Build/test failed, but no editable allowlisted source files were identified for AI repair.";
                    return phase;
                }

                var req = new AiFixProposeRequestDto(
                    routing.PortalProject,
                    "UpgradeRepair",
                    excerpts.ToArray(),
                    Upgrades: upgradeDeltas,
                    Diagnostics: scrubbedDiag);

                var proposal = await client.ProposeAsync(req, ct).ConfigureAwait(false);
                RecordProposalUsage(phase, report, proposal);
                phase.Attempts++;

                if (proposal.Patches.Length == 0)
                {
                    phase.Reason = "AI provider returned no patches to resolve the upgrade failure.";
                    return phase;
                }

                if (!AiFixPatchGuard.TryValidatePatches(
                    repoRoot,
                    proposal.Patches,
                    excerpts,
                    aiTouchedFiles,
                    aiChangedLines,
                    maxPatchFiles,
                    AiFixRouting.MaxChangedLinesPerPhase,
                    out var edits,
                    out var patchErr))
                {
                    phase.Reason = $"AI patch rejected: {patchErr}";
                    return phase;
                }

                var diffItems = edits.Select(e => new AiFixDiffItem(
                    e.RelativePath,
                    "ai-source",
                    UnifiedDiff.Create(e.RelativePath, e.OriginalText, e.UpdatedText),
                    e.Rationales)).ToList();

                var approved = await confirmAsync(new AiFixApprovalRequest(
                    "upgrades",
                    nextAttempt,
                    routing.DisplayDestination,
                    report.Model,
                    report.RemainingUserMonthlyTokens,
                    diffItems,
                    LocalExecWarning), ct).ConfigureAwait(false);

                if (!approved)
                {
                    phase.Reason = "AI patch approval declined or interactive confirmation unavailable.";
                    return phase;
                }

                var sourceWrites = edits.Select(e => (e.RelativePath, e.FullPath, (byte[]?)e.OriginalBytes, e.UpdatedBytes)).ToList();
                if (!snapshot.TryWriteEdits(sourceWrites, out var conflict))
                {
                    phase.Reason = conflict;
                    return phase;
                }

                foreach (var e in edits)
                {
                    aiTouchedFiles.Add(e.RelativePath);
                    aiChangedLines += e.ChangedLines;
                    phase.PreviewDiffs.Add(new AiFixDiffItem(e.RelativePath, "ai-source", UnifiedDiff.Create(e.RelativePath, e.OriginalText, e.UpdatedText), e.Rationales));
                }
            }

            // Step 3: Re-scan to confirm targeted dependency vulnerabilities are resolved and no new ones appeared.
            progress("verify: re-scanning");
            var rescanOutcome = await rescan(ct).ConfigureAwait(false);
            ValidateAiRescan(rescanOutcome, plan, baselineVulns);

            phase.ChangedPaths.AddRange(snapshot.ChangedPaths);
            phase.Verified = true;
            phase.Succeeded = true;
            committed = true;
            return phase;
        }
        catch (OperationCanceledException)
        {
            phase.Reason = "Cancelled by user.";
            throw;
        }
        catch (Exception ex) when (ex is AiFixException or IOException or UnauthorizedAccessException or FixFileException)
        {
            phase.Reason = ex.Message;
            return phase;
        }
        finally
        {
            if (!committed)
            {
                var incomplete = snapshot.Rollback(progress);
                phase.RolledBack = true;
                phase.IncompleteRollbackPaths.AddRange(incomplete);
            }
        }
    }

    private static async Task<AiFixPhaseResult> RunSecurityPhaseAsync(
        string repoRoot,
        AiFixOptions options,
        ResolvedAiFixRouting routing,
        bool verify,
        IAiFixClient client,
        IToolRunner runner,
        Func<CancellationToken, Task<ScanOutcome>> rescan,
        Func<AiFixApprovalRequest, CancellationToken, Task<bool>> confirmAsync,
        Action<string> progress,
        int maxPatchFiles,
        int maxPayloadBytes,
        HashSet<string> baselineVulns,
        AiFixRunReport report,
        CancellationToken ct)
    {
        var phase = new AiFixPhaseResult { Name = "security" };

        var headSha = await AiFixGit.GetHeadCommitAsync(repoRoot, ct).ConfigureAwait(false);
        var currentBranch = await AiFixGit.GetCurrentBranchAsync(repoRoot, ct).ConfigureAwait(false);

        // Option C security source resolution (auto | portal | local-diff)
        var usePortalFindings = false;
        AiFixFindingDto[] portalFindings = [];

        if (options.SecuritySource == AiFixSecuritySource.Portal
            || (options.SecuritySource == AiFixSecuritySource.Auto && routing.Provider == AiFixProviderKind.Portal && routing.PortalProject is not null))
        {
            if (routing.PortalProject is null)
            {
                phase.Reason = "Portal security finding lookup requires --portal-project or TROMBA_PORTAL_PROJECT.";
                return phase;
            }

            if (options.FindingIds.Count == 0 && string.IsNullOrWhiteSpace(currentBranch))
            {
                if (options.SecuritySource == AiFixSecuritySource.Portal)
                {
                    phase.Reason = "Portal finding lookup requires a Git branch or explicit --finding <uuid>.";
                    return phase;
                }
            }
            else
            {
                // Errors from Portal lookup MUST NOT fall back to local-diff (§3.3).
                portalFindings = await client.GetFindingsAsync(routing.PortalProject, currentBranch, options.FindingIds, ct).ConfigureAwait(false);
                if (portalFindings.Length > 0 || options.SecuritySource == AiFixSecuritySource.Portal || options.FindingIds.Count > 0)
                {
                    usePortalFindings = true;
                }
            }
        }

        var chosenSource = usePortalFindings ? "portal" : "local-diff";
        report.SecuritySource = chosenSource;
        progress($"Security source: {chosenSource}");

        var snapshot = new AiFixPhaseSnapshot();
        var aiTouchedFiles = new HashSet<string>(StringComparer.Ordinal);
        var aiChangedLines = 0;
        var committed = false;

        try
        {
            if (usePortalFindings)
            {
                if (portalFindings.Length == 0)
                {
                    phase.Succeeded = true;
                    phase.Reason = "No open or confirmed CodeSecurity findings found in Portal for the selected scope.";
                    return phase;
                }

                // Filter stale or locally modified findings with explicit manual-review messages.
                var eligibleFindings = new List<(AiFixFindingDto Finding, AiFixFileExcerptDto Excerpt)>();
                foreach (var finding in portalFindings)
                {
                    if (!AiFixPatchGuard.IsAllowedSourcePath(repoRoot, finding.FilePath, out var fullPath, out var pathReason))
                    {
                        phase.ManualReviewNotes.Add($"{finding.FilePath}:{finding.StartLine} ({finding.Id}): skipped for manual review ({pathReason}).");
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(finding.CommitSha)
                        && !string.IsNullOrWhiteSpace(headSha)
                        && !string.Equals(finding.CommitSha, headSha, StringComparison.OrdinalIgnoreCase))
                    {
                        phase.ManualReviewNotes.Add($"{finding.FilePath}:{finding.StartLine} ({finding.Id}): skipped for manual review (review commit {ShortSha(finding.CommitSha)} differs from HEAD {ShortSha(headSha)}).");
                        continue;
                    }

                    if (await AiFixGit.HasLocalChangesAsync(repoRoot, finding.FilePath, ct).ConfigureAwait(false))
                    {
                        phase.ManualReviewNotes.Add($"{finding.FilePath}:{finding.StartLine} ({finding.Id}): skipped for manual review (file has local uncommitted changes).");
                        continue;
                    }

                    var excerpt = ReadExcerptAroundLines(fullPath, finding.FilePath, finding.StartLine, finding.EndLine);
                    if (excerpt is null)
                    {
                        phase.ManualReviewNotes.Add($"{finding.FilePath}:{finding.StartLine} ({finding.Id}): skipped for manual review (target lines missing on disk).");
                        continue;
                    }

                    eligibleFindings.Add((finding, excerpt));
                }

                if (eligibleFindings.Count == 0)
                {
                    phase.Succeeded = true;
                    phase.ManualSecurityReviewRequired = phase.ManualReviewNotes.Count > 0;
                    phase.Reason = "All Portal findings were skipped for manual review due to staleness or local modifications.";
                    return phase;
                }

                foreach (var (finding, excerpt) in eligibleFindings)
                {
                    var req = new AiFixProposeRequestDto(
                        routing.PortalProject,
                        "SecurityFix",
                        [excerpt],
                        Finding: new AiFixFindingRefDto(finding.Id, finding.FilePath, finding.StartLine, finding.EndLine, finding.Title, finding.CweId, finding.Severity));

                    var ok = await RunSecurityProposalLoopAsync(
                        repoRoot,
                        req,
                        [excerpt],
                        verify,
                        options,
                        routing,
                        client,
                        runner,
                        rescan,
                        confirmAsync,
                        progress,
                        snapshot,
                        aiTouchedFiles,
                        () => aiChangedLines,
                        delta => aiChangedLines += delta,
                        maxPatchFiles,
                        maxPayloadBytes,
                        baselineVulns,
                        phase,
                        report,
                        ct).ConfigureAwait(false);

                    if (!ok)
                    {
                        return phase;
                    }
                }
            }
            else
            {
                // Local diff analysis (Option C local-diff)
                var projectBytes = Encoding.UTF8.GetByteCount(routing.PortalProject ?? "");
                var localDiff = await AiFixGit.CollectLocalDiffAsync(repoRoot, options.TargetBranch, maxPatchFiles, maxPayloadBytes - projectBytes, ct).ConfigureAwait(false);
                if (localDiff.OmittedHunks > 0)
                {
                    report.Notes.Add($"{localDiff.OmittedHunks} local diff hunk(s) omitted due to excerpt or byte limits.");
                }

                if (localDiff.Excerpts.Count == 0)
                {
                    phase.Succeeded = true;
                    phase.Reason = localDiff.OmittedHunks > 0
                        ? "No local diff hunks fit the limits. No provider call made."
                        : "No eligible local source diff changes found. No provider call made.";
                    return phase;
                }

                var req = new AiFixProposeRequestDto(
                    routing.PortalProject,
                    "LocalSecurityScan",
                    localDiff.Excerpts.ToArray());

                var ok = await RunSecurityProposalLoopAsync(
                    repoRoot,
                    req,
                    localDiff.Excerpts,
                    verify,
                    options,
                    routing,
                    client,
                    runner,
                    rescan,
                    confirmAsync,
                    progress,
                    snapshot,
                    aiTouchedFiles,
                    () => aiChangedLines,
                    delta => aiChangedLines += delta,
                    maxPatchFiles,
                    maxPayloadBytes,
                    baselineVulns,
                    phase,
                    report,
                    ct).ConfigureAwait(false);

                if (!ok)
                {
                    return phase;
                }
            }

            if (verify && snapshot.ChangedPaths.Count > 0)
            {
                phase.ChangedPaths.AddRange(snapshot.ChangedPaths);
                phase.Verified = true;
                phase.ManualSecurityReviewRequired = true;
                phase.ManualReviewNotes.Add("Source security edits passed build/test verification and require manual security review. Findings are never closed automatically.");
            }

            phase.Succeeded = true;
            committed = true;
            return phase;
        }
        catch (OperationCanceledException)
        {
            phase.Reason = "Cancelled by user.";
            throw;
        }
        catch (Exception ex) when (ex is AiFixException or IOException or UnauthorizedAccessException or FixFileException)
        {
            phase.Reason = ex.Message;
            return phase;
        }
        finally
        {
            if (verify && !committed && snapshot.ChangedPaths.Count > 0)
            {
                var incomplete = snapshot.Rollback(progress);
                phase.RolledBack = true;
                phase.IncompleteRollbackPaths.AddRange(incomplete);
            }
        }
    }

    private static async Task<bool> RunSecurityProposalLoopAsync(
        string repoRoot,
        AiFixProposeRequestDto initialRequest,
        List<AiFixFileExcerptDto> excerpts,
        bool verify,
        AiFixOptions options,
        ResolvedAiFixRouting routing,
        IAiFixClient client,
        IToolRunner runner,
        Func<CancellationToken, Task<ScanOutcome>> rescan,
        Func<AiFixApprovalRequest, CancellationToken, Task<bool>> confirmAsync,
        Action<string> progress,
        AiFixPhaseSnapshot snapshot,
        HashSet<string> aiTouchedFiles,
        Func<int> getChangedLines,
        Action<int> addChangedLines,
        int maxPatchFiles,
        int maxPayloadBytes,
        HashSet<string> baselineVulns,
        AiFixPhaseResult phase,
        AiFixRunReport report,
        CancellationToken ct)
    {
        var currentReq = initialRequest;

        for (var attempt = 1; ; attempt++)
        {
            progress($"Requesting AI security proposal (attempt {attempt}) via {routing.DisplayDestination}...");
            var proposal = await client.ProposeAsync(currentReq, ct).ConfigureAwait(false);
            RecordProposalUsage(phase, report, proposal);
            phase.Attempts++;

            if (proposal.Findings.Length > 0)
            {
                phase.LocalFindings.AddRange(proposal.Findings);
            }

            if (proposal.Patches.Length == 0)
            {
                if (attempt == 1 && initialRequest.Mode == "LocalSecurityScan" && proposal.Findings.Length == 0)
                {
                    return true;
                }

                phase.ManualSecurityReviewRequired = true;
                phase.Reason = "Security repair unresolved: the provider returned no patch.";
                return false;
            }

            if (!AiFixPatchGuard.TryValidatePatches(
                repoRoot,
                proposal.Patches,
                excerpts,
                aiTouchedFiles,
                getChangedLines(),
                maxPatchFiles,
                AiFixRouting.MaxChangedLinesPerPhase,
                out var edits,
                out var patchErr))
            {
                phase.Reason = $"AI patch rejected: {patchErr}";
                return false;
            }

            var diffItems = edits.Select(e => new AiFixDiffItem(
                e.RelativePath,
                "ai-source",
                UnifiedDiff.Create(e.RelativePath, e.OriginalText, e.UpdatedText),
                e.Rationales)).ToList();

            if (!verify)
            {
                phase.PreviewDiffs.AddRange(diffItems);
                phase.ManualSecurityReviewRequired = true;
                return true;
            }

            var approved = await confirmAsync(new AiFixApprovalRequest(
                "security",
                attempt,
                routing.DisplayDestination,
                report.Model,
                report.RemainingUserMonthlyTokens,
                diffItems,
                LocalExecWarning), ct).ConfigureAwait(false);

            if (!approved)
            {
                phase.Reason = "AI patch approval declined or interactive confirmation unavailable.";
                return false;
            }

            var writes = edits.Select(e => (e.RelativePath, e.FullPath, (byte[]?)e.OriginalBytes, e.UpdatedBytes)).ToList();
            if (!snapshot.TryWriteEdits(writes, out var conflict))
            {
                phase.Reason = conflict;
                return false;
            }

            foreach (var e in edits)
            {
                aiTouchedFiles.Add(e.RelativePath);
                addChangedLines(e.ChangedLines);
                phase.PreviewDiffs.Add(new AiFixDiffItem(e.RelativePath, "ai-source", UnifiedDiff.Create(e.RelativePath, e.OriginalText, e.UpdatedText), e.Rationales));
            }

            var buildSteps = DiscoverSourceBuildSteps(repoRoot, aiTouchedFiles, []);
            var testSteps = DiscoverTestSteps(repoRoot, aiTouchedFiles, options, phase);

            var (checksOk, failureText, _) = await RunBuildAndTestsAsync(
                repoRoot, buildSteps, testSteps, snapshot, runner, options.VerifyTimeout, progress, phase, ct).ConfigureAwait(false);

            if (checksOk)
            {
                progress("verify: re-scanning");
                var afterScan = await rescan(ct).ConfigureAwait(false);
                ValidateAiRescan(afterScan, null, baselineVulns);
                return true;
            }

            if (attempt > options.MaxRetries)
            {
                phase.Reason = $"Security verification failed after {attempt} attempt(s): {FirstLine(failureText)}";
                return false;
            }

            // Refresh excerpts from current edited files and attach scrubbed diagnostics for retry.
            excerpts = RefreshExcerptsFromDisk(repoRoot, excerpts);
            currentReq = currentReq with
            {
                Files = excerpts.ToArray(),
                Diagnostics = ExtractDiagnostics(failureText),
            };
        }
    }

    private static async Task<(bool Ok, string FailureOutput, string FailedWorkingDir)> RunBuildAndTestsAsync(
        string repoRoot,
        IReadOnlyList<VerifyStep> buildSteps,
        IReadOnlyList<VerifyStep> testSteps,
        AiFixPhaseSnapshot snapshot,
        IToolRunner runner,
        TimeSpan timeout,
        Action<string> progress,
        AiFixPhaseResult phase,
        CancellationToken ct)
    {
        foreach (var step in buildSteps.Concat(testSteps))
        {
            // Source and test builds can implicitly restore a project outside the upgrade plan.
            var outputs = step.Tool == "dotnet" && step.Args[0] == "build" && !step.Args.Contains("--no-restore")
                ? FixPlanner.RestoreOutputs(step.Args[1]).Select(rel => (rel, Path.GetFullPath(rel, repoRoot))).ToArray()
                : [];
            foreach (var (rel, full) in outputs) snapshot.CaptureIfAbsent(rel, full);

            ToolResult r;
            try
            {
                r = await RunStepAsync(repoRoot, step, runner, timeout, progress, phase, ct).ConfigureAwait(false);
            }
            finally
            {
                snapshot.RefreshGeneratedSnapshots(outputs);
            }
            if (!r.Success)
            {
                var cwd = step.WorkingDirectory is "" or "." ? repoRoot : Path.GetFullPath(Path.Combine(repoRoot, step.WorkingDirectory));
                return (false, r.Output.Length > 0 ? r.Output : FormatStepFailure(step, r, timeout), cwd);
            }
        }

        return (true, "", repoRoot);
    }

    private static async Task<ToolResult> RunStepAsync(
        string repoRoot,
        VerifyStep step,
        IToolRunner runner,
        TimeSpan timeout,
        Action<string> progress,
        AiFixPhaseResult phase,
        CancellationToken ct)
    {
        var cwd = step.WorkingDirectory is "" or "." ? repoRoot : Path.GetFullPath(Path.Combine(repoRoot, step.WorkingDirectory));
        progress($"verify: {step.Display}  (in {(step.WorkingDirectory is "" ? "." : step.WorkingDirectory)})");
        var r = await runner.RunAsync(step.Tool, step.Args, cwd, timeout, ct).ConfigureAwait(false);
        var status = r.Success ? "ok" : r.NotFound ? "not_found" : r.TimedOut ? "timed_out" : "failed";
        IReadOnlyList<string>? outputTail = null;
        if (!r.Success && !string.IsNullOrWhiteSpace(r.Output))
        {
            outputTail = StripAnsi(r.Output)
                .Replace("\r\n", "\n", StringComparison.Ordinal)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .TakeLast(20)
                .Select(l => ReviewFilter.Scrub(Restore.DotnetRestoreRunner.Sanitize(l.TrimEnd())))
                .Where(l => l.Length > 0)
                .ToArray();
            if (outputTail.Count == 0) outputTail = null;
        }

        phase.Checks.Add(new AiFixCheckResult(
            step.Display,
            step.WorkingDirectory is "" ? "." : step.WorkingDirectory,
            status,
            r.NotFound || r.TimedOut ? null : r.ExitCode,
            false,
            (long)r.Duration.TotalMilliseconds,
            outputTail));
        return r;
    }

    private static bool IsRestoreOrInstallStep(VerifyStep step)
    {
        if (step.Tool.Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return step.Args.Count > 0 && step.Args[0].Equals("restore", StringComparison.OrdinalIgnoreCase);
        }

        return step.Tool.Equals("npm", StringComparison.OrdinalIgnoreCase)
            || step.Tool.Equals("pnpm", StringComparison.OrdinalIgnoreCase)
            || step.Tool.Equals("yarn", StringComparison.OrdinalIgnoreCase);
    }

    private static List<VerifyStep> DiscoverSourceBuildSteps(
        string repoRoot, IEnumerable<string> paths, List<VerifyStep> plannedBuilds)
    {
        // FixPlanner already resolves central .props edits to their consuming projects.
        var steps = new List<VerifyStep>(plannedBuilds);
        var root = Path.GetFullPath(repoRoot);
        var seen = plannedBuilds.Select(s => Path.GetFullPath(s.Args[1], root)).ToHashSet(StringComparer.Ordinal);

        foreach (var rel in paths)
        {
            var ext = Path.GetExtension(rel).ToLowerInvariant();
            if (plannedBuilds.Count > 0 && ext is ".csproj" or ".props") continue;

            var dotnet = ext is ".cs" or ".csproj" or ".props" or ".cshtml" or ".razor";
            var dir = Path.GetDirectoryName(Path.GetFullPath(rel, root));
            while (true)
            {
                if (dir is null || !Directory.Exists(dir))
                    throw new AiFixException($"No supported build found for {rel}.");

                var projects = Directory.GetFiles(dir, dotnet ? "*.csproj" : "package.json");
                if (projects.Length > 0)
                {
                    foreach (var project in projects.Order(StringComparer.Ordinal))
                    {
                        if (!seen.Add(project)) continue;
                        if (dotnet)
                        {
                            steps.Add(new VerifyStep("dotnet", ["build", Path.GetRelativePath(root, project).Replace('\\', '/')], ""));
                        }
                        else
                        {
                            if (!HasNpmScript(project, "build"))
                                throw new AiFixException($"Missing build script for {rel}.");
                            var cwd = Path.GetRelativePath(root, dir).Replace('\\', '/');
                            steps.Add(new VerifyStep("npm", ["run", "build"], cwd == "." ? "" : cwd));
                        }
                    }
                    break;
                }

                if (Path.GetRelativePath(root, dir) == ".")
                    throw new AiFixException($"No supported build found for {rel}.");
                dir = Path.GetDirectoryName(dir);
            }
        }

        if (steps.Count == 0) throw new AiFixException("No supported build found for the affected projects.");
        return steps;
    }

    private static List<VerifyStep> DiscoverTestSteps(string repoRoot, IEnumerable<string> affectedRelPaths, AiFixOptions options, AiFixPhaseResult phase)
    {
        if (options.SkipTests)
        {
            if (!phase.Checks.Any(c => c.Skipped))
                phase.Checks.Add(new AiFixCheckResult("tests", ".", "skipped", null, true, 0));
            return [];
        }

        var steps = new List<VerifyStep>();
        var rootFull = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Detect .NET test projects under repoRoot (skipping bin/obj/node_modules/.git)
        var anyCs = affectedRelPaths.Any(p => p.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".props", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".razor", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".cshtml", StringComparison.OrdinalIgnoreCase));

        if (anyCs && Directory.Exists(rootFull))
        {
            foreach (var csproj in EnumerateFilesSafe(rootFull, "*.csproj"))
            {
                var content = SafeReadText(csproj);
                if (content is not null && (content.Contains("Microsoft.NET.Test.Sdk", StringComparison.OrdinalIgnoreCase)
                    || content.Contains("<IsTestProject>true</IsTestProject>", StringComparison.OrdinalIgnoreCase)))
                {
                    var relProj = Path.GetRelativePath(rootFull, csproj).Replace('\\', '/');
                    if (seen.Add("dotnet-test:" + relProj))
                    {
                        steps.Add(new VerifyStep("dotnet", ["build", relProj], ""));
                        steps.Add(new VerifyStep("dotnet", ["test", "--no-build", relProj], ""));
                    }
                }
            }
        }

        // Detect npm test scripts in nearest package.json for JS/TS/Vue edits
        var anyJs = affectedRelPaths.Any(p => Path.GetExtension(p).ToLowerInvariant() is ".js" or ".jsx" or ".ts" or ".tsx" or ".mjs" or ".cjs" or ".mts" or ".cts" or ".vue" or ".json");
        if (anyJs)
        {
            foreach (var rel in affectedRelPaths)
            {
                var full = Path.GetFullPath(Path.Combine(rootFull, rel.Replace('/', Path.DirectorySeparatorChar)));
                var dir = Path.GetDirectoryName(full);
                while (!string.IsNullOrEmpty(dir) && dir.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                {
                    var pkgJson = Path.Combine(dir, "package.json");
                    if (File.Exists(pkgJson))
                    {
                        if (HasNpmScript(pkgJson, "test", rejectPlaceholder: true))
                        {
                            var relDir = Path.GetRelativePath(rootFull, dir).Replace('\\', '/');
                            if (relDir == ".") relDir = "";
                            if (seen.Add("npm-test:" + relDir))
                            {
                                steps.Add(new VerifyStep("npm", ["test"], relDir));
                            }
                        }

                        break;
                    }

                    if (dir.Equals(rootFull, StringComparison.OrdinalIgnoreCase)) break;
                    dir = Path.GetDirectoryName(dir);
                }
            }
        }

        if (steps.Count == 0)
        {
            if (options.RequireTests)
                throw new AiFixException("--ai-run-tests was specified, but no test projects or package test scripts were detected.");
            if (!phase.Checks.Any(c => c.Skipped))
                phase.Checks.Add(new AiFixCheckResult("tests (none detected)", ".", "skipped", null, true, 0));
        }

        return steps;
    }

    private static bool HasNpmScript(string packageJsonPath, string scriptName, bool rejectPlaceholder = false)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(packageJsonPath));
            if (doc.RootElement.TryGetProperty("scripts", out var scripts)
                && scripts.ValueKind == JsonValueKind.Object
                && scripts.TryGetProperty(scriptName, out var script)
                && script.ValueKind == JsonValueKind.String)
            {
                var val = script.GetString()?.Trim();
                if (string.IsNullOrEmpty(val)) return false;
                if (rejectPlaceholder && val.Contains("no test specified", StringComparison.OrdinalIgnoreCase)) return false;
                return true;
            }
        }
        catch { }

        return false;
    }

    private static IEnumerable<string> EnumerateFilesSafe(string root, string pattern)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            string[] files;
            try { files = Directory.GetFiles(dir, pattern); } catch { continue; }
            foreach (var f in files) yield return f;

            string[] subDirs;
            try { subDirs = Directory.GetDirectories(dir); } catch { continue; }
            foreach (var sub in subDirs)
            {
                var name = Path.GetFileName(sub);
                if (name is ".git" or "bin" or "obj" or "node_modules" or "dist" or "coverage") continue;
                try
                {
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                }
                catch { continue; }

                stack.Push(sub);
            }
        }
    }

    private static string? SafeReadText(string path)
    {
        try { return File.ReadAllText(path); } catch { return null; }
    }

    private static string StripAnsi(string text) => AnsiEscapeRegex().Replace(text, "");

    private static string[] ExtractDiagnostics(string rawOutput)
    {
        var lines = StripAnsi(rawOutput)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => ReviewFilter.Scrub(l.TrimEnd()))
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .TakeLast(60)
            .ToArray();
        return lines.Length > 0 ? lines : ["Build or test step failed without output."];
    }

    internal static List<AiFixFileExcerptDto> ExtractExcerptsFromDiagnostics(
        string repoRoot,
        string failedCwd,
        string rawOutput,
        int maxFiles,
        int maxPayloadBytes)
    {
        var rootFull = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var refs = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        var cleanOutput = StripAnsi(rawOutput);

        foreach (Match m in DiagnosticLocationRegex().Matches(cleanOutput))
        {
            var rawPath = m.Groups[1].Value;
            var lineStr = m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
            var line = int.TryParse(lineStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) ? Math.Max(1, l) : 1;

            var resolved = ResolveDiagnosticPath(rootFull, failedCwd, rawPath);
            if (resolved is not null && AiFixPatchGuard.IsAllowedSourcePath(repoRoot, resolved, out _, out _))
            {
                if (!refs.TryGetValue(resolved, out var list))
                {
                    list = [];
                    refs[resolved] = list;
                }

                list.Add(line);
            }
        }

        var excerpts = new List<AiFixFileExcerptDto>();
        var bytesBudget = maxPayloadBytes * 3 / 4; // reserve room for diagnostics & upgrade deltas
        var used = 0;

        foreach (var (rel, lines) in refs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            if (excerpts.Count >= maxFiles) break;
            if (!AiFixPatchGuard.IsAllowedSourcePath(repoRoot, rel, out var fullPath, out _)) continue;
            var minLine = Math.Max(1, lines.Min() - 25);
            var maxLine = lines.Max() + 25;
            var excerpt = ReadExcerptAroundLines(fullPath, rel, minLine, maxLine);
            if (excerpt is null) continue;
            var size = Encoding.UTF8.GetByteCount(excerpt.Path) + Encoding.UTF8.GetByteCount(excerpt.Text);
            if (used + size > bytesBudget) continue;
            excerpts.Add(excerpt);
            used += size;
        }

        return excerpts;
    }

    private static string? ResolveDiagnosticPath(string rootFull, string failedCwd, string rawPath)
    {
        try
        {
            if (Path.IsPathFullyQualified(rawPath))
            {
                var full = Path.GetFullPath(rawPath);
                if (File.Exists(full) && full.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    return Path.GetRelativePath(rootFull, full).Replace('\\', '/');
                }
            }

            var relCandidate = rawPath.TrimStart('/', '\\');
            foreach (var baseDir in new[] { failedCwd, rootFull })
            {
                var candidate = Path.GetFullPath(Path.Combine(baseDir, relCandidate));
                if (File.Exists(candidate) && candidate.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    return Path.GetRelativePath(rootFull, candidate).Replace('\\', '/');
                }
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        return null;
    }

    private static AiFixFileExcerptDto? ReadExcerptAroundLines(string fullPath, string relativePath, int startLine, int endLine)
    {
        if (!File.Exists(fullPath)) return null;
        var allLines = File.ReadAllText(fullPath).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        if (allLines.Length == 0 || startLine > allLines.Length) return null;

        var from = Math.Max(1, startLine - 10);
        var to = Math.Min(allLines.Length, Math.Max(endLine, startLine) + 10);
        var slice = string.Join('\n', allLines[(from - 1)..to]);
        var scrubbed = ReviewFilter.Scrub(slice);
        return string.IsNullOrWhiteSpace(scrubbed) ? null : new AiFixFileExcerptDto(relativePath, from, scrubbed);
    }

    private static List<AiFixFileExcerptDto> RefreshExcerptsFromDisk(string repoRoot, List<AiFixFileExcerptDto> previous)
    {
        var refreshed = new List<AiFixFileExcerptDto>(previous.Count);
        foreach (var item in previous)
        {
            if (!AiFixPatchGuard.IsAllowedSourcePath(repoRoot, item.Path, out var fullPath, out _)) continue;
            var lineCount = Math.Max(1, item.Text.Split('\n').Length);
            var fresh = ReadExcerptAroundLines(fullPath, item.Path, item.StartLine, item.StartLine + lineCount);
            if (fresh is not null) refreshed.Add(fresh);
        }

        return refreshed;
    }

    private static void ValidateAiRescan(ScanOutcome outcome, FixPlan? plan, HashSet<string> baseline)
    {
        var result = new FixRunResult();
        FixExecutor.ValidateRescan(outcome, plan, result);
        if (result.Failure is not null) throw new AiFixException(result.Failure);

        var current = SnapshotVulnerabilityKeys(outcome);
        var introduced = current.Except(baseline, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (introduced.Count > 0)
        {
            throw new AiFixException($"Re-scan detected {introduced.Count} new dependency vulnerability finding(s): {string.Join(", ", introduced.Take(3))}");
        }

        // In all mode, security starts from the verified upgrade, not the pre-upgrade scan.
        if (plan is not null)
        {
            baseline.Clear();
            baseline.UnionWith(current);
        }
    }

    private static HashSet<string> SnapshotVulnerabilityKeys(ScanOutcome outcome)
    {
        var findings = outcome.AllActiveFindings.Count > 0 ? outcome.AllActiveFindings : outcome.Report.Findings;
        return findings
            .Select(f => $"{f.Package.Ecosystem.ToLowerInvariant()}:{f.Package.Name.ToLowerInvariant()}@{f.Package.ResolvedVersion}:{f.Advisory.Id}")
            .ToHashSet(StringComparer.Ordinal);
    }

    private static void RecordProposalUsage(AiFixPhaseResult phase, AiFixRunReport report, AiFixProposeResponseDto proposal)
    {
        if (!string.IsNullOrWhiteSpace(proposal.Model))
        {
            report.Model = proposal.Model;
        }

        if (proposal.RemainingUserMonthlyTokens.HasValue)
        {
            report.RemainingUserMonthlyTokens = proposal.RemainingUserMonthlyTokens.Value;
        }

        phase.InputTokens += proposal.Usage.InputTokens;
        phase.OutputTokens += proposal.Usage.OutputTokens;
        if (proposal.Usage.EstimatedCostUsd.HasValue)
        {
            phase.EstimatedCostUsd = (phase.EstimatedCostUsd ?? 0m) + proposal.Usage.EstimatedCostUsd.Value;
        }
    }

    private static string FormatStepFailure(VerifyStep step, ToolResult r, TimeSpan timeout) =>
        r.NotFound ? $"{step.Tool} not found on PATH"
        : r.TimedOut ? $"{step.Display} timed out after {Config.GoDuration.FormatGo(timeout)}"
        : $"{step.Display} exited with code {r.ExitCode}";

    private static string FirstLine(string text)
    {
        var line = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "failed";
        return line.Length > 160 ? line[..160] + "…" : line;
    }

    private static string ShortSha(string sha) => sha.Length > 10 ? sha[..10] : sha;
}
