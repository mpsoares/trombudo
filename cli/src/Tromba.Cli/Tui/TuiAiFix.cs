using System.Globalization;
using System.Text;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public enum AiFixUiStage
{
    None,
    Preflighting,
    ConfirmStart,
    Running,
    ConfirmDiff,
    Summary,
}

public sealed partial class TuiApp
{
    private readonly object _aiFixSync = new();
    private readonly List<string> _aiFixProgress = [];

    private Task<AiFixBudgetDto?>? _aiFixPreflightTask;
    private Task<AiFixRunReport>? _aiFixTask;
    private CancellationTokenSource? _aiFixCts;
    private TaskCompletionSource<bool>? _aiFixApprovalTcs;

    private bool _aiFixVerify;
    private FixOptions? _aiFixFixOptions;
    private AiFixOptions? _aiFixOptions;
    private ResolvedAiFixRouting? _aiFixRouting;
    private AiFixBudgetDto? _aiFixPreflightBudget;
    private string? _aiFixFatalError;
    private bool _aiFixCancelRequested;
    private int _aiFixScroll;

    public AiFixUiStage AiFixStage { get; private set; }
    public AiFixRunReport? AiFixReport { get; private set; }
    public AiFixApprovalRequest? AiFixPendingApproval { get; private set; }
    public Task? PendingAiFix => _aiFixTask ?? (Task?)_aiFixPreflightTask;

    private void StartAiFix(bool verify)
    {
        if (PendingScan is not null || PendingAiFix is not null || Outcome is null || LastOptions is null)
        {
            return;
        }

        FixOptions fixOpts;
        AiFixOptions aiOpts;
        ResolvedAiFixRouting routing;
        try
        {
            (fixOpts, aiOpts, routing) = BuildAiFixConfig();
        }
        catch (AiFixUsageException ex)
        {
            Screen = TuiScreen.Results;
            SetToast(ex.Message, error: true);
            return;
        }

        _aiFixVerify = verify;
        _aiFixFixOptions = fixOpts;
        _aiFixOptions = aiOpts;
        _aiFixRouting = routing;
        _aiFixPreflightBudget = null;
        _aiFixFatalError = null;
        _aiFixCancelRequested = false;
        _aiFixScroll = 0;
        AiFixReport = null;
        AiFixPendingApproval = null;
        _aiFixApprovalTcs = null;
        lock (_aiFixSync) _aiFixProgress.Clear();

        ShowHelp = false;
        Toast = null;
        Screen = TuiScreen.AiFix;
        Dirty = true;

        if (routing.Provider == AiFixProviderKind.Portal)
        {
            AiFixStage = AiFixUiStage.Preflighting;
            _aiFixCts = new CancellationTokenSource();
            _scanStarted = _clock();
            _lastSpin = _scanStarted;
            var ct = _aiFixCts.Token;
            _aiFixPreflightTask = Task.Run(async () =>
            {
                using var client = AiFixClientFactory.Create(routing, _deps.HttpHandler, aiOpts.RequestTimeoutSeconds);
                return await client.GetBudgetAsync(ct).ConfigureAwait(false);
            }, ct);
        }
        else
        {
            AiFixStage = AiFixUiStage.ConfirmStart;
        }
    }

    private (FixOptions FixOptions, AiFixOptions AiOptions, ResolvedAiFixRouting Routing) BuildAiFixConfig()
    {
        var providerRaw = Form["ai-provider"].Trim().ToLowerInvariant();
        if (providerRaw is "" or "off")
        {
            throw new AiFixUsageException("AI provider is off. Press F3 and set AI provider to portal or direct.");
        }

        var provider = providerRaw switch
        {
            "portal" => AiFixProviderKind.Portal,
            "direct" => AiFixProviderKind.Direct,
            _ => throw new AiFixUsageException($"Unsupported AI provider '{providerRaw}'."),
        };

        var scope = Form["ai-scope"].Trim().ToLowerInvariant() switch
        {
            "upgrades" or "" => AiFixScope.Upgrades,
            "security" => AiFixScope.Security,
            "all" => AiFixScope.All,
            var other => throw new AiFixUsageException($"Unsupported AI scope '{other}'."),
        };

        var maxUpgrade = Form["ai-max-upgrade"].Trim().ToLowerInvariant();
        if (maxUpgrade is not ("patch" or "minor" or "major"))
        {
            maxUpgrade = "minor";
        }

        var secSource = Form["ai-security-source"].Trim().ToLowerInvariant() switch
        {
            "auto" or "" => AiFixSecuritySource.Auto,
            "portal" => AiFixSecuritySource.Portal,
            "local-diff" => AiFixSecuritySource.LocalDiff,
            var other => throw new AiFixUsageException($"Unsupported AI security source '{other}'."),
        };

        var retriesRaw = Form["ai-max-retries"].Trim();
        if (!int.TryParse(retriesRaw.Length == 0 ? "2" : retriesRaw, NumberStyles.None, CultureInfo.InvariantCulture, out var retries) || retries < 0 || retries > 3)
        {
            throw new AiFixUsageException("AI max retries must be an integer between 0 and 3.");
        }

        var testMode = Form["ai-tests"].Trim().ToLowerInvariant();
        var aiOpts = new AiFixOptions
        {
            Enabled = true,
            Scope = scope,
            ExplicitProvider = provider,
            SecuritySource = secSource,
            PortalUrl = NonEmpty(Form["ai-portal-url"]),
            PortalProject = NonEmpty(Form["ai-portal-project"]),
            TargetBranch = NonEmpty(Form["ai-target-branch"]),
            AiEndpoint = NonEmpty(Form["ai-endpoint"]),
            AiModel = NonEmpty(Form["ai-model"]),
            MaxRetries = retries,
            RequireTests = testMode == "require",
            SkipTests = testMode == "skip",
        };

        var findingsRaw = Form["ai-findings"].Trim();
        if (findingsRaw.Length > 0)
        {
            foreach (var part in findingsRaw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (!Guid.TryParse(part, out var id) || id == Guid.Empty)
                {
                    throw new AiFixUsageException($"Invalid AI finding UUID '{part}'.");
                }

                aiOpts.FindingIds.Add(id);
            }
        }

        var routing = AiFixRouting.Resolve(aiOpts, _deps.GetEnvironmentVariable);
        var fixOpts = new FixOptions { MaxUpgrade = maxUpgrade, Transitive = true };
        return (fixOpts, aiOpts, routing);
    }

    private static string? NonEmpty(string? value)
    {
        var t = value?.Trim();
        return string.IsNullOrEmpty(t) ? null : t;
    }

    private void BeginAiFixExecution()
    {
        if (_aiFixOptions is null || _aiFixRouting is null || _aiFixFixOptions is null || Outcome is null || LastOptions is null)
        {
            Screen = TuiScreen.Results;
            return;
        }

        var repoRoot = Path.GetFullPath(
            Directory.Exists(LastOptions.Target)
                ? LastOptions.Target
                : Path.GetDirectoryName(Path.GetFullPath(LastOptions.Target)) ?? ".");

        var aiOpts = _aiFixOptions;
        var fixOpts = _aiFixFixOptions;
        var routing = _aiFixRouting;
        var verify = _aiFixVerify;
        var baseline = Outcome;
        var scanOpts = LastOptions;

        FixPlan? plan = null;
        if (aiOpts.Scope is AiFixScope.Upgrades or AiFixScope.All)
        {
            try
            {
                plan = FixPlanner.Build(baseline.FullReport(), baseline.Occurrences, fixOpts, _active);
            }
            catch (Exception ex) when (ex is FixFileException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                _aiFixFatalError = ex.Message;
                AiFixStage = AiFixUiStage.Summary;
                _aiFixScroll = 0;
                Dirty = true;
                return;
            }
        }

        _aiFixCancelRequested = false;
        _aiFixFatalError = null;
        _aiFixScroll = 0;
        AiFixPendingApproval = null;
        _aiFixApprovalTcs = null;
        lock (_aiFixSync) _aiFixProgress.Clear();

        _aiFixCts?.Dispose();
        _aiFixCts = new CancellationTokenSource();
        var ct = _aiFixCts.Token;
        _scanStarted = _clock();
        _lastSpin = _scanStarted;
        AiFixStage = AiFixUiStage.Running;
        Dirty = true;

        _aiFixTask = Task.Run(async () =>
        {
            IToolRunner runner = verify ? _deps.ToolRunnerFactory?.Invoke() ?? new ProcessToolRunner() : new ProcessToolRunner();
            using var client = AiFixClientFactory.Create(routing, _deps.HttpHandler, aiOpts.RequestTimeoutSeconds);

            Task<bool> ConfirmDiffAsync(AiFixApprovalRequest request, CancellationToken token)
            {
                var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var reg = token.Register(() => tcs.TrySetResult(false));
                lock (_aiFixSync)
                {
                    AiFixPendingApproval = request;
                    _aiFixApprovalTcs = tcs;
                    _aiFixScroll = 0;
                    AiFixStage = AiFixUiStage.ConfirmDiff;
                    Dirty = true;
                }

                return AwaitAndDisposeAsync(tcs.Task, reg);
            }

            static async Task<bool> AwaitAndDisposeAsync(Task<bool> task, CancellationTokenRegistration reg)
            {
                try
                {
                    return await task.ConfigureAwait(false);
                }
                finally
                {
                    await reg.DisposeAsync().ConfigureAwait(false);
                }
            }

            return await AiFixOrchestrator.RunAsync(
                repoRoot,
                plan,
                baseline,
                aiOpts,
                routing,
                verify,
                client,
                runner,
                c => ScanPipeline.ExecuteAsync(scanOpts, _deps, _ => { }, c),
                ConfirmDiffAsync,
                msg =>
                {
                    lock (_aiFixSync)
                    {
                        _aiFixProgress.Add(TerminalText.Sanitize(msg));
                        if (_aiFixProgress.Count > 50) _aiFixProgress.RemoveAt(0);
                    }
                    Dirty = true;
                },
                ct).ConfigureAwait(false);
        }, ct);
    }

    public void CancelAiFix()
    {
        TaskCompletionSource<bool>? pendingApproval;
        lock (_aiFixSync)
        {
            pendingApproval = _aiFixApprovalTcs;
            _aiFixApprovalTcs = null;
            AiFixPendingApproval = null;
        }

        pendingApproval?.TrySetResult(false);

        if (_aiFixCts is not null && !_aiFixCts.IsCancellationRequested)
        {
            _aiFixCancelRequested = true;
            _aiFixCts.Cancel();
            Dirty = true;
        }
    }

    private void ResolveAiFixApproval(bool approved)
    {
        TaskCompletionSource<bool>? tcs;
        lock (_aiFixSync)
        {
            tcs = _aiFixApprovalTcs;
            _aiFixApprovalTcs = null;
            AiFixPendingApproval = null;
            if (AiFixStage == AiFixUiStage.ConfirmDiff)
            {
                AiFixStage = AiFixUiStage.Running;
                _aiFixScroll = 0;
            }
        }

        tcs?.TrySetResult(approved);
        Dirty = true;
    }

    private void CompleteAiFixPreflight(Task<AiFixBudgetDto?> task)
    {
        _aiFixCts?.Dispose();
        _aiFixCts = null;
        Dirty = true;

        if (task.IsCanceled || (task.IsFaulted && task.Exception!.InnerExceptions.All(e => e is OperationCanceledException)))
        {
            AiFixStage = AiFixUiStage.None;
            Screen = TuiScreen.Results;
            SetToast("AI fix cancelled", error: false);
            return;
        }

        if (task.IsFaulted)
        {
            _aiFixFatalError = TerminalText.Sanitize(task.Exception!.GetBaseException().Message);
            AiFixStage = AiFixUiStage.Summary;
            _aiFixScroll = 0;
            return;
        }

        var budget = task.Result;
        _aiFixPreflightBudget = budget;
        if (budget is null)
        {
            _aiFixFatalError = "Portal returned an empty budget response.";
            AiFixStage = AiFixUiStage.Summary;
            _aiFixScroll = 0;
            return;
        }

        if (!budget.Configured)
        {
            _aiFixFatalError = "Portal has no AI provider configured.";
            AiFixStage = AiFixUiStage.Summary;
            _aiFixScroll = 0;
            return;
        }

        if (!budget.HasBudget)
        {
            _aiFixFatalError = budget.GlobalMonthlyTokenLimit <= 0
                ? "Portal global AI Fix pool is paused (0 tokens). Ask an Admin or switch AI provider to direct."
                : budget.UserMonthlyTokenLimit <= 0
                    ? "No Portal AI Fix budget is assigned to your account. Ask an Admin or switch AI provider to direct."
                    : "Your Portal AI Fix monthly or daily quota is exhausted.";
            AiFixStage = AiFixUiStage.Summary;
            _aiFixScroll = 0;
            return;
        }

        AiFixStage = AiFixUiStage.ConfirmStart;
        _aiFixScroll = 0;
    }

    private void CompleteAiFixRun(Task<AiFixRunReport> task)
    {
        _aiFixCts?.Dispose();
        _aiFixCts = null;
        lock (_aiFixSync)
        {
            AiFixPendingApproval = null;
            _aiFixApprovalTcs = null;
        }

        Dirty = true;
        _aiFixScroll = 0;

        if (task.IsCanceled || (task.IsFaulted && task.Exception!.InnerExceptions.All(e => e is OperationCanceledException)))
        {
            _aiFixFatalError = _aiFixVerify
                ? "AI fix cancelled; active phase changes were rolled back."
                : "AI fix preview cancelled.";
            AiFixStage = AiFixUiStage.Summary;
            return;
        }

        if (task.IsFaulted)
        {
            _aiFixFatalError = TerminalText.Sanitize(task.Exception!.GetBaseException().Message);
            AiFixStage = AiFixUiStage.Summary;
            return;
        }

        AiFixReport = task.Result;
        AiFixStage = AiFixUiStage.Summary;
    }

    private void AiFixKey(ConsoleKeyInfo k)
    {
        switch (AiFixStage)
        {
            case AiFixUiStage.Preflighting:
            case AiFixUiStage.Running:
                if (k.Key == ConsoleKey.Escape)
                {
                    CancelAiFix();
                }
                return;

            case AiFixUiStage.ConfirmStart:
                if (k.Key == ConsoleKey.Enter || k.KeyChar is 'y' or 'Y')
                {
                    BeginAiFixExecution();
                }
                else if (k.Key == ConsoleKey.Escape || k.KeyChar is 'n' or 'N' or 'q')
                {
                    AiFixStage = AiFixUiStage.None;
                    Screen = TuiScreen.Results;
                    SetToast("AI fix cancelled", error: false);
                }
                return;

            case AiFixUiStage.ConfirmDiff:
                switch (k.Key)
                {
                    case ConsoleKey.UpArrow: _aiFixScroll = Math.Max(0, _aiFixScroll - 1); return;
                    case ConsoleKey.DownArrow: _aiFixScroll++; return;
                    case ConsoleKey.PageUp: _aiFixScroll = Math.Max(0, _aiFixScroll - _viewportRows); return;
                    case ConsoleKey.PageDown: _aiFixScroll += _viewportRows; return;
                    case ConsoleKey.Home: _aiFixScroll = 0; return;
                    case ConsoleKey.End: _aiFixScroll = int.MaxValue; return;
                    case ConsoleKey.Enter:
                        ResolveAiFixApproval(true);
                        return;
                    case ConsoleKey.Escape:
                        ResolveAiFixApproval(false);
                        return;
                }

                if (k.KeyChar is 'y' or 'Y') ResolveAiFixApproval(true);
                else if (k.KeyChar is 'n' or 'N') ResolveAiFixApproval(false);
                return;

            case AiFixUiStage.Summary:
                switch (k.Key)
                {
                    case ConsoleKey.UpArrow: _aiFixScroll = Math.Max(0, _aiFixScroll - 1); return;
                    case ConsoleKey.DownArrow: _aiFixScroll++; return;
                    case ConsoleKey.PageUp: _aiFixScroll = Math.Max(0, _aiFixScroll - _viewportRows); return;
                    case ConsoleKey.PageDown: _aiFixScroll += _viewportRows; return;
                    case ConsoleKey.Home: _aiFixScroll = 0; return;
                    case ConsoleKey.End: _aiFixScroll = int.MaxValue; return;
                    case ConsoleKey.Escape or ConsoleKey.Backspace or ConsoleKey.LeftArrow:
                        ExitAiFixSummary();
                        return;
                }

                if (k.KeyChar is 'q' or 'Q') ExitAiFixSummary();
                return;
        }
    }

    private void ExitAiFixSummary()
    {
        var report = AiFixReport;
        AiFixStage = AiFixUiStage.None;
        Screen = TuiScreen.Results;
        if (report is not null)
        {
            var changed = report.Phases.Sum(p => p.ChangedPaths.Count);
            if (_aiFixVerify && report.Succeeded && changed > 0)
            {
                SetToast($"AI fix verified: {changed} file(s) updated", error: false);
            }
            else if (!report.Succeeded && report.Error is not null)
            {
                SetToast(report.Error, error: true);
            }
        }
        else if (_aiFixFatalError is not null)
        {
            SetToast(_aiFixFatalError, error: true);
        }
    }

    private string AiFixScreenTitle() => AiFixStage switch
    {
        AiFixUiStage.Preflighting => "AI Fix · Checking Portal budget",
        AiFixUiStage.ConfirmStart => _aiFixVerify ? "AI Fix + Verify · Confirm" : "AI Fix Preview · Confirm",
        AiFixUiStage.Running => _aiFixVerify ? "AI Fix + Verify · Running" : "AI Fix Preview · Running",
        AiFixUiStage.ConfirmDiff => "AI Fix · Review & Approve Diff",
        _ => _aiFixVerify ? "AI Fix + Verify · Summary" : "AI Fix Preview · Summary",
    };

    private string AiFixKeyHints() => AiFixStage switch
    {
        AiFixUiStage.Preflighting or AiFixUiStage.Running => " Esc Cancel (rolls back active changes)   Ctrl+C Cancel",
        AiFixUiStage.ConfirmStart => " y/Enter Continue   n/Esc Cancel",
        AiFixUiStage.ConfirmDiff => " y/Enter Approve & apply   n/Esc Decline & rollback   ↑↓/PgUp/PgDn Scroll",
        _ => " ↑↓/PgUp/PgDn Scroll   Esc/q Back to results",
    };

    private void RenderAiFix(List<string> body, int width, int bodyHeight)
    {
        switch (AiFixStage)
        {
            case AiFixUiStage.Preflighting:
                body.Add("");
                body.Add($"  {_theme.Accent(Spinner[SpinnerFrame % Spinner.Length])} Checking Portal AI Fix budget at {S(_aiFixRouting?.DisplayDestination)}");
                body.Add("");
                body.Add($"  Elapsed: {(int)ScanElapsed.TotalSeconds}s");
                if (_aiFixCancelRequested) body.Add(_theme.Warn("  Cancelling…"));
                return;

            case AiFixUiStage.ConfirmStart:
                RenderAiFixConfirmStart(body, width);
                return;

            case AiFixUiStage.Running:
                RenderAiFixRunning(body, width, bodyHeight);
                return;

            case AiFixUiStage.ConfirmDiff:
                RenderAiFixScrollable(body, AiFixConfirmDiffLines(width), width, bodyHeight);
                return;

            default:
                RenderAiFixScrollable(body, AiFixSummaryLines(width), width, bodyHeight);
                return;
        }
    }

    private void RenderAiFixConfirmStart(List<string> body, int width)
    {
        var raw = new List<string>
        {
            _theme.Bold(_aiFixVerify
                ? "AI fix + verify (apply with rollback)"
                : "AI fix preview (read-only · no files written, no commands run)"),
            "",
            $"  Destination:  {S(_aiFixRouting?.DisplayDestination)}",
            $"  Scope:        {S(Form["ai-scope"])}   Max upgrade: {S(Form["ai-max-upgrade"])}   Security source: {S(Form["ai-security-source"])}",
            $"  Tests:        {S(Form["ai-tests"])}   Max retries: {S(Form["ai-max-retries"])}",
        };

        if (_aiFixPreflightBudget is { } b)
        {
            var daily = b.UserDailyRequestLimit is { } dl ? $"{b.UserDailyRequestsUsed}/{dl}" : $"{b.UserDailyRequestsUsed}/unlimited";
            raw.Add($"  Model:        {S(b.Model ?? "default")}");
            raw.Add(_theme.Ok(string.Create(CultureInfo.InvariantCulture, $"  Portal budget: {b.UserMonthlyTokensRemaining:N0} / {b.UserMonthlyTokenLimit:N0} monthly tokens remaining  ·  Daily requests: {daily}  ·  Global pool remaining: {b.GlobalMonthlyTokensRemaining:N0}")));
        }
        else if (_aiFixRouting?.Model is { } m)
        {
            raw.Add($"  Model:        {S(m)}");
        }

        raw.Add("");
        raw.Add(_theme.Warn("  Potential token cost & data handling:"));
        raw.Add("  Scrubbed source excerpts will be sent to the destination above, which may consume AI tokens.");
        raw.Add("  External AI providers apply their own data retention policies.");
        if (_aiFixVerify)
        {
            raw.Add("  You will inspect and explicitly approve every AI source diff before files are written or build/test commands run.");
            raw.Add("  Press Esc or Ctrl+C at any time to cancel and roll back active phase changes.");
        }
        else
        {
            raw.Add("  Preview mode is strictly read-only: nothing is written to disk and no build/test tools are executed.");
        }

        raw.Add("");
        raw.Add(_theme.Accent("  Proceed? [y/Enter] Continue   [n/Esc] Cancel"));

        body.AddRange(Wrapped(raw, Math.Max(20, width - 1)));
    }

    private void RenderAiFixRunning(List<string> body, int width, int bodyHeight)
    {
        body.Add("");
        body.Add($"  {_theme.Accent(Spinner[SpinnerFrame % Spinner.Length])} {(_aiFixVerify ? "Running AI fix + verify" : "Running AI fix preview")} · {S(_aiFixRouting?.DisplayDestination)}");
        body.Add($"  Elapsed: {(int)ScanElapsed.TotalSeconds}s");
        if (_aiFixCancelRequested)
        {
            body.Add(_theme.Warn("  Cancelling and rolling back active changes…"));
        }

        body.Add("");
        List<string> progressCopy;
        lock (_aiFixSync) progressCopy = [.. _aiFixProgress];

        var avail = Math.Max(1, bodyHeight - body.Count);
        foreach (var line in progressCopy.TakeLast(avail))
        {
            body.Add("  " + S(line));
        }
    }

    private void RenderAiFixScrollable(List<string> body, List<string> lines, int width, int bodyHeight)
    {
        _viewportRows = Math.Max(1, bodyHeight - 1);
        _aiFixScroll = Math.Clamp(_aiFixScroll, 0, Math.Max(0, lines.Count - _viewportRows));
        body.AddRange(lines.Skip(_aiFixScroll).Take(_viewportRows));
        if (lines.Count > _viewportRows)
        {
            body.Add(_theme.Dim($" lines {_aiFixScroll + 1}-{Math.Min(lines.Count, _aiFixScroll + _viewportRows)} of {lines.Count}"));
        }
    }

    private List<string> AiFixConfirmDiffLines(int width)
    {
        var req = AiFixPendingApproval;
        if (req is null) return ["Waiting for proposal…"];

        var raw = new List<string>
        {
            _theme.Bold($"AI source patch approval required ({S(req.Phase)} · attempt {req.Attempt})"),
            $"  Destination: {S(req.Destination)}" + (req.Model is not null ? $" · Model: {S(req.Model)}" : ""),
        };

        if (req.RemainingUserMonthlyTokens is { } rem)
        {
            raw.Add(string.Create(CultureInfo.InvariantCulture, $"  Remaining Portal monthly tokens: {rem:N0}"));
        }

        raw.Add(_theme.Warn("  " + S(req.Warning)));
        raw.Add(_theme.Accent("  Press [y/Enter] to approve and apply, or [n/Esc] to decline and roll back."));
        raw.Add("");

        AppendSanitizedDiffs(raw, req.Diffs);
        return Wrapped(raw, Math.Max(20, width - 1));
    }

    private List<string> AiFixSummaryLines(int width)
    {
        var raw = new List<string>();
        if (_aiFixFatalError is not null && AiFixReport is null)
        {
            raw.Add(_theme.Error("AI Fix failed"));
            raw.Add("  " + S(_aiFixFatalError));
            return Wrapped(raw, Math.Max(20, width - 1));
        }

        var report = AiFixReport;
        if (report is null)
        {
            raw.Add("No AI fix result available.");
            return raw;
        }

        var banner = report.Succeeded
            ? (_aiFixVerify ? _theme.Ok("AI Fix + Verify complete") : _theme.Ok("AI Fix Preview complete (read-only)"))
            : _theme.Error("AI Fix failed");
        raw.Add(banner);
        raw.Add($"  Provider: {S(report.Provider)}  ·  Destination: {S(report.Destination)}");
        raw.Add($"  Scope: {S(report.Scope)}"
            + (report.Model is not null ? $"  ·  Model: {S(report.Model)}" : "")
            + (report.SecuritySource is not null ? $"  ·  Security source: {S(report.SecuritySource)}" : ""));
        if (report.RemainingUserMonthlyTokens is { } rem)
        {
            raw.Add(string.Create(CultureInfo.InvariantCulture, $"  Remaining Portal monthly tokens: {rem:N0}"));
        }

        if (report.Error is not null)
        {
            raw.Add(_theme.Error("  Error: " + S(report.Error)));
        }

        foreach (var note in report.Notes)
        {
            raw.Add(_theme.Warn("  Note: " + S(note)));
        }

        foreach (var phase in report.Phases)
        {
            raw.Add("");
            var status = phase.Verified ? _theme.Ok("verified")
                : phase.Succeeded ? _theme.Ok(_aiFixVerify ? "ok" : "preview")
                : phase.RolledBack ? _theme.Warn("failed · rolled back")
                : _theme.Error("failed");
            raw.Add(_theme.Bold($"Phase: {S(phase.Name)}  [{status}]"));
            if (phase.Reason is not null) raw.Add("  " + S(phase.Reason));
            if (phase.Attempts > 0 || phase.InputTokens > 0 || phase.OutputTokens > 0)
            {
                var cost = phase.EstimatedCostUsd is { } c ? $" · est. ${c.ToString("0.######", CultureInfo.InvariantCulture)}" : "";
                raw.Add(string.Create(CultureInfo.InvariantCulture, $"  AI usage: {phase.Attempts} attempt(s) · {phase.InputTokens:N0} in / {phase.OutputTokens:N0} out tokens{cost}"));
            }

            if (phase.Checks.Count > 0)
            {
                raw.Add(_theme.Accent("  Verification checks:"));
                foreach (var chk in phase.Checks)
                {
                    var label = chk.Skipped ? "skipped" : $"{chk.Status} (exit {chk.ExitCode}, {chk.DurationMs}ms)";
                    raw.Add($"    - {S(chk.Command)} [{S(label)}]");
                }
            }

            if (phase.ChangedPaths.Count > 0)
            {
                raw.Add(_theme.Ok("  Updated files: " + string.Join(", ", phase.ChangedPaths.Select(S))));
            }

            if (phase.RolledBack)
            {
                raw.Add(phase.IncompleteRollbackPaths.Count == 0
                    ? _theme.Warn("  Rollback: all modified files restored byte-for-byte.")
                    : _theme.Error("  INCOMPLETE ROLLBACK (external edits preserved): " + string.Join(", ", phase.IncompleteRollbackPaths.Select(S))));
            }

            if (phase.ManualSecurityReviewRequired)
            {
                raw.Add(_theme.Warn("  Manual security review required — findings are never closed automatically."));
            }

            foreach (var note in phase.ManualReviewNotes)
            {
                raw.Add("  - " + S(note));
            }

            if (phase.LocalFindings.Count > 0)
            {
                raw.Add(_theme.Accent($"  Local diff findings ({phase.LocalFindings.Count}):"));
                foreach (var lf in phase.LocalFindings)
                {
                    var cwe = lf.CweId is not null ? $" [{S(lf.CweId)}]" : "";
                    raw.Add($"    - [{S(lf.Severity.ToUpperInvariant())}]{cwe} {S(lf.Path)}:{lf.StartLine}-{lf.EndLine} {S(lf.Title)}");
                }
            }

            if (phase.PreviewDiffs.Count > 0)
            {
                raw.Add("");
                AppendSanitizedDiffs(raw, phase.PreviewDiffs);
            }
        }

        return Wrapped(raw, Math.Max(20, width - 1));
    }

    private void AppendSanitizedDiffs(List<string> raw, IReadOnlyList<AiFixDiffItem> diffs)
    {
        foreach (var item in diffs)
        {
            raw.Add(_theme.Bold($"[{S(item.Kind)}] {S(item.Path)}"));
            foreach (var rationale in item.Rationales)
            {
                raw.Add(_theme.Dim("  " + S(rationale)));
            }

            foreach (var line in item.Diff.Split('\n'))
            {
                if (line.Length == 0) continue;
                var safe = TerminalText.SanitizeCodeLine(line);
                raw.Add(line[0] switch
                {
                    '+' => _theme.Ok(safe),
                    '-' => _theme.Error(safe),
                    '@' => _theme.Accent(safe),
                    _ => _theme.Dim(safe),
                });
            }

            raw.Add("");
        }
    }
}
