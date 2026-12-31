using Tromba.Scanning;

namespace Tromba.Cli.Tui;

/// <summary>Event loop: poll keys and the background scan, redraw when something changed, always restore the terminal.</summary>
public static class TuiRunner
{
    public static async Task<int> RunAsync(TuiApp app, ITerminal terminal, CancellationToken ct, TimeSpan? tick = null)
    {
        var delay = tick ?? TimeSpan.FromMilliseconds(30);
        terminal.Enter();
        try
        {
            var (w, h) = (0, 0);
            void Redraw()
            {
                if (app.Dirty || terminal.Width != w || terminal.Height != h)
                {
                    (w, h) = (terminal.Width, terminal.Height);
                    terminal.Draw(app.Render(w, h));
                    app.Dirty = false;
                }
            }

            while (!app.Quit)
            {
                if (ct.IsCancellationRequested)
                {
                    app.CancelScan();
                    break;
                }

                // Draw pending key-driven state before polling the scan, so every state (e.g. "Scanning") reaches the
                // terminal at least once even when a fast scan completes in the same iteration; then draw the poll result.
                Redraw();
                app.Poll();
                Redraw();

                var handled = false;
                while (!app.Quit && terminal.KeyAvailable)
                {
                    app.HandleKey(terminal.ReadKey());
                    handled = true;
                }

                if (!handled)
                {
                    await Task.Delay(delay, CancellationToken.None).ConfigureAwait(false);
                }
            }

            app.CancelScan();
            if (app.PendingAiFix is { } pendingAi)
            {
                try
                {
                    await pendingAi.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                }
                catch
                {
                    // Cancellation/rollback wait best effort before restoring terminal.
                }
            }
        }
        finally
        {
            terminal.Exit();
        }

        return app.ExitCode;
    }

    /// <summary>Build the app from CLI arguments (pre-populated from flags, environment and repository config).</summary>
    public static TuiApp CreateApp(IReadOnlyList<string> args, ScanDependencies deps, bool color, bool autoRun)
    {
        var (form, error, warnings) = ConfigForm.Create(args, deps.GetEnvironmentVariable);
        var app = new TuiApp(
            form,
            (o, progress, token) => Task.Run(() => ScanPipeline.ExecuteAsync(o, deps, _ => { }, token, progress), token),
            deps.Clock,
            color,
            error,
            warnings,
            deps);
        if (autoRun && error is null)
        {
            app.StartScan();
        }

        return app;
    }
}
