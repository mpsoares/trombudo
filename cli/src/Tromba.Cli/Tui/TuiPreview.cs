using Tromba.Fix;
using Tromba.Render;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    // Build the diff once. Resizing and scrolling only reflow sanitized display rows.
    private sealed record FixPreview(List<(string Text, bool Code)> Rows, List<VerifyStep> Steps)
    {
        public bool Expanded { get; set; }
        public bool RevealSteps { get; set; }
        public int PreviousScroll { get; set; }
    }

    private FixPreview BuildPreview(string name, string installed, int count, FixOptions options, FixPlan plan, bool complete)
    {
        var preview = new FixPreview([], plan.Steps);
        void Line(string text) => preview.Rows.Add((text, false));

        var files = plan.Files.Where(f => f.Changed).ToList();
        var targets = plan.Targets.Select(t => t.TargetVersion).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
        Line(_theme.Bold("Fix preview") + "  " + _theme.Accent("Read only") + "  No commands run");
        if (!complete) Line(_theme.Warn("Incomplete assessment - additional advisories may affect this proposal."));
        Line(_theme.Bold(S(name)) + "  " + S(installed) +
            (targets.Count == 1 && files.Count > 0 ? " -> " + _theme.Accent(S(targets[0])) : ""));
        Line(_theme.Dim($"{count} active {(count == 1 ? "advisory" : "advisories")}  |  {files.Count} {(files.Count == 1 ? "file" : "files")}  |  maximum upgrade {options.MaxUpgrade}"));
        if (files.Count == 0) Line(_theme.Warn("No automatic edit planned."));
        foreach (var skip in plan.Skipped)
            Line(_theme.Warn("Skipped") + (skip.Target is null ? "" : " " + S(skip.Target)) + "  " + S(skip.Reason));
        foreach (var manual in plan.Manual)
        {
            Line(_theme.Warn("Manual review") + "  " + S(manual.Reason));
            foreach (var command in manual.Commands) Line("  " + S(command));
        }
        foreach (var note in plan.Notes) Line(_theme.Warn("Note") + "  " + S(note));

        foreach (var file in files)
        {
            // The first two lines are file headers. Use a fixed placeholder so an
            // unusual path can never inject extra lines into the patch.
            var diff = UnifiedDiff.Create("file", file.OriginalText, file.Text).Split('\n').Skip(2)
                .Where(l => l.Length > 0).ToArray();
            Line("");
            var added = diff.Count(l => l[0] == '+');
            var removed = diff.Count(l => l[0] == '-');
            var plus = added == 0 ? "+0" : _theme.Ok($"+{added}");
            var minus = removed == 0 ? "-0" : _theme.Error($"-{removed}");
            Line(_theme.Accent("Proposed change") + $"  {plus} / {minus}");
            Line(_theme.Bold(S(file.RelativePath)));
            foreach (var change in plan.Changes.Where(c => c.File == file.RelativePath).Distinct())
            {
                var action = S(change.How);
                var value = change.From.Length == 0 ? S(change.To) : S(change.From) + " -> " + S(change.To);
                Line(change.From == installed && targets.Count == 1 && change.To == targets[0]
                    ? $"  {action}" : $"  {action}  " + _theme.Accent(value));
            }
            foreach (var line in diff)
            {
                var safe = TerminalText.SanitizeCodeLine(line);
                var text = line[0] switch
                {
                    '+' => _theme.Ok(safe),
                    '-' => _theme.Error(safe),
                    '@' => _theme.Accent(safe),
                    _ => _theme.Dim(safe),
                };
                preview.Rows.Add((text, true));
            }
        }
        return preview;
    }

    private List<string> PreviewLines(FixPreview preview, int width)
    {
        var lines = new List<string>();
        foreach (var (text, code) in preview.Rows)
            Ansi.Wrap(text, width, lines, code ? 4 : null);
        if (preview.Steps.Count == 0) return lines;
        lines.Add("");
        if (preview.RevealSteps)
        {
            DetailScroll = lines.Count;
            preview.RevealSteps = false;
        }
        Wrap(_theme.Accent($"[v] Verification steps ({preview.Steps.Count})") + "  " +
            _theme.Warn("Not run") + (preview.Expanded ? "  Collapse" : "  Expand"), width, lines);
        if (!preview.Expanded) return lines;

        string? directory = null;
        foreach (var step in preview.Steps)
        {
            if (directory != step.WorkingDirectory)
            {
                directory = step.WorkingDirectory;
                Wrap(_theme.Bold("From ") + S(directory.Length == 0 ? "." : directory), width, lines);
            }
            Wrap("  " + S(step.Display), width, lines);
        }
        return lines;
    }
}
