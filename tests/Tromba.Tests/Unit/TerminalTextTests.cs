using Tromba.Render;

namespace Tromba.Tests.Unit;

public sealed class TerminalTextTests
{
    [Fact]
    public void Wrap_leaves_short_lines_and_unlimited_width_alone()
    {
        Assert.Equal(["Scope: short"], TerminalText.Wrap("Scope: short", 40));
        var longLine = "Scope: " + string.Join(' ', Enumerable.Repeat("word", 50));
        Assert.Equal([longLine], TerminalText.Wrap(longLine, 0));
    }

    [Fact]
    public void Wrap_uses_a_hanging_indent_after_the_label()
    {
        var lines = TerminalText.Wrap("Boundary: A finding indicates that an exact resolved package version matches a published advisory.", 40);
        Assert.Equal(
        [
            "Boundary: A finding indicates that an",
            "          exact resolved package version",
            "          matches a published advisory.",
        ], lines);
        Assert.All(lines, l => Assert.True(l.Length <= 40, l));
    }

    [Fact]
    public void Wrap_indents_unlabelled_lines_past_their_own_indent_and_hard_breaks_long_words()
    {
        var lines = TerminalText.Wrap("  | direct 1  transitive 9  fixable 10  quick-wins 0  dev-only 0", 30);
        Assert.Equal("  | direct 1  transitive 9", lines[0]);
        Assert.All(lines.Skip(1), l => Assert.StartsWith("    ", l, StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains("quick-wins 0", StringComparison.Ordinal));

        var broken = TerminalText.Wrap("Target:   " + new string('x', 50), 30);
        Assert.All(broken, l => Assert.True(l.Length <= 30, l));
        Assert.Equal(50, string.Concat(broken).Count(c => c == 'x'));
    }

    [Fact]
    public void Wrap_ignores_colour_codes_when_measuring()
    {
        const string red = "\u001b[1;31mHIGH\u001b[0m";
        var line = $"  {red} 10  {red} 10  {red} 10";
        Assert.Equal([line], TerminalText.Wrap(line, 27)); // 27 visible columns, ~60 raw chars
        Assert.Equal(4, TerminalText.VisibleLength(red));
    }

    [Fact]
    public void FitColumns_shrinks_widest_shrinkable_column_down_to_its_minimum()
    {
        Assert.Equal([10, 50, 10], TerminalText.FitColumns([10, 50, 10], 0, 2, (1, 20)));
        Assert.Equal([10, 50, 10], TerminalText.FitColumns([10, 50, 10], 100, 2, (1, 20)));
        Assert.Equal([10, 36, 10], TerminalText.FitColumns([10, 50, 10], 60, 2, (1, 20)));
        Assert.Equal([10, 20, 10], TerminalText.FitColumns([10, 50, 10], 30, 2, (1, 20)));
    }
}
