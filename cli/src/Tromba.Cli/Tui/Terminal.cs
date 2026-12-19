using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace Tromba.Cli.Tui;

/// <summary>Minimal full-screen terminal surface: the TUI never touches <see cref="Console"/> directly, so tests drive it with a fake.</summary>
public interface ITerminal
{
    int Width { get; }
    int Height { get; }
    bool KeyAvailable { get; }
    ConsoleKeyInfo ReadKey();
    /// <summary>Alternate screen, hidden cursor, raw Ctrl+C.</summary>
    void Enter();
    /// <summary>Restore everything <see cref="Enter"/> changed. Idempotent; safe from finally blocks and exit handlers.</summary>
    void Exit();
    /// <summary>Replace the whole screen with <paramref name="lines"/> (already fitted to <see cref="Width"/>).</summary>
    void Draw(IReadOnlyList<string> lines);
}

/// <summary>ANSI/VT terminal over <see cref="Console"/> (Windows Terminal, conhost with VT enabled, Linux/macOS terminals).</summary>
public sealed partial class ConsoleTerminal : ITerminal
{
    private const string AltScreenOn = "\u001b[?1049h";
    private const string AltScreenOff = "\u001b[?1049l";
    private const string CursorHide = "\u001b[?25l";
    private const string CursorShow = "\u001b[?25h";
    private const string Reset = "\u001b[0m";

    private readonly object _gate = new();
    private bool _entered;
    private bool _prevTreatCtrlC;
    private uint _prevOutMode;
    private bool _restoreOutMode;

    public int Width => Math.Max(20, SafeSize(() => Console.WindowWidth, 120));
    public int Height => Math.Max(8, SafeSize(() => Console.WindowHeight, 34));
    public bool KeyAvailable => Console.KeyAvailable;

    public ConsoleKeyInfo ReadKey() => Console.ReadKey(intercept: true);

    public void Enter()
    {
        lock (_gate)
        {
            if (_entered)
            {
                return;
            }

            _entered = true;
            if (OperatingSystem.IsWindows())
            {
                EnableWindowsVt();
            }

            _prevTreatCtrlC = Console.TreatControlCAsInput;
            Console.TreatControlCAsInput = true;
            AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
            Console.Out.Write(AltScreenOn + CursorHide + "\u001b[2J\u001b[H");
            Console.Out.Flush();
        }
    }

    public void Exit()
    {
        lock (_gate)
        {
            if (!_entered)
            {
                return;
            }

            _entered = false;
            try
            {
                Console.Out.Write(Reset + CursorShow + AltScreenOff);
                Console.Out.Flush();
                Console.TreatControlCAsInput = _prevTreatCtrlC;
            }
            catch (IOException)
            {
                // Terminal already gone: nothing left to restore.
            }

            if (OperatingSystem.IsWindows() && _restoreOutMode)
            {
                RestoreWindowsVt();
            }

            AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
        }
    }

    public void Draw(IReadOnlyList<string> lines)
    {
        var sb = new StringBuilder(lines.Count * 96);
        sb.Append("\u001b[H");
        for (var i = 0; i < lines.Count; i++)
        {
            // Each row is already padded. Erasing from the cursor after a full
            // row would erase its final character on terminals with delayed wrap.
            sb.Append(lines[i]).Append(Reset);
            if (i < lines.Count - 1)
            {
                sb.Append("\r\n");
            }
        }

        sb.Append('\r');
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    private void OnProcessExit(object? sender, EventArgs e) => Exit();

    private static int SafeSize(Func<int> get, int fallback)
    {
        try
        {
            var v = get();
            return v > 0 ? v : fallback;
        }
        catch (IOException)
        {
            return fallback;
        }
    }

    private const int StdOutputHandle = -11;
    private const uint EnableVirtualTerminalProcessing = 0x0004;

    private void EnableWindowsVt()
    {
        var h = GetStdHandle(StdOutputHandle);
        if (GetConsoleMode(h, out var mode) != 0)
        {
            _prevOutMode = mode;
            if ((mode & EnableVirtualTerminalProcessing) == 0 && SetConsoleMode(h, mode | EnableVirtualTerminalProcessing) != 0)
            {
                _restoreOutMode = true;
            }
        }
    }

    private void RestoreWindowsVt()
    {
        _ = SetConsoleMode(GetStdHandle(StdOutputHandle), _prevOutMode);
        _restoreOutMode = false;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GetStdHandle(int nStdHandle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int GetConsoleMode(nint hConsoleHandle, out uint lpMode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial int SetConsoleMode(nint hConsoleHandle, uint dwMode);
}

/// <summary>ANSI styling helpers. Every styled string is built from sanitized text, so untrusted data never carries escapes.</summary>
public sealed class Theme(bool color)
{
    public bool Color { get; } = color;

    private string S(string code, string text) => Color ? $"\u001b[{code}m{text}\u001b[0m" : text;

    public string Bold(string t) => S("1", t);
    public string Dim(string t) => S("2", t);
    public string Reverse(string t) => Color ? S("7", t) : "> " + t;
    public string Title(string t) => S("1;97;44", t);
    public string Error(string t) => S("1;91", t);
    public string Ok(string t) => S("1;92", t);
    public string Warn(string t) => S("1;93", t);
    public string Accent(string t) => S("96", t);
    public string Kev(string t) => S("1;97;41", t);

    public string Severity(string severity, string t) => severity switch
    {
        Model.Severities.Critical => S("1;97;41", t),
        Model.Severities.High => S("1;91", t),
        Model.Severities.Medium => S("93", t),
        Model.Severities.Low => S("94", t),
        _ => S("2", t),
    };
}

/// <summary>Width-aware handling of strings that contain SGR escape sequences.</summary>
public static class Ansi
{
    public static int VisibleLength(string s)
    {
        var n = 0;
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\u001b')
            {
                i = SkipEscape(s, i);
                continue;
            }

            var length = StringInfo.GetNextTextElementLength(s, i);
            n += Columns(s.AsSpan(i, length));
            i += length - 1;
        }

        return n;
    }

    // Terminals vary on ambiguous-width glyphs. Treat those as one cell and never split a grapheme.
    private static int Columns(ReadOnlySpan<char> element)
    {
        Rune.DecodeFromUtf16(element, out var rune, out _);
        if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark or UnicodeCategory.Format) return 0;
        return rune.Value is >= 0x1100 and <= 0x115f or 0x2329 or 0x232a or >= 0x2e80 and <= 0xa4cf
            or >= 0xac00 and <= 0xd7a3 or >= 0xf900 and <= 0xfaff or >= 0xfe10 and <= 0xfe19
            or >= 0xfe30 and <= 0xfe6f or >= 0xff01 and <= 0xff60 or >= 0xffe0 and <= 0xffe6
            or >= 0x1f1e6 and <= 0x1f1ff or >= 0x1f300 and <= 0x1faff or >= 0x20000 and <= 0x3fffd
            || element.Contains('\ufe0f') ? 2 : 1;
    }

    internal static int PrefixLength(string text, int width)
    {
        var i = 0;
        while (i < text.Length)
        {
            var length = StringInfo.GetNextTextElementLength(text, i);
            width -= Columns(text.AsSpan(i, length));
            if (width < 0) break;
            i += length;
        }
        return i;
    }

    /// <summary>Strip escape sequences (tests and plain-text assertions).</summary>
    public static string Strip(string s)
    {
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\u001b')
            {
                i = SkipEscape(s, i);
                continue;
            }

            sb.Append(s[i]);
        }

        return sb.ToString();
    }

    /// <summary>Truncate to <paramref name="width"/> visible columns (adding an ellipsis) and pad with spaces; styling is kept and closed.</summary>
    public static string Fit(string s, int width)
    {
        if (width <= 0)
        {
            return "";
        }

        var visible = VisibleLength(s);
        if (visible <= width)
        {
            return s + new string(' ', width - visible);
        }

        var sb = new StringBuilder(s.Length);
        var n = 0;
        var styled = false;
        for (var i = 0; i < s.Length && n < width - 1; i++)
        {
            if (s[i] == '\u001b')
            {
                var end = SkipEscape(s, i);
                sb.Append(s, i, end - i + 1);
                styled = true;
                i = end;
                continue;
            }

            var length = StringInfo.GetNextTextElementLength(s, i);
            var cols = Columns(s.AsSpan(i, length));
            if (n + cols > width - 1) break;
            sb.Append(s, i, length);
            n += cols;
            i += length - 1;
        }

        sb.Append('…').Append(' ', width - n - 1);
        if (styled)
        {
            sb.Append("\u001b[0m");
        }

        return sb.ToString();
    }

    // Input is already sanitized and styled by the TUI. Keep a single active theme
    // style across physical lines. Never split a grapheme or count SGR as columns.
    internal static void Wrap(string line, int width, List<string> output, int? continuation = null)
    {
        if (VisibleLength(line) <= width)
        {
            output.Add(line);
            return;
        }

        width = Math.Max(width, 4);
        var plain = Strip(line);
        var indent = new string(' ', Math.Min(width / 2, continuation ?? plain.Length - plain.TrimStart(' ').Length + 2));
        var active = "";
        var start = 0;
        while (start < line.Length)
        {
            var prefix = start == 0 ? "" : indent;
            var available = width - prefix.Length;
            var end = start;
            var space = -1;
            var previousSpace = -1;
            var columns = 0;
            while (end < line.Length)
            {
                if (line[end] == '\u001b')
                {
                    end = SkipEscape(line, end) + 1;
                    continue;
                }

                var length = StringInfo.GetNextTextElementLength(line, end);
                var size = Columns(line.AsSpan(end, length));
                if (columns + size > available) break;
                if (line[end] == ' ' && columns > available / 3) (previousSpace, space) = (space, end);
                columns += size;
                end += length;
            }

            // Keep tiny closing tokens (for example "/>") with the preceding word.
            if (end < line.Length && space >= start)
                end = (end - space < 4 && previousSpace >= start ? previousSpace : space) + 1;
            var row = prefix + active + line[start..end];
            for (var i = start; i < end; i++)
            {
                if (line[i] != '\u001b') continue;
                var next = SkipEscape(line, i) + 1;
                var style = line[i..next];
                active = style is "\u001b[0m" or "\u001b[m" ? "" : style;
                i = next - 1;
            }
            output.Add(active.Length == 0 ? row : row + "\u001b[0m");
            start = end;
        }
    }

    private static int SkipEscape(string s, int i)
    {
        if (i + 1 < s.Length && s[i + 1] == '[')
        {
            var j = i + 2;
            while (j < s.Length && !(s[j] >= '@' && s[j] <= '~'))
            {
                j++;
            }

            return Math.Min(j, s.Length - 1);
        }

        return i;
    }
}
