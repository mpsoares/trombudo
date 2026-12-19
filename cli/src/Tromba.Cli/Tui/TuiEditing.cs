using System.Globalization;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private string? _editing;
    private int _caret;

    private string Edit(string id, string value, ConsoleKeyInfo key)
    {
        var index = _editing == id ? Math.Min(_caret, value.Length) : value.Length;
        _editing = id;
        var previous = index == 0 ? 0 : StringInfo.ParseCombiningCharacters(value[..index])[^1];
        var next = index == value.Length ? index : index + StringInfo.GetNextTextElementLength(value, index);
        switch (key.Key)
        {
            case ConsoleKey.Home: index = 0; break;
            case ConsoleKey.End: index = value.Length; break;
            case ConsoleKey.LeftArrow: index = previous; break;
            case ConsoleKey.RightArrow: index = next; break;
            case ConsoleKey.Delete: value = value.Remove(index, next - index); break;
            case ConsoleKey.Backspace:
                value = value.Remove(previous, index - previous);
                index = previous;
                break;
            default:
                if (IsCtrl(key, ConsoleKey.U))
                {
                    value = "";
                    index = 0;
                }
                else if (IsPrintable(key))
                {
                    value = value.Insert(index++, key.KeyChar.ToString());
                }
                break;
        }
        _caret = index;
        return value;
    }

    private string EditorText(string id, string value, bool focused, int width)
    {
        if (!focused) return S(value);
        var index = _editing == id ? Math.Min(_caret, value.Length) : value.Length;
        var text = S(value.Insert(index, "█"));
        var before = text.IndexOf('█', StringComparison.Ordinal);
        if (before < 0 || Ansi.VisibleLength(text[..before]) < width - 1) return text;
        var offset = Ansi.PrefixLength(text, Ansi.VisibleLength(text[..before]) - Math.Max(0, width - 5));
        return "…" + text[offset..];
    }
}
