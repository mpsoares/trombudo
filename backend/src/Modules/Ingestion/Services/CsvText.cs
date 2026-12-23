using System.Text.RegularExpressions;

namespace TrombaPortal.Modules.Ingestion.Services;

internal static partial class CsvText
{
    /// <summary>
    /// Escapes one cell. Text that a spreadsheet would run as a formula gets an apostrophe: package names, project names and
    /// justifications come from outside the portal. That includes text after a semicolon, tab or line break, because a
    /// spreadsheet that splits on another separator than the comma starts a new cell there, quoted or not.
    /// Spaces and quotes before the formula do not stop it, because parsing can remove them.
    /// </summary>
    public static string Cell(string? value)
    {
        var s = FormulaStart().Replace(value ?? string.Empty, "'");
        return s.AsSpan().IndexOfAny(",\"\n\r") >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    }

    [GeneratedRegex(@"\A(?=[\t\r]|[ ""]*[=+\-@])|(?<=[;\t\r\n])(?=[ ""]*[=+\-@])", RegexOptions.CultureInvariant)]
    private static partial Regex FormulaStart();
}
