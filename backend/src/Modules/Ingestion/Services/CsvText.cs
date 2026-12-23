namespace TrombaPortal.Modules.Ingestion.Services;

internal static class CsvText
{
    /// <summary>
    /// Escapes one cell. Text that a spreadsheet would run as a formula gets a leading apostrophe: package names, project names
    /// and justifications come from outside the portal.
    /// </summary>
    public static string Cell(string? value)
    {
        var s = value ?? string.Empty;
        if (s.Length > 0 && s[0] is ('=' or '+' or '-' or '@' or '\t' or '\r'))
        {
            s = "'" + s;
        }
        return s.AsSpan().IndexOfAny(",\"\n\r") >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    }
}
