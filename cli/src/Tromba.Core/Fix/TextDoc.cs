using System.Text;
using Tromba.IO;

namespace Tromba.Fix;

/// <summary>Thrown when a file cannot be edited safely (encoding, size, outside the scan root).</summary>
public sealed class FixFileException(string message) : Exception(message);

/// <summary>
/// A text file loaded for in-place editing. Encoding details are preserved byte-for-byte outside the edited spans: a UTF-8
/// BOM is kept, line endings are whatever the file used (edits use the dominant newline), and non-UTF-8 files are refused
/// rather than re-encoded.
/// </summary>
public sealed class TextDoc
{
    private const long MaxBytes = 8 * 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private TextDoc(string relativePath, string fullPath, byte[]? original, bool bom, string text)
    {
        RelativePath = relativePath;
        FullPath = fullPath;
        OriginalBytes = original;
        Bom = bom;
        OriginalText = text;
        Text = text;
    }

    /// <summary>Path relative to the scan root, '/' separated.</summary>
    public string RelativePath { get; }
    public string FullPath { get; }
    /// <summary>Bytes on disk when loaded; null when the file did not exist.</summary>
    public byte[]? OriginalBytes { get; }
    public bool Bom { get; }
    public string OriginalText { get; }
    public string Text { get; set; }
    public bool Changed => !string.Equals(Text, OriginalText, StringComparison.Ordinal);
    public string NewLine => Text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";

    public static TextDoc Load(string relativePath, string fullPath)
    {
        if (!File.Exists(fullPath))
        {
            throw new FixFileException($"{relativePath}: file not found");
        }

        var info = new FileInfo(fullPath);
        if (info.Length > MaxBytes)
        {
            throw new FixFileException($"{relativePath}: larger than {MaxBytes / (1024 * 1024)} MiB");
        }

        var raw = File.ReadAllBytes(fullPath);
        if (raw.Length >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF)))
        {
            throw new FixFileException($"{relativePath}: UTF-16 files are not edited (convert to UTF-8 or edit manually)");
        }

        var bom = raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF;
        string text;
        try
        {
            text = StrictUtf8.GetString(raw, bom ? 3 : 0, raw.Length - (bom ? 3 : 0));
        }
        catch (DecoderFallbackException)
        {
            throw new FixFileException($"{relativePath}: not valid UTF-8");
        }

        return new TextDoc(relativePath, fullPath, raw, bom, text);
    }

    public byte[] Encode()
    {
        var body = FileUtil.Utf8NoBom.GetBytes(Text);
        if (!Bom)
        {
            return body;
        }

        var all = new byte[body.Length + 3];
        all[0] = 0xEF;
        all[1] = 0xBB;
        all[2] = 0xBF;
        body.CopyTo(all, 3);
        return all;
    }
}

/// <summary>Shared text helpers for line-preserving edits.</summary>
internal static class TextOps
{
    public static int LineStart(string text, int index)
    {
        var i = text.LastIndexOf('\n', Math.Max(0, Math.Min(index, text.Length) - 1));
        return index == 0 ? 0 : i + 1;
    }

    /// <summary>Index of the newline that ends the line containing <paramref name="index"/> (text length when none).</summary>
    public static int LineEnd(string text, int index)
    {
        var i = text.IndexOf('\n', index);
        if (i < 0)
        {
            return text.Length;
        }

        return i > 0 && text[i - 1] == '\r' ? i - 1 : i;
    }

    public static string IndentAt(string text, int index)
    {
        var start = LineStart(text, index);
        var end = start;
        while (end < text.Length && (text[end] == ' ' || text[end] == '\t'))
        {
            end++;
        }

        return text[start..end];
    }

    /// <summary>True when only whitespace precedes <paramref name="index"/> on its line.</summary>
    public static bool StartsLine(string text, int index)
    {
        for (var i = index - 1; i >= 0 && text[i] != '\n'; i--)
        {
            if (text[i] is not (' ' or '\t'))
            {
                return false;
            }
        }

        return true;
    }

    public static string Splice(string text, int start, int length, string replacement) => string.Concat(text.AsSpan(0, start), replacement, text.AsSpan(start + length));
}
