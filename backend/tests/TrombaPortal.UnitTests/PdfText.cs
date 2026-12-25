using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace TrombaPortal.UnitTests;

/// <summary>Reads the text a report PDF shows, one string per drawn piece, from plain or compressed streams.</summary>
public static partial class PdfText
{
    // The 0x80-0x9F block of WinAnsiEncoding, the only part that differs from Latin-1.
    private const string WinAnsiHigh = "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ";

    public static string Read(byte[] pdf) => string.Join(' ', Pages(pdf).SelectMany(p => p));

    /// <summary>The drawn strings of each page, in drawing order.</summary>
    public static List<List<string>> Pages(byte[] pdf) => Streams(pdf)
        .Select(s => Shown().Matches(s).Select(m => Decode(m.Groups[1].Value)).ToList())
        .Where(p => p.Count > 0).ToList();

    public static IEnumerable<string> Streams(byte[] pdf)
    {
        var text = Encoding.Latin1.GetString(pdf);
        foreach (Match m in StreamStart().Matches(text))
        {
            var body = pdf.AsSpan(m.Index + m.Length, int.Parse(m.Groups[1].Value)).ToArray();
            if (m.Value.Contains("/FlateDecode", StringComparison.Ordinal))
            {
                using var inflated = new MemoryStream();
                using (var z = new ZLibStream(new MemoryStream(body), CompressionMode.Decompress)) z.CopyTo(inflated);
                body = inflated.ToArray();
            }
            yield return Encoding.Latin1.GetString(body);
        }
    }

    private static string Decode(string raw) => new(Escape().Replace(raw, "$1")
        .Select(c => c is >= '\u0080' and <= '\u009f' ? WinAnsiHigh[c - 0x80] : c).ToArray());

    [GeneratedRegex(@"<<[^\n]*/Length (\d+)[^\n]*>>\nstream\n")]
    private static partial Regex StreamStart();

    [GeneratedRegex(@"\(((?:\\.|[^\\)])*)\) Tj")]
    private static partial Regex Shown();

    [GeneratedRegex(@"\\(.)")]
    private static partial Regex Escape();
}
