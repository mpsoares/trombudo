using System.Text;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>One of the PDF standard fonts: encodes, measures and wraps text for it.</summary>
internal sealed class PdfFont
{
    // Glyph widths in 1/1000 of the font size for WinAnsiEncoding codes 32 to 255.
    public static readonly PdfFont Regular = new([
        278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
        1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
        333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 0,
        556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
        278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
        667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
        556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500
    ]);

    public static readonly PdfFont Bold = new([
        278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
        975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
        333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 0,
        556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667,
        278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611,
        722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
        556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556
    ]);

    // Codes 0x80 to 0x9F of WinAnsiEncoding; the rest of the table equals Latin-1. A space marks an unused code.
    private const string High = "€ ‚ƒ„…†‡ˆ‰Š‹Œ Ž  ‘’“”•–—˜™š›œ žŸ";

    private readonly int[] widths;

    private PdfFont(int[] widths) => this.widths = widths;

    /// <summary>
    /// The text with one character per WinAnsi byte. A letter the fonts lack becomes its plain form where Unicode defines one, else "?".
    /// </summary>
    public static string Encode(string text)
    {
        var encoded = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (EncodeChar(c) is { } known)
            {
                encoded.Append(known);
                continue;
            }
            // Normalize throws for half a surrogate pair and for the codes Unicode reserves as "not a character".
            var plain = char.IsSurrogate(c) || c is >= '\uFDD0' and <= '\uFDEF' or >= '\uFFFE'
                ? c : c.ToString().Normalize(NormalizationForm.FormD)[0];
            // An emoji is two characters; show one mark for it.
            if (char.IsLowSurrogate(c) && i > 0 && char.IsHighSurrogate(text[i - 1])) continue;
            encoded.Append(EncodeChar(plain) ?? '?');
        }
        return encoded.ToString();
    }

    /// <summary>Whether <see cref="Encode"/> keeps every letter.</summary>
    public static bool CanShow(string text) => text.All(c => EncodeChar(c) is not null);

    private static char? EncodeChar(char c)
    {
        if (c is >= ' ' and <= '~' or >= '\u00a0' and <= '\u00ff') return c;
        if (char.IsWhiteSpace(c) || char.IsControl(c)) return ' ';
        var high = High.IndexOf(c);
        return high < 0 ? null : (char)(0x80 + high);
    }

    /// <summary>The width of encoded text in points.</summary>
    public double Width(string encoded, double size)
    {
        var total = 0;
        foreach (var c in encoded) total += widths[c - 32];
        return total * size / 1000;
    }

    /// <summary>
    /// Encoded lines no wider than <paramref name="maxWidth"/>. Breaks at spaces, and a word too long for a line after its punctuation
    /// where possible. Always at least one line.
    /// </summary>
    public List<string> Wrap(string? text, double size, double maxWidth)
    {
        var lines = new List<string>();
        foreach (var paragraph in (text ?? "").ReplaceLineEndings("\n").Split('\n'))
        {
            var line = "";
            foreach (var next in Encode(paragraph).Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                var word = next;
                var joined = line.Length == 0 ? word : $"{line} {word}";
                if (Width(joined, size) <= maxWidth)
                {
                    line = joined;
                    continue;
                }
                if (line.Length > 0) lines.Add(line);
                while (Width(word, size) > maxWidth)
                {
                    var length = BreakAt(word, size, maxWidth);
                    lines.Add(word[..length]);
                    word = word[length..];
                }
                line = word;
            }
            lines.Add(line);
        }
        return lines;
    }

    private int BreakAt(string word, double size, double maxWidth)
    {
        var fits = 1;
        while (fits < word.Length && Width(word[..(fits + 1)], size) <= maxWidth) fits++;
        var punctuation = word.LastIndexOfAny(['.', '/', '-', '_', '@', ':', ','], fits - 1);
        return punctuation >= fits / 2 ? punctuation + 1 : fits;
    }
}
