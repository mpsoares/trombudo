using System.Text;
using Tromba.Engine;

namespace Tromba.Render;

/// <summary>
/// Turns license values from package metadata into SPDX expressions. Use one instance per document: a value that is not on the SPDX
/// license list becomes a <c>LicenseRef-</c>, which the document has to declare once (<see cref="Extracted"/>).
/// </summary>
internal sealed class SpdxLicenses
{
    private const int MaxDepth = 64;
    private const string RefPrefix = "LicenseRef-";
    private static readonly Dictionary<string, string> Licenses = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, string> Exceptions = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, string> NewerThanCycloneDx = new(StringComparer.OrdinalIgnoreCase);

    public static string ListVersion { get; }

    private readonly Dictionary<string, string> _idByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _ids = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Id, string Declared)> _extracted = [];

    public IReadOnlyList<(string Id, string Declared)> Extracted => _extracted;

    static SpdxLicenses()
    {
        using var reader = new StreamReader(typeof(SpdxLicenses).Assembly.GetManifestResourceStream("Tromba.Render.spdx-license-list.txt")!);
        ListVersion = reader.ReadLine()!.Split(' ')[4]; // "# SPDX License List 3.29.0 (...)"
        var current = Licenses;
        while (reader.ReadLine() is { } line)
        {
            if (line == "[exceptions]") current = Exceptions;
            else if (line == "[newer than CycloneDX 1.6]") current = NewerThanCycloneDx;
            else if (line.Length > 0 && line[0] is not ('#' or '[')) current[line] = line;
        }
    }

    public static bool IsMissing(string? license) =>
        string.IsNullOrWhiteSpace(license) || license.Trim().ToUpperInvariant() is "UNKNOWN" or "NOASSERTION" or "NONE";

    public static string MissingText(string declared) =>
        $"The package gives its license as \"{declared}\", which is not on the SPDX License List. The license text is not included here.";

    /// <summary>The listed ID that the CycloneDX 1.6 schema accepts in <c>license.id</c>, or null.</summary>
    public static string? CycloneDxId(string license) =>
        Licenses.TryGetValue(license.Trim(), out var id) && !NewerThanCycloneDx.ContainsKey(id) ? id : null;

    /// <summary>True when the value is an SPDX expression of listed licenses.</summary>
    public static bool IsListedExpression(string license) => Listed(license, 0);

    /// <summary>The <c>LicenseRef-</c> IDs in an expression made by <see cref="Convert"/>.</summary>
    public static IEnumerable<string> ReferencesIn(string expression) => expression.Split([' ', '(', ')'], StringSplitOptions.RemoveEmptyEntries)
        .Where(t => t.StartsWith(RefPrefix, StringComparison.Ordinal)).Distinct(StringComparer.Ordinal);

    /// <summary>An SPDX expression, or NOASSERTION when the license is unknown.</summary>
    public string Convert(string? license, string package, string version)
    {
        if (IsMissing(license)) return "NOASSERTION";
        var raw = license!.Trim();
        // These only point to the package's own terms, so two packages with the same text do not share one license.
        var ownTerms = raw.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase) || raw.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase);
        if (ownTerms) return Reference(raw, $"{package}-{version}-{raw}");
        return Listed(raw, 0) ? Render(raw, nested: false) : Reference(raw, raw);
    }

    private static (List<string> Parts, string Operator) Split(string s)
    {
        var ors = LicenseTiers.SplitTopLevel(s, "OR");
        return ors.Count > 1 ? (ors, "OR") : (LicenseTiers.SplitTopLevel(s, "AND"), "AND");
    }

    private static bool Listed(string s, int depth)
    {
        if (depth > MaxDepth) return false;
        var parts = Split(LicenseTiers.StripOuterParens(s.Trim())).Parts;
        return parts.Count > 1 ? parts.All(p => Listed(p, depth + 1)) : ListedId(parts[0]) is not null;
    }

    private static string Render(string s, bool nested)
    {
        var (parts, op) = Split(LicenseTiers.StripOuterParens(s.Trim()));
        if (parts.Count == 1) return ListedId(parts[0])!;
        var joined = string.Join($" {op} ", parts.Select(p => Render(p, nested: true)));
        return nested ? $"({joined})" : joined;
    }

    /// <summary>The license in the spelling of the SPDX list, or null when it is not on the list.</summary>
    private static string? ListedId(string license)
    {
        var with = license.IndexOf(" WITH ", StringComparison.OrdinalIgnoreCase);
        if (with > 0)
        {
            return ListedId(license[..with].Trim()) is { } id && Exceptions.TryGetValue(license[(with + 6)..].Trim(), out var exception)
                ? $"{id} WITH {exception}" : null;
        }

        return Licenses.TryGetValue(license, out var listed) ? listed
            : license.EndsWith('+') && Licenses.TryGetValue(license[..^1], out var orLater) ? orLater + "+" : null;
    }

    private string Reference(string declared, string key)
    {
        if (_idByKey.TryGetValue(key, out var known)) return known;
        var wanted = RefPrefix + SafeId(key.StartsWith(RefPrefix, StringComparison.OrdinalIgnoreCase) ? key[RefPrefix.Length..] : key);
        var id = wanted;
        for (var n = 2; !_ids.Add(id); n++) id = $"{wanted}-{n}";
        _idByKey[key] = id;
        _extracted.Add((id, declared));
        return id;
    }

    /// <summary>Letters, digits, <c>-</c> and <c>.</c> are all that an SPDX identifier may contain.</summary>
    public static string SafeId(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var c in raw) sb.Append(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '-');
        return sb.ToString();
    }
}
