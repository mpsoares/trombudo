using System.Text;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Turns stored license values into expressions an SPDX document accepts. Use one instance per document: a value that is not on
/// the SPDX license list becomes a <c>LicenseRef-</c>, and the document has to declare each of those once (<see cref="Extracted"/>).
/// </summary>
internal sealed partial class SpdxLicenseExporter
{
    private const string RefPrefix = "LicenseRef-";

    private static readonly (Dictionary<string, string> Licenses, Dictionary<string, string> Exceptions) Listed = LoadList();

    private readonly Dictionary<string, string> _refIdByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _refIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Id, string Declared)> _extracted = [];

    /// <summary>Every <c>LicenseRef-</c> used so far, with the value it stands for.</summary>
    public IReadOnlyList<(string Id, string Declared)> Extracted => _extracted;

    public string Convert(string? license, string packageName, string packageVersion)
    {
        if (EffectiveLicense.IsMissing(license))
        {
            return "NOASSERTION";
        }

        var raw = license!.Trim();

        // These name no license, only "see this package's own terms", so two packages with the same text do not share one.
        if (raw.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase) || raw.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase))
        {
            return Reference(raw, $"{packageName}-{packageVersion}-{raw}");
        }

        return IsExpression(raw, 0) ? Render(raw, nested: false) : Reference(raw, raw);
    }

    /// <summary>Letters, digits, <c>-</c> and <c>.</c> are all that an SPDX identifier may contain.</summary>
    public static string SafeId(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            sb.Append(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '.' ? ch : '-');
        }

        return sb.ToString();
    }

    /// <summary>False for free text and for an expression with an unknown part, which are exported as a whole.</summary>
    private static bool IsExpression(string expression, int depth)
    {
        var (s, stripped) = LicenseExpressionEvaluator.StripOuterParens(expression);
        depth += stripped;
        if (depth > LicenseExpressionEvaluator.MaxDepth)
        {
            return false;
        }

        var parts = Split(s).Parts;
        return parts.Count > 1
            ? parts.All(p => IsExpression(p, depth + 1))
            : !EffectiveLicense.IsMissing(s) && (ListedId(s) is not null || !s.Any(c => char.IsWhiteSpace(c) || c is '(' or ')'));
    }

    private string Render(string expression, bool nested)
    {
        var s = LicenseExpressionEvaluator.StripOuterParens(expression).Value;
        var (parts, op) = Split(s);
        if (parts.Count == 1)
        {
            return ListedId(s) ?? Reference(s, s);
        }

        var joined = string.Join($" {op} ", parts.Select(p => Render(p, nested: true)));
        return nested ? $"({joined})" : joined;
    }

    private static (List<string> Parts, string Operator) Split(string s)
    {
        var ors = LicenseExpressionEvaluator.SplitTopLevel(s, "OR");
        return ors.Count > 1 ? (ors, "OR") : (LicenseExpressionEvaluator.SplitTopLevel(s, "AND"), "AND");
    }

    /// <summary>The license in the spelling of the SPDX list, or null when it is not on the list.</summary>
    private static string? ListedId(string license)
    {
        var with = license.IndexOf(" WITH ", StringComparison.OrdinalIgnoreCase);
        if (with > 0)
        {
            return ListedId(license[..with].Trim()) is { } id
                && Listed.Exceptions.TryGetValue(license[(with + 6)..].Trim(), out var exception)
                    ? $"{id} WITH {exception}"
                    : null;
        }

        return Listed.Licenses.TryGetValue(license, out var listed) ? listed
            : license.EndsWith('+') && Listed.Licenses.TryGetValue(license[..^1], out var orLater) ? orLater + "+"
            : null;
    }

    private string Reference(string declared, string name)
    {
        if (_refIdByKey.TryGetValue(name, out var known))
        {
            return known;
        }

        var wanted = ValidReference().IsMatch(declared) ? RefPrefix + declared[RefPrefix.Length..] : RefPrefix + SafeId(name);
        var id = wanted;
        for (var i = 2; !_refIds.Add(id); i++)
        {
            id = $"{wanted}-{i}";
        }

        _refIdByKey[name] = id;
        _extracted.Add((id, declared));
        return id;
    }

    private static (Dictionary<string, string>, Dictionary<string, string>) LoadList()
    {
        const string resource = "spdx-license-list.txt";
        using var reader = new StreamReader(typeof(SpdxLicenseExporter).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"Embedded resource '{resource}' is missing."));
        var licenses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var exceptions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var current = licenses;
        while (reader.ReadLine() is { } line)
        {
            if (line == "[exceptions]")
            {
                current = exceptions;
            }
            else if (line.Length > 0 && line[0] is not ('#' or '['))
            {
                current[line] = line;
            }
        }

        return (licenses, exceptions);
    }

    [GeneratedRegex(@"^LicenseRef-[0-9a-z.\-]+\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ValidReference();
}
