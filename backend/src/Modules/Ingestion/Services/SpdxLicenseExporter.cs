using System.Text;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Turns stored license values into what an SPDX or CycloneDX document accepts. Use one instance per SPDX document: a value that is not on
/// the SPDX license list becomes a <c>LicenseRef-</c>, and the document has to declare each of those once (<see cref="Extracted"/>).
/// </summary>
internal sealed partial class SpdxLicenseExporter
{
    private const string RefPrefix = "LicenseRef-";
    private const string Concluded = "concluded";

    private static readonly (Dictionary<string, string> Licenses, Dictionary<string, string> Exceptions,
        HashSet<string> TooNewForCycloneDx, string Version) Listed = LoadList();

    /// <summary>The version of the embedded SPDX license list, for example <c>3.29.0</c>.</summary>
    public static string ListVersion => Listed.Version;

    private readonly Dictionary<string, string> _refIdByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _refIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _lastSuffix = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Id, string Declared)> _extracted = [];

    /// <summary>Every <c>LicenseRef-</c> used so far, with the value it stands for.</summary>
    public IReadOnlyList<(string Id, string Declared)> Extracted => _extracted;

    /// <summary>The text of a <c>LicenseRef-</c>, for which the portal has no license text.</summary>
    public static string MissingText(string declared) =>
        $"The package gives its license as \"{declared}\", which is not on the SPDX License List. The license text is not included here.";

    /// <summary>The <c>LicenseRef-</c> IDs in an expression made by <see cref="Convert"/>.</summary>
    public static IReadOnlyList<string> ReferencesIn(string expression) =>
        expression.Split([' ', '(', ')'], StringSplitOptions.RemoveEmptyEntries)
            .Where(t => t.StartsWith(RefPrefix, StringComparison.Ordinal)).Distinct(StringComparer.Ordinal).ToList();

    public string Convert(string? license, string packageName, string packageVersion)
    {
        if (EffectiveLicense.IsMissing(license))
        {
            return "NOASSERTION";
        }

        var raw = license!.Trim();

        if (IsOwnTerms(raw))
        {
            return Reference(raw, $"{packageName}-{packageVersion}-{raw}");
        }

        return IsExpression(raw, 0) ? Render(raw, nested: false) : Reference(raw, raw);
    }

    /// <summary>
    /// The entry of a CycloneDX 1.6 <c>licenses</c> array, or null when the license is unknown. <c>id</c> takes only an ID that the
    /// CycloneDX schema knows, so anything else is an <c>expression</c>, or a <c>name</c> when it is not one.
    /// </summary>
    public static object? ToCycloneDx(string? license)
    {
        if (EffectiveLicense.IsMissing(license))
        {
            return null;
        }

        var raw = license!.Trim();
        if (IsOwnTerms(raw) || !IsExpression(raw, 0))
        {
            return new { license = new { name = raw, acknowledgement = Concluded } };
        }

        var single = LicenseExpressionEvaluator.StripOuterParens(raw).Value;
        if (Listed.Licenses.TryGetValue(single, out var id) && !Listed.TooNewForCycloneDx.Contains(id))
        {
            return new { license = new { id, acknowledgement = Concluded } };
        }

        return Split(single).Parts.Count > 1 || ListedId(single) is not null || ValidReference().IsMatch(single)
            ? new { expression = new SpdxLicenseExporter().Render(raw, nested: false), acknowledgement = Concluded }
            : new { license = new { name = raw, acknowledgement = Concluded } };
    }

    /// <summary>
    /// These name no license, only "see this package's own terms", so two packages with the same text do not share one.
    /// </summary>
    private static bool IsOwnTerms(string license) =>
        license.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase) || license.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase);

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
        // Continues from the last suffix, so many names that end up as the same ID stay cheap.
        var suffix = _lastSuffix.GetValueOrDefault(wanted, 1);
        while (!_refIds.Add(id))
        {
            id = $"{wanted}-{++suffix}";
        }

        _lastSuffix[wanted] = suffix;

        _refIdByKey[name] = id;
        _extracted.Add((id, declared));
        return id;
    }

    private static (Dictionary<string, string>, Dictionary<string, string>, HashSet<string>, string) LoadList()
    {
        const string resource = "spdx-license-list.txt";
        using var reader = new StreamReader(typeof(SpdxLicenseExporter).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"Embedded resource '{resource}' is missing."));
        var licenses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var exceptions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var newer = new Dictionary<string, string>(StringComparer.Ordinal);
        var current = licenses;
        var version = VersionInHeader().Match(reader.ReadLine() ?? string.Empty).Groups[1].Value;
        if (version.Length == 0)
        {
            throw new InvalidOperationException($"Embedded resource '{resource}' does not start with its version.");
        }

        while (reader.ReadLine() is { } line)
        {
            if (line == "[exceptions]")
            {
                current = exceptions;
            }
            else if (line == "[newer than CycloneDX 1.6]")
            {
                current = newer;
            }
            else if (line.Length > 0 && line[0] is not ('#' or '['))
            {
                current[line] = line;
            }
        }

        return (licenses, exceptions, [.. newer.Keys], version);
    }

    [GeneratedRegex(@"^LicenseRef-[0-9a-z.\-]+\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ValidReference();

    [GeneratedRegex(@"^# SPDX License List (\d+\.\d+\.\d+)\b", RegexOptions.CultureInvariant)]
    private static partial Regex VersionInHeader();
}
