using System.Text.RegularExpressions;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public sealed record ExternalReferenceLink(string Source, string Label, string Url);

/// <summary>
/// Strict allow-list URL builder for advisory and SPDX license identifiers, matching
/// <c>frontend/src/lib/reference-links.ts</c>. Never turns untrusted strings into arbitrary URLs.
/// </summary>
public static partial class ReferenceLinks
{
    public const string NvdNotice = "This product uses the NVD API but is not endorsed or certified by the NVD.";

    public static IReadOnlyList<ExternalReferenceLink> ForAdvisory(string externalId, IEnumerable<string>? aliases = null)
    {
        var seenUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var links = new List<ExternalReferenceLink>();

        void Add(string source, string label, string url)
        {
            if (seenUrls.Add(url))
            {
                links.Add(new ExternalReferenceLink(source, label, url));
            }
        }

        var ids = new List<string>();
        if (!string.IsNullOrWhiteSpace(externalId)) ids.Add(externalId.Trim());
        if (aliases is not null)
        {
            foreach (var alias in aliases)
            {
                if (!string.IsNullOrWhiteSpace(alias)) ids.Add(alias.Trim());
            }
        }

        // Emit primary advisory pages (GitHub / NVD) first, then OSV links.
        var osvQueue = new List<(string Label, string Url)>();
        foreach (var raw in ids)
        {
            if (CveRegex().IsMatch(raw))
            {
                var cve = raw.ToUpperInvariant();
                Add("NVD", cve, $"https://nvd.nist.gov/vuln/detail/{cve}");
                osvQueue.Add((cve, $"https://osv.dev/vulnerability/{cve}"));
            }
            else if (GhsaRegex().IsMatch(raw))
            {
                var ghsa = "GHSA-" + raw[5..].ToLowerInvariant();
                Add("GitHub", ghsa, $"https://github.com/advisories/{ghsa}");
                osvQueue.Add((ghsa, $"https://osv.dev/vulnerability/{ghsa}"));
            }
            else if (OsvEcosystemRegex().IsMatch(raw))
            {
                osvQueue.Add((raw, $"https://osv.dev/vulnerability/{raw}"));
            }
        }

        foreach (var (label, url) in osvQueue)
        {
            Add("OSV", label, url);
        }

        return links;
    }

    public static IReadOnlyList<ExternalReferenceLink> ForLicense(string? spdxExpression)
    {
        if (string.IsNullOrWhiteSpace(spdxExpression)) return [];
        var trimmed = spdxExpression.Trim();
        if (IsLinkableSpdxId(trimmed))
        {
            return [new ExternalReferenceLink("SPDX", trimmed, $"https://spdx.org/licenses/{trimmed}.html")];
        }

        // For compound expressions (e.g. "MIT OR Apache-2.0"), link each valid leaf SPDX identifier.
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var links = new List<ExternalReferenceLink>();
        foreach (Match match in SpdxTokenRegex().Matches(trimmed))
        {
            var token = match.Value;
            if (token.Equals("AND", StringComparison.OrdinalIgnoreCase)
                || token.Equals("OR", StringComparison.OrdinalIgnoreCase)
                || token.Equals("WITH", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (IsLinkableSpdxId(token) && seen.Add(token))
            {
                links.Add(new ExternalReferenceLink("SPDX", token, $"https://spdx.org/licenses/{token}.html"));
            }
        }
        return links;
    }

    private static bool IsLinkableSpdxId(string id) =>
        SpdxIdRegex().IsMatch(id) && !NonSpdxPrefixRegex().IsMatch(id);

    [GeneratedRegex(@"^CVE-[0-9]{4}-[0-9]{4,}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CveRegex();

    [GeneratedRegex(@"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GhsaRegex();

    [GeneratedRegex(@"^(?:OSV|MAL|PYSEC|RUSTSEC|GO)-[a-z0-9]+(?:-[a-z0-9]+)*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OsvEcosystemRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex SpdxIdRegex();

    [GeneratedRegex(@"^(?:LicenseRef-|DocumentRef-|UNKNOWN$|UNLICENSED$|NOASSERTION$|NONE$|PROPRIETARY$|OTHER$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NonSpdxPrefixRegex();

    [GeneratedRegex(@"[A-Za-z0-9][A-Za-z0-9.-]*", RegexOptions.CultureInvariant)]
    private static partial Regex SpdxTokenRegex();
}
