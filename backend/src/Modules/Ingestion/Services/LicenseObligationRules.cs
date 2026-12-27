using System.Collections.Frozen;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// What a license asks of you. Worked out on read from the effective license, so a new identification rule or registry license
/// counts at once. Gives the Tromba CLI's answers, except that a <c>LicenseRef-</c> name needs no manual review: someone named it.
/// </summary>
public static partial class LicenseObligations
{
    // Neither copyleft nor commercial. A license in none of these tables gets manual-review.
    private static readonly FrozenSet<string> Permissive = FrozenSet.Create(StringComparer.Ordinal,
        "MIT", "MIT-MODERN-VARIANT", "ISC", "BSD-1-CLAUSE", "BSD-2-CLAUSE", "BSD-2-CLAUSE-PATENT", "BSD-3-CLAUSE",
        "BSD-3-CLAUSE-CLEAR", "BSD-4-CLAUSE", "BSD-4-CLAUSE-UC", "APACHE-2.0", "APACHE-1.1", "CC-BY-3.0", "CC-BY-4.0", "ZLIB",
        "ZLIB-ACKNOWLEDGEMENT", "BSL-1.0", "BLUEOAK-1.0.0", "PYTHON-2.0", "PSF-2.0", "ARTISTIC-1.0", "ARTISTIC-2.0", "MS-PL",
        "AFL-2.1", "AFL-3.0", "NCSA", "POSTGRESQL", "JSON", "FTL", "LIBPNG", "OFL-1.1", "UPL-1.0", "W3C", "X11", "ZPL-2.0",
        "ZPL-2.1", "HPND", "SGI-B-2.0", "UNICODE-DFS-2016", "UNICODE-3.0", "ICU", "BZIP2-1.0.6", "CURL", "LIBTIFF");

    private static readonly FrozenSet<string> Copyleft = FrozenSet.Create(StringComparer.Ordinal,
        "LGPL-2.0-ONLY", "LGPL-2.0-OR-LATER", "LGPL-2.1-ONLY", "LGPL-2.1-OR-LATER", "LGPL-3.0-ONLY", "LGPL-3.0-OR-LATER",
        "GPL-2.0-ONLY", "GPL-2.0-OR-LATER", "GPL-3.0-ONLY", "GPL-3.0-OR-LATER", "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER",
        "MPL-1.1", "MPL-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "CPL-1.0", "MS-RL", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
        "IPL-1.0", "OFL-1.0", "EUPL-1.1", "EUPL-1.2", "OSL-3.0", "CPAL-1.0", "SLEEPYCAT");

    private static readonly FrozenSet<string> NoAttribution = FrozenSet.Create(StringComparer.Ordinal,
        "UNLICENSE", "CC0-1.0", "0BSD", "MIT-0", "WTFPL");

    private static readonly FrozenSet<string> NoticeFile = FrozenSet.Create(StringComparer.Ordinal,
        "APACHE-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "UPL-1.0", "MS-PL", "MS-RL");

    private static readonly FrozenSet<string> Commercial = FrozenSet.Create(StringComparer.Ordinal,
        "BUSL-1.1", "ELASTIC-2.0", "MS-NET-LIBRARY", "POLYFORM-NONCOMMERCIAL-1.0.0", "POLYFORM-SMALL-BUSINESS-1.0.0",
        "FSL-1.1-MIT", "FSL-1.1-ALV2", "COMMONS-CLAUSE");

    /// <summary>
    /// The obligations of an SPDX expression, in canonical order. <c>OR</c> takes the branch with the lightest burden,
    /// <c>AND</c> adds all branches up.
    /// </summary>
    public static string[] For(string? license) => [.. Eval(license ?? "", 0).OrderBy(Rank)];

    private static HashSet<string> Eval(string expression, int depth)
    {
        var (s, stripped) = LicenseExpressionEvaluator.StripOuterParens(expression.Trim());
        depth += stripped;
        if (depth > LicenseExpressionEvaluator.MaxDepth || EffectiveLicense.IsMissing(s)) return [ManualReview];

        if (LicenseExpressionEvaluator.SplitTopLevel(s, "OR") is { Count: > 1 } ors)
            return ors.Select(b => Eval(b, depth + 1)).MinBy(Burden)!;
        if (LicenseExpressionEvaluator.SplitTopLevel(s, "AND") is { Count: > 1 } ands)
            return [.. ands.SelectMany(b => Eval(b, depth + 1))];
        return Single(s);
    }

    private static HashSet<string> Single(string license)
    {
        // Left: UNLICENSED and SEE LICENSE IN ...
        if (LicenseExpressionEvaluator.IsUnknownMarker(license)) return [CommercialReview, ManualReview];

        // An exception (WITH ...) only ever loosens the terms, so the base license decides.
        var id = LicenseExpressionEvaluator.Canonicalize(license).Split(" WITH ")[0];
        if (id.StartsWith("LICENSEREF-", StringComparison.Ordinal)) return [CommercialReview];
        if (NoAttribution.Contains(id)) return [];
        if (id == "SSPL-1.0") return [Attribution, DiscloseSource, NetworkCopyleft, CommercialReview];
        if (Commercial.Contains(id)) return [Attribution, CommercialReview];

        var copyleft = Copyleft.Contains(id);
        if (!copyleft && !Permissive.Contains(id)) return [ManualReview];

        HashSet<string> result = [Attribution];
        if (NoticeFile.Contains(id)) result.Add(IncludeNotice);
        if (copyleft) result.Add(DiscloseSource);
        if (id.StartsWith("LGPL-", StringComparison.Ordinal)) result.Add(DynamicLinking);
        if (id.StartsWith("AGPL-", StringComparison.Ordinal)) result.Add(NetworkCopyleft);
        return result;
    }

    private static int Burden(HashSet<string> obligations) => obligations.Sum(o => o switch
    {
        NetworkCopyleft => 1000,
        CommercialReview => 500,
        ManualReview => 400,
        DiscloseSource => 100,
        DynamicLinking => 50,
        IncludeNotice => 10,
        _ => 1
    });
}
