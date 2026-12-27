using System.Globalization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Governance.Services;

internal static partial class CraInput
{
    /// <summary>Null for an empty text.</summary>
    public static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    /// <summary>
    /// The time in UTC, to the second. A time without a zone is refused, because .NET would read it in the zone of the server, and a
    /// deadline would be hours off.
    /// </summary>
    public static bool TryTime(string text, out DateTimeOffset time)
    {
        time = default;
        if (!Zoned().IsMatch(text) || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed)) return false;
        time = DateTimeOffset.FromUnixTimeSeconds(parsed.ToUnixTimeSeconds());
        return true;
    }

    /// <summary>IDs are compared as text, so they are stored the way the feeds write them.</summary>
    public static string? AdvisoryId(string? text) => Clean(text) switch
    {
        null => null,
        var id when id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) => "GHSA-" + id[5..].ToLowerInvariant(),
        var id when AdvisoryFindings.IsCve(id) => id.ToUpperInvariant(),
        var id => id
    };

    [GeneratedRegex(@"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$")]
    private static partial Regex Zoned();
}
