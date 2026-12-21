using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Health;

/// <summary>
/// Shared read-time package health rules (plan/specs/package-health.md §3.1, §3.3).
/// Pure logic with no I/O so both the sync job and read endpoints stay consistent.
/// </summary>
public static class PackageHealthRules
{
    public const bool DefaultEnabled = true;
    public const int DefaultAbandonedAfterDays = 730;
    public const int MinAbandonedAfterDays = 90;
    public const int MaxAbandonedAfterDays = 3650;

    public static bool IsSupportedEcosystem(string? ecosystem) =>
        string.Equals(ecosystem, "nuget", StringComparison.OrdinalIgnoreCase)
        || string.Equals(ecosystem, "npm", StringComparison.OrdinalIgnoreCase);

    public static bool IsAbandoned(DateTimeOffset? latestPublishedAt, DateTimeOffset now, int abandonedAfterDays) =>
        latestPublishedAt.HasValue && latestPublishedAt.Value < now.AddDays(-abandonedAfterDays);

    public static bool IsAbandoned(Entities.PackageHealth row, DateTimeOffset now, int abandonedAfterDays) =>
        row.RegistryStatus == PackageRegistryStatus.Ok && IsAbandoned(row.LatestPublishedAt, now, abandonedAfterDays);

    /// <summary>
    /// Computes the firing signals in canonical spec order: Deprecated, Unlisted, Abandoned, Typosquat.
    /// Registry-based signals fire only when <see cref="Entities.PackageHealth.RegistryStatus"/> is <see cref="PackageRegistryStatus.Ok"/>.
    /// </summary>
    public static IReadOnlyList<PackageHealthSignal> Signals(Entities.PackageHealth row, DateTimeOffset now, int abandonedAfterDays)
    {
        var signals = new List<PackageHealthSignal>(4);
        if (row.RegistryStatus == PackageRegistryStatus.Ok)
        {
            if (row.IsDeprecated)
            {
                signals.Add(PackageHealthSignal.Deprecated);
            }

            if (row.IsUnlisted)
            {
                signals.Add(PackageHealthSignal.Unlisted);
            }

            if (IsAbandoned(row.LatestPublishedAt, now, abandonedAfterDays))
            {
                signals.Add(PackageHealthSignal.Abandoned);
            }
        }

        if (!string.IsNullOrWhiteSpace(row.TyposquatOf))
        {
            signals.Add(PackageHealthSignal.Typosquat);
        }

        return signals;
    }

    public static bool TryParseFilter(
        string? raw,
        out IReadOnlySet<PackageHealthSignal>? signals,
        out bool anySignal,
        out string? error)
    {
        signals = null;
        anySignal = false;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var parts = raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return true;
        }

        var set = new HashSet<PackageHealthSignal>();
        foreach (var part in parts)
        {
            if (part.Equals("any", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Length > 1)
                {
                    error = "Value 'any' cannot be combined with specific health signals.";
                    return false;
                }

                anySignal = true;
                return true;
            }

            if (part.Equals("deprecated", StringComparison.OrdinalIgnoreCase))
            {
                set.Add(PackageHealthSignal.Deprecated);
            }
            else if (part.Equals("unlisted", StringComparison.OrdinalIgnoreCase))
            {
                set.Add(PackageHealthSignal.Unlisted);
            }
            else if (part.Equals("abandoned", StringComparison.OrdinalIgnoreCase))
            {
                set.Add(PackageHealthSignal.Abandoned);
            }
            else if (part.Equals("typosquat", StringComparison.OrdinalIgnoreCase))
            {
                set.Add(PackageHealthSignal.Typosquat);
            }
            else
            {
                error = $"Unknown health filter value '{part}'. Allowed values: deprecated, unlisted, abandoned, typosquat, any.";
                return false;
            }
        }

        signals = set;
        return true;
    }
}
