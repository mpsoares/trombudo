namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// The branches a project protects: only a scan of one of them may move the project's baseline. The default branch is always
/// protected, so a project can never end up with a baseline nothing is allowed to update.
/// </summary>
public static class ProtectedBranches
{
    public const int MaxCount = 20;
    public const int MaxLength = 200;

    /// <summary>The problem with a requested list, or null. Null (not sent) is fine: callers keep the current list or seed one.</summary>
    public static string? Validate(IReadOnlyList<string>? requested)
    {
        if (requested is null) return null;
        if (requested.Any(string.IsNullOrWhiteSpace))
            return "Protected branch names must not be blank.";
        if (requested.Any(b => b.Trim().Length > MaxLength))
            return $"Protected branch names must be {MaxLength} characters or fewer.";
        if (requested.Select(b => b.Trim()).Distinct(StringComparer.Ordinal).Count() > MaxCount)
            return $"A project can protect at most {MaxCount} branches.";
        return null;
    }

    /// <summary>The default branch first, then the requested ones, trimmed and without duplicates (branch names are case-sensitive).</summary>
    public static string[] Normalize(string defaultBranch, IEnumerable<string>? requested) =>
        new[] { defaultBranch.Trim() }
            .Concat((requested ?? []).Where(b => !string.IsNullOrWhiteSpace(b)).Select(b => b.Trim()))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
}
