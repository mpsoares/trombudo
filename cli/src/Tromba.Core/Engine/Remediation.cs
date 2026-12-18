namespace Tromba.Engine;

/// <summary>Single definition of remediation categories, shared by triage filters, metrics and every renderer.</summary>
public static class Remediation
{
    /// <summary>A published fix reachable with a patch or minor version change.</summary>
    public static bool IsQuickWin(bool fixable, string? upgradeType) => fixable && upgradeType is "patch" or "minor";

    /// <summary>A published fix that needs a major (or unclassifiable) version change.</summary>
    public static bool IsMajor(bool fixable, string? upgradeType) => fixable && !IsQuickWin(fixable, upgradeType);
}
