using System.Text.RegularExpressions;

namespace Tromba.Inventory;

/// <summary>Short TFM ↔ verbose NuGet framework moniker for the common .NET families.</summary>
public static partial class TargetFrameworks
{
    [GeneratedRegex(@"^(?<fam>net|netcoreapp|netstandard)(?<ver>\d+(\.\d+)*)$", RegexOptions.CultureInvariant)]
    private static partial Regex ShortTfm();

    /// <summary>"net8.0" → ".NETCoreApp,Version=v8.0"; "netstandard2.0" → ".NETStandard,Version=v2.0"; "net472" → ".NETFramework,Version=v4.7.2". Null when unknown.</summary>
    public static string? ToVerbose(string shortTfm)
    {
        var m = ShortTfm().Match(shortTfm.Trim().ToLowerInvariant());
        if (!m.Success)
        {
            return null;
        }

        var fam = m.Groups["fam"].Value;
        var ver = m.Groups["ver"].Value;
        switch (fam)
        {
            case "netcoreapp":
                return $".NETCoreApp,Version=v{Pad(ver)}";
            case "netstandard":
                return $".NETStandard,Version=v{Pad(ver)}";
            default:
                if (ver.Contains('.', StringComparison.Ordinal))
                {
                    return $".NETCoreApp,Version=v{Pad(ver)}"; // net5.0+
                }

                // net45, net472, net48: digits are version components.
                return ver.Length is >= 2 and <= 3 ? $".NETFramework,Version=v{string.Join('.', ver.ToCharArray())}" : null;
        }

        static string Pad(string v) => v.Contains('.', StringComparison.Ordinal) ? v : v + ".0";
    }
}
