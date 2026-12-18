namespace Tromba.Engine;

/// <summary>CVSS v3.0 / v3.1 base score calculator (FIRST specification, incl. v3.1 Roundup and v3.0 ceiling semantics).</summary>
public static class Cvss3
{
    private static readonly Dictionary<string, string[]> AllowedMetrics = new(StringComparer.Ordinal)
    {
        ["AV"] = ["N", "A", "L", "P"], ["AC"] = ["L", "H"], ["PR"] = ["N", "L", "H"], ["UI"] = ["N", "R"],
        ["S"] = ["U", "C"], ["C"] = ["H", "L", "N"], ["I"] = ["H", "L", "N"], ["A"] = ["H", "L", "N"],
        ["E"] = ["X", "U", "P", "F", "H"], ["RL"] = ["X", "O", "T", "W", "U"], ["RC"] = ["X", "U", "R", "C"],
        ["CR"] = ["X", "L", "M", "H"], ["IR"] = ["X", "L", "M", "H"], ["AR"] = ["X", "L", "M", "H"],
        ["MAV"] = ["X", "N", "A", "L", "P"], ["MAC"] = ["X", "L", "H"], ["MPR"] = ["X", "N", "L", "H"], ["MUI"] = ["X", "N", "R"],
        ["MS"] = ["X", "U", "C"], ["MC"] = ["X", "H", "L", "N"], ["MI"] = ["X", "H", "L", "N"], ["MA"] = ["X", "H", "L", "N"],
    };

    private static readonly string[] BaseMetrics = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

    /// <summary>Returns the base score, or null when the vector is malformed (unknown metric/value, duplicate, missing base metric).</summary>
    public static double? BaseScore(string vector)
    {
        bool v31;
        if (vector.StartsWith("CVSS:3.1/", StringComparison.Ordinal))
        {
            v31 = true;
        }
        else if (vector.StartsWith("CVSS:3.0/", StringComparison.Ordinal))
        {
            v31 = false;
        }
        else
        {
            return null;
        }

        var metrics = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in vector[9..].Split('/'))
        {
            var kv = part.Split(':');
            if (kv.Length != 2 || !AllowedMetrics.TryGetValue(kv[0], out var allowed) || Array.IndexOf(allowed, kv[1]) < 0 || !metrics.TryAdd(kv[0], kv[1]))
            {
                return null;
            }
        }

        if (BaseMetrics.Any(m => !metrics.ContainsKey(m)))
        {
            return null;
        }

        var changed = metrics["S"] == "C";
        var av = metrics["AV"] switch { "N" => 0.85, "A" => 0.62, "L" => 0.55, _ => 0.2 };
        var ac = metrics["AC"] == "L" ? 0.77 : 0.44;
        var pr = metrics["PR"] switch { "N" => 0.85, "L" => changed ? 0.68 : 0.62, _ => changed ? 0.5 : 0.27 };
        var ui = metrics["UI"] == "N" ? 0.85 : 0.62;
        static double Cia(string v) => v switch { "H" => 0.56, "L" => 0.22, _ => 0 };
        var iss = 1 - ((1 - Cia(metrics["C"])) * (1 - Cia(metrics["I"])) * (1 - Cia(metrics["A"])));
        var impact = changed ? (7.52 * (iss - 0.029)) - (3.25 * Math.Pow(iss - 0.02, 15)) : 6.42 * iss;
        var exploitability = 8.22 * av * ac * pr * ui;
        if (impact <= 0)
        {
            return 0;
        }

        var raw = changed ? Math.Min(1.08 * (impact + exploitability), 10) : Math.Min(impact + exploitability, 10);
        return v31 ? Roundup31(raw) : Math.Ceiling(raw * 10) / 10;
    }

    /// <summary>CVSS v3.1 Appendix A Roundup: avoids floating-point artefacts such as 4.0000000001 → 4.1.</summary>
    internal static double Roundup31(double input)
    {
        var intInput = (long)Math.Round(input * 100000);
        return intInput % 10000 == 0 ? intInput / 100000.0 : (Math.Floor(intInput / 10000.0) + 1) / 10.0;
    }
}
