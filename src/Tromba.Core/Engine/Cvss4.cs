using System.Globalization;

namespace Tromba.Engine;

/// <summary>
/// CVSS v4.0 score calculator: a faithful port of the FIRST reference implementation (cvss-v4-calculator, cvss_score.js,
/// BSD-2-Clause, Copyright FIRST, Red Hat, and contributors): MacroVector (EQ1-EQ6) lookup, then interpolation by severity
/// distance to the highest-severity vectors of the MacroVector. Threat and environmental metrics are honoured
/// (E:X = A, CR/IR/AR:X = H, M* override base values); supplemental metrics are validated but never change the score.
/// </summary>
public static class Cvss4
{
    private static readonly Dictionary<string, string[]> AllowedMetrics = new(StringComparer.Ordinal)
    {
        ["AV"] = ["N", "A", "L", "P"], ["AC"] = ["L", "H"], ["AT"] = ["N", "P"], ["PR"] = ["N", "L", "H"], ["UI"] = ["N", "P", "A"],
        ["VC"] = ["H", "L", "N"], ["VI"] = ["H", "L", "N"], ["VA"] = ["H", "L", "N"], ["SC"] = ["H", "L", "N"], ["SI"] = ["H", "L", "N"], ["SA"] = ["H", "L", "N"],
        ["E"] = ["X", "A", "P", "U"],
        ["CR"] = ["X", "H", "M", "L"], ["IR"] = ["X", "H", "M", "L"], ["AR"] = ["X", "H", "M", "L"],
        ["MAV"] = ["X", "N", "A", "L", "P"], ["MAC"] = ["X", "L", "H"], ["MAT"] = ["X", "N", "P"], ["MPR"] = ["X", "N", "L", "H"], ["MUI"] = ["X", "N", "P", "A"],
        ["MVC"] = ["X", "H", "L", "N"], ["MVI"] = ["X", "H", "L", "N"], ["MVA"] = ["X", "H", "L", "N"],
        ["MSC"] = ["X", "H", "L", "N"], ["MSI"] = ["X", "S", "H", "L", "N"], ["MSA"] = ["X", "S", "H", "L", "N"],
        ["S"] = ["X", "N", "P"], ["AU"] = ["X", "N", "Y"], ["R"] = ["X", "A", "U", "I"], ["V"] = ["X", "D", "C"], ["RE"] = ["X", "L", "M", "H"],
        ["U"] = ["X", "Clear", "Green", "Amber", "Red"],
    };

    private static readonly string[] BaseMetrics = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];

    private static readonly Dictionary<string, double> Lookup = new(StringComparer.Ordinal)
    {
        ["000000"] = 10.0, ["000001"] = 9.9, ["000010"] = 9.8, ["000011"] = 9.5, ["000020"] = 9.5, ["000021"] = 9.2, ["000100"] = 10.0, ["000101"] = 9.6,
        ["000110"] = 9.3, ["000111"] = 8.7, ["000120"] = 9.1, ["000121"] = 8.1, ["000200"] = 9.3, ["000201"] = 9.0, ["000210"] = 8.9, ["000211"] = 8.0,
        ["000220"] = 8.1, ["000221"] = 6.8, ["001000"] = 9.8, ["001001"] = 9.5, ["001010"] = 9.5, ["001011"] = 9.2, ["001020"] = 9.0, ["001021"] = 8.4,
        ["001100"] = 9.3, ["001101"] = 9.2, ["001110"] = 8.9, ["001111"] = 8.1, ["001120"] = 8.1, ["001121"] = 6.5, ["001200"] = 8.8, ["001201"] = 8.0,
        ["001210"] = 7.8, ["001211"] = 7.0, ["001220"] = 6.9, ["001221"] = 4.8, ["002001"] = 9.2, ["002011"] = 8.2, ["002021"] = 7.2, ["002101"] = 7.9,
        ["002111"] = 6.9, ["002121"] = 5.0, ["002201"] = 6.9, ["002211"] = 5.5, ["002221"] = 2.7, ["010000"] = 9.9, ["010001"] = 9.7, ["010010"] = 9.5,
        ["010011"] = 9.2, ["010020"] = 9.2, ["010021"] = 8.5, ["010100"] = 9.5, ["010101"] = 9.1, ["010110"] = 9.0, ["010111"] = 8.3, ["010120"] = 8.4,
        ["010121"] = 7.1, ["010200"] = 9.2, ["010201"] = 8.1, ["010210"] = 8.2, ["010211"] = 7.1, ["010220"] = 7.2, ["010221"] = 5.3, ["011000"] = 9.5,
        ["011001"] = 9.3, ["011010"] = 9.2, ["011011"] = 8.5, ["011020"] = 8.5, ["011021"] = 7.3, ["011100"] = 9.2, ["011101"] = 8.2, ["011110"] = 8.0,
        ["011111"] = 7.2, ["011120"] = 7.0, ["011121"] = 5.9, ["011200"] = 8.4, ["011201"] = 7.0, ["011210"] = 7.1, ["011211"] = 5.2, ["011220"] = 5.0,
        ["011221"] = 3.0, ["012001"] = 8.6, ["012011"] = 7.5, ["012021"] = 5.2, ["012101"] = 7.1, ["012111"] = 5.2, ["012121"] = 2.9, ["012201"] = 6.3,
        ["012211"] = 2.9, ["012221"] = 1.7, ["100000"] = 9.8, ["100001"] = 9.5, ["100010"] = 9.4, ["100011"] = 8.7, ["100020"] = 9.1, ["100021"] = 8.1,
        ["100100"] = 9.4, ["100101"] = 8.9, ["100110"] = 8.6, ["100111"] = 7.4, ["100120"] = 7.7, ["100121"] = 6.4, ["100200"] = 8.7, ["100201"] = 7.5,
        ["100210"] = 7.4, ["100211"] = 6.3, ["100220"] = 6.3, ["100221"] = 4.9, ["101000"] = 9.4, ["101001"] = 8.9, ["101010"] = 8.8, ["101011"] = 7.7,
        ["101020"] = 7.6, ["101021"] = 6.7, ["101100"] = 8.6, ["101101"] = 7.6, ["101110"] = 7.4, ["101111"] = 5.8, ["101120"] = 5.9, ["101121"] = 5.0,
        ["101200"] = 7.2, ["101201"] = 5.7, ["101210"] = 5.7, ["101211"] = 5.2, ["101220"] = 5.2, ["101221"] = 2.5, ["102001"] = 8.3, ["102011"] = 7.0,
        ["102021"] = 5.4, ["102101"] = 6.5, ["102111"] = 5.8, ["102121"] = 2.6, ["102201"] = 5.3, ["102211"] = 2.1, ["102221"] = 1.3, ["110000"] = 9.5,
        ["110001"] = 9.0, ["110010"] = 8.8, ["110011"] = 7.6, ["110020"] = 7.6, ["110021"] = 7.0, ["110100"] = 9.0, ["110101"] = 7.7, ["110110"] = 7.5,
        ["110111"] = 6.2, ["110120"] = 6.1, ["110121"] = 5.3, ["110200"] = 7.7, ["110201"] = 6.6, ["110210"] = 6.8, ["110211"] = 5.9, ["110220"] = 5.2,
        ["110221"] = 3.0, ["111000"] = 8.9, ["111001"] = 7.8, ["111010"] = 7.6, ["111011"] = 6.7, ["111020"] = 6.2, ["111021"] = 5.8, ["111100"] = 7.4,
        ["111101"] = 5.9, ["111110"] = 5.7, ["111111"] = 5.7, ["111120"] = 4.7, ["111121"] = 2.3, ["111200"] = 6.1, ["111201"] = 5.2, ["111210"] = 5.7,
        ["111211"] = 2.9, ["111220"] = 2.4, ["111221"] = 1.6, ["112001"] = 7.1, ["112011"] = 5.9, ["112021"] = 3.0, ["112101"] = 5.8, ["112111"] = 2.6,
        ["112121"] = 1.5, ["112201"] = 2.3, ["112211"] = 1.3, ["112221"] = 0.6, ["200000"] = 9.3, ["200001"] = 8.7, ["200010"] = 8.6, ["200011"] = 7.2,
        ["200020"] = 7.5, ["200021"] = 5.8, ["200100"] = 8.6, ["200101"] = 7.4, ["200110"] = 7.4, ["200111"] = 6.1, ["200120"] = 5.6, ["200121"] = 3.4,
        ["200200"] = 7.0, ["200201"] = 5.4, ["200210"] = 5.2, ["200211"] = 4.0, ["200220"] = 4.0, ["200221"] = 2.2, ["201000"] = 8.5, ["201001"] = 7.5,
        ["201010"] = 7.4, ["201011"] = 5.5, ["201020"] = 6.2, ["201021"] = 5.1, ["201100"] = 7.2, ["201101"] = 5.7, ["201110"] = 5.5, ["201111"] = 4.1,
        ["201120"] = 4.6, ["201121"] = 1.9, ["201200"] = 5.3, ["201201"] = 3.6, ["201210"] = 3.4, ["201211"] = 1.9, ["201220"] = 1.9, ["201221"] = 0.8,
        ["202001"] = 6.4, ["202011"] = 5.1, ["202021"] = 2.0, ["202101"] = 4.7, ["202111"] = 2.1, ["202121"] = 1.1, ["202201"] = 2.4, ["202211"] = 0.9,
        ["202221"] = 0.4, ["210000"] = 8.8, ["210001"] = 7.5, ["210010"] = 7.3, ["210011"] = 5.3, ["210020"] = 6.0, ["210021"] = 5.0, ["210100"] = 7.3,
        ["210101"] = 5.5, ["210110"] = 5.9, ["210111"] = 4.0, ["210120"] = 4.1, ["210121"] = 2.0, ["210200"] = 5.4, ["210201"] = 4.3, ["210210"] = 4.5,
        ["210211"] = 2.2, ["210220"] = 2.0, ["210221"] = 1.1, ["211000"] = 7.5, ["211001"] = 5.5, ["211010"] = 5.8, ["211011"] = 4.5, ["211020"] = 4.0,
        ["211021"] = 2.1, ["211100"] = 6.1, ["211101"] = 5.1, ["211110"] = 4.8, ["211111"] = 1.8, ["211120"] = 2.0, ["211121"] = 0.9, ["211200"] = 4.6,
        ["211201"] = 1.8, ["211210"] = 1.7, ["211211"] = 0.7, ["211220"] = 0.8, ["211221"] = 0.2, ["212001"] = 5.3, ["212011"] = 2.4, ["212021"] = 1.4,
        ["212101"] = 2.4, ["212111"] = 1.2, ["212121"] = 0.5, ["212201"] = 1.0, ["212211"] = 0.3, ["212221"] = 0.1,
    };

    // Highest-severity vectors per EQ level (max_composed.js).
    private static readonly string[][] Eq1Max = [["AV:N/PR:N/UI:N/"], ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"], ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"]];
    private static readonly string[][] Eq2Max = [["AC:L/AT:N/"], ["AC:H/AT:N/", "AC:L/AT:P/"]];
    private static readonly Dictionary<(int Eq3, int Eq6), string[]> Eq3Eq6Max = new()
    {
        [(0, 0)] = ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
        [(0, 1)] = ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        [(1, 0)] = ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
        [(1, 1)] = ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"],
        [(2, 1)] = ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
    };
    private static readonly string[][] Eq4Max = [["SC:H/SI:S/SA:S/"], ["SC:H/SI:H/SA:H/"], ["SC:L/SI:L/SA:L/"]];
    private static readonly string[][] Eq5Max = [["E:A/"], ["E:P/"], ["E:U/"]];

    // Max severity distances per EQ level, +1 (max_severity.js).
    private static readonly int[] Eq1Depth = [1, 4, 5];
    private static readonly int[] Eq2Depth = [1, 2];
    private static readonly Dictionary<(int Eq3, int Eq6), int> Eq3Eq6Depth = new() { [(0, 0)] = 7, [(0, 1)] = 6, [(1, 0)] = 8, [(1, 1)] = 8, [(2, 1)] = 10 };
    private static readonly int[] Eq4Depth = [6, 5, 4];

    private static readonly Dictionary<string, Dictionary<string, double>> Levels = new(StringComparer.Ordinal)
    {
        ["AV"] = new(StringComparer.Ordinal) { ["N"] = 0.0, ["A"] = 0.1, ["L"] = 0.2, ["P"] = 0.3 },
        ["PR"] = new(StringComparer.Ordinal) { ["N"] = 0.0, ["L"] = 0.1, ["H"] = 0.2 },
        ["UI"] = new(StringComparer.Ordinal) { ["N"] = 0.0, ["P"] = 0.1, ["A"] = 0.2 },
        ["AC"] = new(StringComparer.Ordinal) { ["L"] = 0.0, ["H"] = 0.1 },
        ["AT"] = new(StringComparer.Ordinal) { ["N"] = 0.0, ["P"] = 0.1 },
        ["VC"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["L"] = 0.1, ["N"] = 0.2 },
        ["VI"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["L"] = 0.1, ["N"] = 0.2 },
        ["VA"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["L"] = 0.1, ["N"] = 0.2 },
        ["SC"] = new(StringComparer.Ordinal) { ["H"] = 0.1, ["L"] = 0.2, ["N"] = 0.3 },
        ["SI"] = new(StringComparer.Ordinal) { ["S"] = 0.0, ["H"] = 0.1, ["L"] = 0.2, ["N"] = 0.3 },
        ["SA"] = new(StringComparer.Ordinal) { ["S"] = 0.0, ["H"] = 0.1, ["L"] = 0.2, ["N"] = 0.3 },
        ["CR"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["M"] = 0.1, ["L"] = 0.2 },
        ["IR"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["M"] = 0.1, ["L"] = 0.2 },
        ["AR"] = new(StringComparer.Ordinal) { ["H"] = 0.0, ["M"] = 0.1, ["L"] = 0.2 },
    };

    private static readonly string[] DistanceMetrics = ["AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"];

    /// <summary>Parses a <c>CVSS:4.0/...</c> vector; null when malformed (unknown metric/value, duplicate, missing base metric).</summary>
    public static Dictionary<string, string>? Parse(string vector)
    {
        if (!vector.StartsWith("CVSS:4.0/", StringComparison.Ordinal))
        {
            return null;
        }

        var metrics = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in vector["CVSS:4.0/".Length..].Split('/'))
        {
            var kv = part.Split(':');
            if (kv.Length != 2 || !AllowedMetrics.TryGetValue(kv[0], out var allowed) || Array.IndexOf(allowed, kv[1]) < 0 || !metrics.TryAdd(kv[0], kv[1]))
            {
                return null;
            }
        }

        return BaseMetrics.All(metrics.ContainsKey) ? metrics : null;
    }

    /// <summary>Score (0.0-10.0, one decimal) or null for a malformed vector.</summary>
    public static double? Score(string vector) => Parse(vector) is { } m ? Score(m) : null;

    /// <summary>Effective value: threat/requirement defaults to worst case; modified metrics override base values.</summary>
    private static string M(Dictionary<string, string> sel, string metric)
    {
        var v = sel.GetValueOrDefault(metric, "X");
        if (metric == "E" && v == "X")
        {
            return "A";
        }

        if (metric is "CR" or "IR" or "AR" && v == "X")
        {
            return "H";
        }

        if (sel.TryGetValue("M" + metric, out var mod) && mod != "X")
        {
            return mod;
        }

        return v;
    }

    public static string MacroVector(Dictionary<string, string> s)
    {
        string V(string k) => M(s, k);
        int eq1 = V("AV") == "N" && V("PR") == "N" && V("UI") == "N" ? 0
            : (V("AV") == "N" || V("PR") == "N" || V("UI") == "N") && V("AV") != "P" ? 1
            : 2;
        var eq2 = V("AC") == "L" && V("AT") == "N" ? 0 : 1;
        var eq3 = V("VC") == "H" && V("VI") == "H" ? 0 : V("VC") == "H" || V("VI") == "H" || V("VA") == "H" ? 1 : 2;
        var eq4 = V("MSI") == "S" || V("MSA") == "S" ? 0 : V("SC") == "H" || V("SI") == "H" || V("SA") == "H" ? 1 : 2;
        var eq5 = V("E") switch { "A" => 0, "P" => 1, _ => 2 };
        var eq6 = (V("CR") == "H" && V("VC") == "H") || (V("IR") == "H" && V("VI") == "H") || (V("AR") == "H" && V("VA") == "H") ? 0 : 1;
        return string.Create(CultureInfo.InvariantCulture, $"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}");
    }

    private static double L(string macro) => Lookup.TryGetValue(macro, out var v) ? v : double.NaN;

    private static string Mv(int a, int b, int c, int d, int e, int f) => string.Create(CultureInfo.InvariantCulture, $"{a}{b}{c}{d}{e}{f}");

    private static Dictionary<string, string> ParseParts(string s)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in s.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split(':');
            d[kv[0]] = kv[1];
        }

        return d;
    }

    public static double Score(Dictionary<string, string> sel)
    {
        if (new[] { "VC", "VI", "VA", "SC", "SI", "SA" }.All(k => M(sel, k) == "N"))
        {
            return 0.0;
        }

        var macro = MacroVector(sel);
        var value = L(macro);
        int eq1 = macro[0] - '0', eq2 = macro[1] - '0', eq3 = macro[2] - '0', eq4 = macro[3] - '0', eq5 = macro[4] - '0', eq6 = macro[5] - '0';

        var scoreEq1Lower = L(Mv(eq1 + 1, eq2, eq3, eq4, eq5, eq6));
        var scoreEq2Lower = L(Mv(eq1, eq2 + 1, eq3, eq4, eq5, eq6));
        double scoreEq3Eq6Lower;
        if (eq3 == 0 && eq6 == 0)
        {
            // Two paths (00 -> 01, 00 -> 10): take the higher score, with the reference's NaN comparison semantics.
            var left = L(Mv(eq1, eq2, eq3, eq4, eq5, eq6 + 1));
            var right = L(Mv(eq1, eq2, eq3 + 1, eq4, eq5, eq6));
            scoreEq3Eq6Lower = left > right ? left : right;
        }
        else
        {
            scoreEq3Eq6Lower = (eq3, eq6) switch
            {
                (1, 1) or (0, 1) => L(Mv(eq1, eq2, eq3 + 1, eq4, eq5, eq6)),
                (1, 0) => L(Mv(eq1, eq2, eq3, eq4, eq5, eq6 + 1)),
                _ => L(Mv(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)),
            };
        }

        var scoreEq4Lower = L(Mv(eq1, eq2, eq3, eq4 + 1, eq5, eq6));
        var scoreEq5Lower = L(Mv(eq1, eq2, eq3, eq4, eq5 + 1, eq6));

        var maxVectors = new List<string>();
        foreach (var a in Eq1Max[eq1])
        {
            foreach (var b in Eq2Max[eq2])
            {
                foreach (var c in Eq3Eq6Max[(eq3, eq6)])
                {
                    foreach (var d in Eq4Max[eq4])
                    {
                        foreach (var e in Eq5Max[eq5])
                        {
                            maxVectors.Add(a + b + c + d + e);
                        }
                    }
                }
            }
        }

        // First max vector the scored vector does not exceed in any metric; like the reference, the last one is kept otherwise.
        var dist = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var mv in maxVectors)
        {
            var max = ParseParts(mv);
            foreach (var k in DistanceMetrics)
            {
                dist[k] = Levels[k][M(sel, k)] - Levels[k][max[k]];
            }

            if (!DistanceMetrics.Any(k => dist[k] < 0))
            {
                break;
            }
        }

        var curEq1 = dist["AV"] + dist["PR"] + dist["UI"];
        var curEq2 = dist["AC"] + dist["AT"];
        var curEq3Eq6 = dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"];
        var curEq4 = dist["SC"] + dist["SI"] + dist["SA"];

        const double step = 0.1;
        var availEq1 = value - scoreEq1Lower;
        var availEq2 = value - scoreEq2Lower;
        var availEq3Eq6 = value - scoreEq3Eq6Lower;
        var availEq4 = value - scoreEq4Lower;
        var availEq5 = value - scoreEq5Lower;

        var maxSevEq1 = Eq1Depth[eq1] * step;
        var maxSevEq2 = Eq2Depth[eq2] * step;
        var maxSevEq3Eq6 = Eq3Eq6Depth[(eq3, eq6)] * step;
        var maxSevEq4 = Eq4Depth[eq4] * step;

        var n = 0;
        double nEq1 = 0, nEq2 = 0, nEq3Eq6 = 0, nEq4 = 0, nEq5 = 0;
        if (!double.IsNaN(availEq1))
        {
            n++;
            nEq1 = availEq1 * (curEq1 / maxSevEq1);
        }

        if (!double.IsNaN(availEq2))
        {
            n++;
            nEq2 = availEq2 * (curEq2 / maxSevEq2);
        }

        if (!double.IsNaN(availEq3Eq6))
        {
            n++;
            nEq3Eq6 = availEq3Eq6 * (curEq3Eq6 / maxSevEq3Eq6);
        }

        if (!double.IsNaN(availEq4))
        {
            n++;
            nEq4 = availEq4 * (curEq4 / maxSevEq4);
        }

        if (!double.IsNaN(availEq5))
        {
            n++;
            nEq5 = availEq5 * 0;
        }

        var mean = n == 0 ? 0 : (nEq1 + nEq2 + nEq3Eq6 + nEq4 + nEq5) / n;
        value -= mean;
        value = Math.Clamp(value, 0.0, 10.0);

        // JavaScript Math.round: halves round toward +infinity.
        return Math.Floor((value * 10) + 0.5) / 10;
    }
}
