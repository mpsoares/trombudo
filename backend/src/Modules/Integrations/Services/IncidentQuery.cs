using System.Text.RegularExpressions;
using NuGet.Versioning;

namespace TrombaPortal.Modules.Integrations.Services;

// Package input is only compared with local inventory. Only validated advisory IDs go to providers.
public sealed record IncidentQuery(string Subject, string? Package, string? Ecosystem, Func<string, bool>? Matches)
{
    public static IncidentQuery? Parse(string? input)
    {
        var text = input?.Trim() ?? "";
        if (text.Length is 0 or > 240 || text.Any(char.IsControl)) return null;
        if (AdvisoryService.IsSupported(text))
        {
            if (text.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                return new(text.ToUpperInvariant(), null, null, null);
            if (text.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase))
                return new("GHSA-" + text[5..].ToLowerInvariant(), null, null, null);
        }

        var at = text.LastIndexOf('@');
        if (at <= 0) return null;
        var name = text[..at].Trim().ToLowerInvariant();
        var colon = name.IndexOf(':');
        var ecosystem = colon < 0 ? null : name[..colon];
        if (ecosystem is not (null or "nuget" or "npm")) return null;
        name = name[(colon + 1)..];
        if (!Regex.IsMatch(name, @"\A(?:@[a-z0-9._-]+/)?[a-z0-9_][a-z0-9._-]*\z")) return null;
        var range = Regex.Replace(text[(at + 1)..].Trim(), @"\s+", " ");
        var match = ParseRange(range);
        return match is null ? null : new($"{(ecosystem is null ? "" : ecosystem + ":")}{name}@{range}", name, ecosystem, match);
    }

    // Bare versions are exact. Support interval notation and comparator sets used by GitHub.
    internal static Func<string, bool>? ParseRange(string range)
    {
        if (range.Length is 0 or > 200) return null;
        if (range == "*") return _ => true;
        if (range[0] is '[' or '(')
        {
            if (!VersionRange.TryParse(range, out var interval) || interval.IsFloating) return null;
            return value => NuGetVersion.TryParse(value, out var v) && interval.Satisfies(v);
        }

        var sets = new List<List<(string Op, NuGetVersion Version)>>();
        foreach (var alternative in range.Split("||"))
        {
            var set = new List<(string, NuGetVersion)>();
            var rest = alternative.Trim();
            while (rest.Length > 0)
            {
                var token = Regex.Match(rest, @"\A(>=|<=|>|<|=)?\s*([0-9][0-9a-zA-Z.+-]*)(?:\s*,\s*(?=\S)|\s+|\z)");
                if (!token.Success || !NuGetVersion.TryParse(token.Groups[2].Value, out var version)) return null;
                set.Add((token.Groups[1].Value, version));
                rest = rest[token.Length..];
            }
            if (set.Count == 0) return null;
            sets.Add(set);
        }
        return value => NuGetVersion.TryParse(value, out var v) && sets.Any(set => set.All(term =>
        {
            var comparison = VersionComparer.VersionRelease.Compare(v, term.Version);
            return term.Op switch
            {
                ">" => comparison > 0, ">=" => comparison >= 0,
                "<" => comparison < 0, "<=" => comparison <= 0, _ => comparison == 0
            };
        }));
    }
}
