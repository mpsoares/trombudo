using System.Globalization;
using Tromba.Advisory;
using Tromba.Model;

namespace Tromba.Engine;

public static class SeverityNormalizer
{
    public static string FromScore(double score)
    {
        if (double.IsNaN(score) || double.IsInfinity(score)) return Severities.Unknown;
        if (score is >= 9.0 and <= 10.0) return Severities.Critical;
        if (score is >= 7.0 and < 9.0) return Severities.High;
        if (score is >= 4.0 and < 7.0) return Severities.Medium;
        if (score is >= 0.1 and < 4.0) return Severities.Low;
        return Severities.Unknown; // 0.0 and out-of-range
    }

    public static string FromLabel(string? label) => (label ?? "").Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => Severities.Critical,
        "HIGH" => Severities.High,
        "MEDIUM" or "MODERATE" => Severities.Medium,
        "LOW" => Severities.Low,
        _ => Severities.Unknown,
    };

    /// <summary>Parses one CVSS vector, numeric base score, or qualitative label into a severity candidate.</summary>
    public static SeverityInfo ParseCandidate(string type, string scoreOrVector, string recordId)
    {
        var raw = scoreOrVector.Trim();
        if (raw.Length == 0)
        {
            return SeverityInfo.Unknown;
        }

        if (raw.StartsWith("CVSS:4.0/", StringComparison.Ordinal))
        {
            var score4 = Cvss4.Score(raw);
            if (score4 is null)
            {
                return SeverityInfo.Unknown;
            }

            var sc4 = Round1(score4.Value);
            var norm4 = FromScore(sc4);
            return norm4 == Severities.Unknown
                ? SeverityInfo.Unknown
                : new SeverityInfo { Normalized = norm4, RawScore = sc4, Vector = raw, Source = FormatSource("CVSS_V4", recordId) };
        }

        if (raw.StartsWith("CVSS:3.", StringComparison.Ordinal))
        {
            var score = Cvss3.BaseScore(raw);
            if (score is null)
            {
                return SeverityInfo.Unknown;
            }

            var sc = Round1(score.Value);
            var norm = FromScore(sc);
            return norm == Severities.Unknown
                ? SeverityInfo.Unknown
                : new SeverityInfo { Normalized = norm, RawScore = sc, Vector = raw, Source = FormatSource("CVSS_V3", recordId) };
        }

        var upperType = type.Trim().ToUpperInvariant();
        if (upperType is "" or "CVSS_V3" or "CVSS_V4"
            && double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var num))
        {
            var sc = Round1(num);
            var norm = FromScore(sc);
            return norm == Severities.Unknown
                ? SeverityInfo.Unknown
                : new SeverityInfo { Normalized = norm, RawScore = sc, Source = FormatSource(upperType, recordId) };
        }

        var q = FromLabel(raw);
        return q == Severities.Unknown ? SeverityInfo.Unknown : new SeverityInfo { Normalized = q, Source = FormatSource(upperType, recordId) };
    }

    /// <summary>Highest severity across all candidates (top-level, affected, database/ecosystem-specific) of a merged cluster.</summary>
    public static SeverityInfo ResolveHighest(IEnumerable<AdvisoryRecord> records)
    {
        var best = SeverityInfo.Unknown;
        void Consider(SeverityInfo c)
        {
            if (IsHigher(c, best))
            {
                best = c;
            }
        }

        var recs = records as IReadOnlyCollection<AdvisoryRecord> ?? records.ToList();
        // OpenSSF malicious-packages (OSV "MAL-" ids): installing the package is the compromise, whatever CVSS says.
        if (recs.FirstOrDefault(r => IsMalicious(r.Id)) is { } mal)
        {
            return new SeverityInfo { Normalized = Severities.Critical, Source = FormatSource("MALICIOUS_PACKAGE", mal.Id) };
        }

        foreach (var rec in recs)
        {
            foreach (var s in rec.Severity) Consider(ParseCandidate(s.Type, s.Score, rec.Id));
            if (!string.IsNullOrEmpty(rec.DatabaseSeverity)) Consider(ParseCandidate("database_specific", rec.DatabaseSeverity, rec.Id));
            foreach (var af in rec.Affected)
            {
                foreach (var s in af.Severity) Consider(ParseCandidate(s.Type, s.Score, rec.Id));
                if (!string.IsNullOrEmpty(af.DatabaseSeverity)) Consider(ParseCandidate("database_specific", af.DatabaseSeverity, rec.Id));
                if (!string.IsNullOrEmpty(af.EcosystemSeverity)) Consider(ParseCandidate("ecosystem_specific", af.EcosystemSeverity, rec.Id));
            }
        }

        return best;
    }

    /// <summary>OSV malicious-package advisory id (OpenSSF malicious-packages feed).</summary>
    public static bool IsMalicious(string? id) => id is not null && id.Trim().StartsWith("MAL-", StringComparison.OrdinalIgnoreCase);

    /// <summary>Tier first; within a tier prefer numeric score, higher score, presence of vector, then ordinal vector/source.</summary>
    internal static bool IsHigher(SeverityInfo a, SeverityInfo b)
    {
        if (a.Normalized == Severities.Unknown) return false;
        if (b.Normalized == Severities.Unknown) return true;
        var ra = Severities.Rank(a.Normalized);
        var rb = Severities.Rank(b.Normalized);
        if (ra != rb) return ra > rb;
        if (a.RawScore.HasValue != b.RawScore.HasValue) return a.RawScore.HasValue;
        if (a.RawScore.HasValue && b.RawScore.HasValue && a.RawScore.Value != b.RawScore.Value) return a.RawScore.Value > b.RawScore.Value;
        var av = a.Vector ?? "";
        var bv = b.Vector ?? "";
        if ((av.Length > 0) != (bv.Length > 0)) return av.Length > 0;
        if (av != bv) return string.CompareOrdinal(av, bv) < 0;
        return string.CompareOrdinal(a.Source ?? "", b.Source ?? "") < 0;
    }

    private static string FormatSource(string type, string recordId) =>
        type.Length > 0 && recordId.Length > 0 ? $"{type} ({recordId})" : type.Length > 0 ? type : recordId;

    internal static double Round1(double v) => Math.Round(v * 10, MidpointRounding.AwayFromZero) / 10;
}
