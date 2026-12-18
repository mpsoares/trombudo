using Tromba.Advisory;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Tests.Unit;

public class SeverityTests
{
    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2)]
    [InlineData("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1)]
    [InlineData("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4)]
    [InlineData("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)]
    [InlineData("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1)]
    [InlineData("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8)]
    public void Cvss3_base_scores_match_first_calculator(string vector, double expected) => Assert.Equal(expected, Cvss3.BaseScore(vector));

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")]           // missing A
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H")]   // duplicate
    [InlineData("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]       // bad value
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1")]  // unknown metric
    [InlineData("CVSS:2.0/AV:N")]
    public void Cvss3_rejects_malformed_vectors(string vector) => Assert.Null(Cvss3.BaseScore(vector));

    [Theory]
    [InlineData(4.00001, 4.1)]
    [InlineData(4.0, 4.0)]
    [InlineData(4.02, 4.1)]
    [InlineData(4.00000000000001, 4.0)] // float artefact must not round up
    public void Cvss31_roundup(double input, double expected) => Assert.Equal(expected, Cvss3.Roundup31(input));

    [Theory]
    [InlineData(10.0, Severities.Critical)]
    [InlineData(9.0, Severities.Critical)]
    [InlineData(8.9, Severities.High)]
    [InlineData(7.0, Severities.High)]
    [InlineData(6.9, Severities.Medium)]
    [InlineData(4.0, Severities.Medium)]
    [InlineData(3.9, Severities.Low)]
    [InlineData(0.1, Severities.Low)]
    [InlineData(0.0, Severities.Unknown)]
    [InlineData(10.1, Severities.Unknown)]
    [InlineData(-1, Severities.Unknown)]
    [InlineData(double.NaN, Severities.Unknown)]
    public void Score_thresholds(double score, string expected) => Assert.Equal(expected, SeverityNormalizer.FromScore(score));

    [Theory]
    [InlineData("CRITICAL", Severities.Critical)]
    [InlineData("high", Severities.High)]
    [InlineData("Moderate", Severities.Medium)]
    [InlineData("MEDIUM", Severities.Medium)]
    [InlineData("low", Severities.Low)]
    [InlineData("none", Severities.Unknown)]
    [InlineData("", Severities.Unknown)]
    public void Qualitative_labels(string label, string expected) => Assert.Equal(expected, SeverityNormalizer.FromLabel(label));

    [Fact]
    public void Numeric_scores_parse_with_invariant_culture_only()
    {
        Assert.Equal(Severities.High, SeverityNormalizer.ParseCandidate("CVSS_V3", "7.5", "X").Normalized);
        Assert.Equal(Severities.Unknown, SeverityNormalizer.ParseCandidate("CVSS_V3", "7,5", "X").Normalized);
    }

    [Fact]
    public void Highest_severity_wins_across_cluster_and_affected_and_database_specific()
    {
        var a = new AdvisoryRecord { Id = "A", Severity = [new RawSeverity("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "A")] };
        var b = new AdvisoryRecord { Id = "B", Affected = [new RawAffected { EcosystemSeverity = "CRITICAL" }] };
        var best = SeverityNormalizer.ResolveHighest([a, b]);
        Assert.Equal(Severities.Critical, best.Normalized);
        Assert.Null(best.RawScore);
        Assert.Equal("ECOSYSTEM_SPECIFIC (B)", best.Source);
    }

    [Fact]
    public void Same_tier_tie_breaks_on_numeric_score_then_vector()
    {
        var label = new SeverityInfo { Normalized = Severities.High, Source = "x" };
        var score = new SeverityInfo { Normalized = Severities.High, RawScore = 7.1 };
        var higher = new SeverityInfo { Normalized = Severities.High, RawScore = 8.0 };
        var withVector = new SeverityInfo { Normalized = Severities.High, RawScore = 8.0, Vector = "CVSS:3.1/..." };
        Assert.True(SeverityNormalizer.IsHigher(score, label));
        Assert.True(SeverityNormalizer.IsHigher(higher, score));
        Assert.True(SeverityNormalizer.IsHigher(withVector, higher));
        Assert.False(SeverityNormalizer.IsHigher(SeverityInfo.Unknown, label));
    }

    [Fact]
    public void Cvss4_vector_is_scored_and_outranks_lower_label()
    {
        var rec = new AdvisoryRecord
        {
            Id = "V4",
            Severity = [new RawSeverity("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "V4")],
            DatabaseSeverity = "HIGH",
        };
        var best = SeverityNormalizer.ResolveHighest([rec]);
        Assert.Equal(Severities.Critical, best.Normalized);
        Assert.Equal(9.3, best.RawScore);
        Assert.Equal("CVSS_V4 (V4)", best.Source);
        Assert.Equal("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", best.Vector);
    }

    [Fact]
    public void Malformed_cvss4_vector_falls_back_to_label()
    {
        var rec = new AdvisoryRecord
        {
            Id = "V4",
            Severity = [new RawSeverity("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N", "V4")],
            DatabaseSeverity = "HIGH",
        };
        Assert.Equal(Severities.High, SeverityNormalizer.ResolveHighest([rec]).Normalized);
    }
}
