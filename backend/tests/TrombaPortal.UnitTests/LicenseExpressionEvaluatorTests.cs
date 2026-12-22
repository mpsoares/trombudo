using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class LicenseExpressionEvaluatorTests
{
    [Theory]
    [InlineData("mit", "MIT")]
    [InlineData("GPL-2.0", "GPL-2.0-ONLY")]
    [InlineData("GPL-3.0", "GPL-3.0-ONLY")]
    [InlineData("LGPL-2.1+", "LGPL-2.1-OR-LATER")]
    [InlineData("GPL-2.0+", "GPL-2.0-OR-LATER")]
    [InlineData("AGPL-3.0", "AGPL-3.0-ONLY")]
    [InlineData("GPL-2.0-or-later", "GPL-2.0-OR-LATER")]
    [InlineData("Apache-2.0 with LLVM-exception", "APACHE-2.0 WITH LLVM-EXCEPTION")]
    [InlineData("MPL-2.0", "MPL-2.0")]
    public void Canonicalize_MatchesCliVectors(string input, string expected) =>
        Assert.Equal(expected, LicenseExpressionEvaluator.Canonicalize(input));

    // Vectors copied from cli/tests/Tromba.Tests/Unit/LicenseTests.cs (Policy_evaluates_spdx_leaves) so both sides agree.
    [Theory]
    [InlineData("mit", "MIT", "", true, "mit")]
    [InlineData("GPL-3.0", "GPL-3.0-only", "", true, "GPL-3.0")]
    [InlineData("GPL-2.0+", "GPL-2.0-or-later", "", true, "GPL-2.0+")]
    [InlineData("MIT OR AGPL-3.0-only", "AGPL-3.0-only", "", false, null)]
    [InlineData("MIT AND AGPL-3.0-only", "AGPL-3.0-only", "", true, "AGPL-3.0-only")]
    [InlineData("(Apache-2.0 OR MIT) AND SSPL-1.0", "SSPL-1.0", "", true, "SSPL-1.0")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only", "", true, "GPL-2.0-only WITH Classpath-exception-2.0")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only", "GPL-2.0-only WITH Classpath-exception-2.0", false, null)]
    [InlineData("GPL-3.0-only OR AGPL-3.0-only", "GPL-3.0-only,AGPL-3.0-only", "", true, "GPL-3.0-only")]
    [InlineData("((GPL-3.0))", "GPL-3.0-only", "", true, "GPL-3.0")]
    public void Evaluate_DenyAndAllowVectors_MatchCli(
        string expression,
        string denyCsv,
        string allowCsv,
        bool expectedViolates,
        string? expectedExternalId)
    {
        var denied = denyCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(LicenseExpressionEvaluator.Canonicalize)
            .ToHashSet(StringComparer.Ordinal);
        var approved = allowCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(LicenseExpressionEvaluator.Canonicalize)
            .ToHashSet(StringComparer.Ordinal);

        var outcome = LicenseExpressionEvaluator.Evaluate(
            expression,
            denied,
            approved,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

        Assert.Equal(expectedViolates, outcome.Violates);
        if (expectedViolates)
        {
            Assert.Equal(FindingSeverity.High, outcome.Severity);
            Assert.Equal(expectedExternalId, outcome.ExternalId);
        }
        else
        {
            Assert.Null(outcome.ExternalId);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("NOASSERTION")]
    [InlineData("NONE")]
    [InlineData("UNKNOWN")]
    [InlineData("UNLICENSED")]
    [InlineData("SEE LICENSE IN LICENSE.md")]
    public void Evaluate_UnknownMarkers_NeverViolate(string? license)
    {
        var denied = new HashSet<string>(StringComparer.Ordinal) { "UNKNOWN", "NOASSERTION", "NONE" };
        var review = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["UNKNOWN"] = "UNKNOWN" };

        var outcome = LicenseExpressionEvaluator.Evaluate(license, denied, new HashSet<string>(), review);
        Assert.False(outcome.Violates);
    }

    [Fact]
    public void Evaluate_DeepNestingBeyond64_TreatedAsUnknownNoFinding()
    {
        var deepParens = new string('(', 70) + "GPL-3.0-only" + new string(')', 70);
        var deepExpr = "GPL-3.0-only";
        for (var i = 0; i < 66; i++)
        {
            deepExpr = $"(MIT AND {deepExpr})";
        }

        var denied = new HashSet<string>(StringComparer.Ordinal) { "GPL-3.0-ONLY" };
        Assert.False(LicenseExpressionEvaluator.Evaluate(deepParens, denied, new HashSet<string>(), new Dictionary<string, string>()).Violates);
        Assert.False(LicenseExpressionEvaluator.Evaluate(deepExpr, denied, new HashSet<string>(), new Dictionary<string, string>()).Violates);
    }

    [Fact]
    public void Evaluate_ReviewRequired_MatchesWholeExpressionWhenNotDenied()
    {
        var denied = new HashSet<string>(StringComparer.Ordinal) { "GPL-3.0-ONLY" };
        var review = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["LGPL-2.1-only"] = "LGPL-2.1-only" };

        var reviewHit = LicenseExpressionEvaluator.Evaluate("lgpl-2.1-only", denied, new HashSet<string>(), review);
        Assert.True(reviewHit.Violates);
        Assert.Equal(FindingSeverity.Medium, reviewHit.Severity);
        Assert.Equal("LGPL-2.1-only", reviewHit.ExternalId);

        // Compound expression is NOT equal as a whole to the ReviewRequired ID.
        var compound = LicenseExpressionEvaluator.Evaluate("MIT OR LGPL-2.1-only", denied, new HashSet<string>(), review);
        Assert.False(compound.Violates);
    }
}
