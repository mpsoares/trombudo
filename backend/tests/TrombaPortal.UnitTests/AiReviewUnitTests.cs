using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class AiReviewUnitTests
{
    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("fe80::1")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("ff02::1")]
    [InlineData("224.0.0.1")]
    public void MetadataAndSpecialAddressesAreAlwaysBlocked(string address)
    {
        foreach (var allow in new[] { true, false })
            Assert.False(new AiReviewOptions { AllowPrivateEndpoints = allow }.Allowed(IPAddress.Parse(address), false));
    }

    [Fact]
    public void SelfHostingIsExplicitAndHttpCannotGoPublic()
    {
        var options = new AiReviewOptions();
        Assert.Null(options.Normalize("http://localhost:5000"));
        Assert.Null(options.Normalize("https://user:pass@example.org"));
        Assert.Null(options.Normalize("https://example.org/#a"));
        Assert.Null(options.Normalize("https://[::ffff:169.254.169.254]"));
        Assert.Equal("https://example.org/v1", options.Normalize("https://EXAMPLE.org/v1/"));
        foreach (var local in new[] { "127.0.0.1", "10.10.0.1", "172.31.0.1", "192.168.1.1", "100.64.1.2", "fd00::1" })
            Assert.False(options.Allowed(IPAddress.Parse(local), false));
        options.AllowPrivateEndpoints = true;
        Assert.Null(options.Normalize("http://8.8.8.8"));
        Assert.Equal("http://127.0.0.1", options.Normalize("http://127.0.0.1"));
        using var handler = options.Handler();
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseProxy);
        Assert.NotNull(handler.ConnectCallback);
        Assert.False(AiReviewOptions.ValidHeader("x\r\nfoo"));
        Assert.False(AiReviewOptions.ValidHeader("Host"));
    }

    [Fact]
    public void CredentialsAreBoundToTheProvider()
    {
        var keys = new ProviderCredentials(new EphemeralDataProtectionProvider());
        var value = keys.Protect("https://one", "test-value");
        Assert.StartsWith("dp:v1:", value);
        Assert.Equal("test-value", keys.Unprotect("https://one", value));
        Assert.Throws<CryptographicException>(() => keys.Unprotect("https://two", value));
    }

    [Theory]
    [InlineData("AKIAABCDEFGHIJKLMNOP")]
    [InlineData("AccountKey=examplekey")]
    [InlineData("Password=test-secret;")]
    [InlineData("Bearer example.token")]
    [InlineData("ghp_abcdefghijklmnopqrstuvwxyz")]
    [InlineData("eyJabcdef.aabbcc.dddd")]
    [InlineData("-----BEGIN PRIVATE KEY-----\nexample\n-----END PRIVATE KEY-----")]
    public void ScrubsSecrets(string secret)
    {
        Assert.StartsWith("[REDACTED_SECRET]", ReviewText.Scrub(secret));
        Assert.Equal("a", ReviewText.Cap("a😀", 4));
    }

    [Fact]
    public void MatchesByClosestLineThenOnlyOneRemainingPair()
    {
        static AiReviewFinding At(int line) => new() { FilePath = "A.cs", StartLine = line, CweId = "CWE-20" };
        var old = new[] { At(4), At(30), At(50) };
        var next = new[] { At(29), At(10), At(600) };
        next[1].FilePath = "a.cs";
        var matches = ReviewFindings.Match(next, old);
        Assert.Same(old[1], matches[next[0]]);
        Assert.Same(old[0], matches[next[1]]);
        Assert.Same(old[2], matches[next[2]]);
        Assert.Empty(ReviewFindings.Match([At(80), At(90)], old));
    }

    [Theory]
    [InlineData("src/Controllers/OrdersController.cs", "EnclosingMethod", true)]
    [InlineData("src/Security/AuthHelper.cs", "SecurityHelper", true)]
    [InlineData("../secret.cs", "SecurityHelper", false)]
    [InlineData("/etc/passwd", "SecurityHelper", false)]
    [InlineData("src\\Auth.cs", "SecurityHelper", false)]
    [InlineData(".env", "SecurityHelper", false)]
    [InlineData("config/.env.production", "SecurityHelper", false)]
    [InlineData("certs/signing.pem", "SecurityHelper", false)]
    [InlineData("docs/auth.md", "SecurityHelper", false)]
    [InlineData("tests/AuthHelper.cs", "SecurityHelper", false)]
    [InlineData("src/auth.spec.ts", "SecurityHelper", false)]
    [InlineData("src/AuthTests.cs", "SecurityHelper", false)]
    [InlineData("node_modules/pkg/auth.js", "SecurityHelper", false)]
    public void CodeContextPathPolicyRestrictsSensitiveAndHelperTestPaths(string path, string kind, bool expected)
    {
        Assert.Equal(expected, ReviewCodeContextPolicy.IsAllowedPath(path, kind));
    }

    [Theory]
    [InlineData(0, 1, 0.0)]
    [InlineData(1, 0, 0.0)]
    [InlineData(0, 0, null)]
    public void F1DistinguishesCompleteMissesFromNoLabelsOrPredictions(int fp, int fn, double? expected)
    {
        var result = new AiBenchmarkResult { Outcome = "Succeeded", FalsePositives = fp, FalseNegatives = fn };
        Assert.Equal(expected, BenchmarkScoring.AggregateModel("demo", [result]).F1Score);
    }

    [Fact]
    public void BenchmarkScoringIsDeterministicAndReproducible()
    {
        var expected = new[]
        {
            new BenchmarkExpectedFinding("src/Orders.cs", 20, 22, "CodeSecurity", "CWE-89"),
            new BenchmarkExpectedFinding("src/Orders.cs", 50, 52, "CodeSecurity", "CWE-285")
        };
        var predicted = new List<AiReviewFinding>
        {
            new() { FilePath = "src/orders.cs", StartLine = 25, EndLine = 25, Category = "CodeSecurity", CweId = "CWE-89" },
            new() { FilePath = "src/Orders.cs", StartLine = 21, EndLine = 21, Category = "CodeSecurity", CweId = "CWE-89" },
            new() { FilePath = "src/Orders.cs", StartLine = 80, EndLine = 81, Category = "CodeSecurity", CweId = "CWE-285" }
        };

        // Line 21 matches expected line 20..22 (TP=1); line 25 is duplicate FP; line 80 is >10 lines from 50..52 (FP + FN).
        var first = BenchmarkScoring.ScoreCase(expected, predicted);
        var second = BenchmarkScoring.ScoreCase(expected, predicted);
        Assert.Equal((1, 2, 1), first);
        Assert.Equal(first, second);

        // Negative (clean) case: zero expected, 1 predicted -> 1 FP.
        Assert.Equal((0, 1, 0), BenchmarkScoring.ScoreCase([], [predicted[0]]));
        // Clean pass: zero expected, zero predicted -> (0, 0, 0).
        Assert.Equal((0, 0, 0), BenchmarkScoring.ScoreCase([], []));

        var rows = new[]
        {
            new AiBenchmarkResult { Model = "m1", CaseId = "c1", Outcome = "Succeeded", TruePositives = 1, FalsePositives = 1, FalseNegatives = 0, LatencyMs = 100, InputTokens = 500, OutputTokens = 100, EstimatedCostUsd = 0.001m },
            new AiBenchmarkResult { Model = "m1", CaseId = "c2", Outcome = "Succeeded", TruePositives = 1, FalsePositives = 0, FalseNegatives = 1, LatencyMs = 300, InputTokens = 500, OutputTokens = 100, EstimatedCostUsd = 0.002m },
            new AiBenchmarkResult { Model = "m1", CaseId = "c3", Outcome = "Failed", ErrorReason = "provider_timeout", ExpectedCount = 1, FalseNegatives = 1, LatencyMs = 500, InputTokens = 0, OutputTokens = 0, EstimatedCostUsd = 0m }
        };
        var agg = BenchmarkScoring.AggregateModel("m1", rows);
        Assert.Equal(3, agg.TotalCases);
        Assert.Equal(2, agg.SucceededCases);
        Assert.Equal(1, agg.FailedCases);
        Assert.Equal(2, agg.TruePositives);
        Assert.Equal(1, agg.FalsePositives);
        Assert.Equal(1, agg.FalseNegatives);
        Assert.Equal(2.0 / 3.0, agg.Precision!.Value, 6);
        Assert.Equal(2.0 / 3.0, agg.Recall!.Value, 6);
        Assert.Equal(2.0 / 3.0, agg.F1Score!.Value, 6);
        Assert.Equal(300, agg.AvgLatencyMs);
        Assert.Equal(500, agg.P95LatencyMs);
        Assert.Equal(1200, agg.TotalTokens);
        Assert.Equal(0.003m, agg.EstimatedCostUsd);
    }
}
