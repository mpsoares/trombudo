using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TrombaPortal.Api.Observability;
using TrombaPortal.Infrastructure.Observability;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class ObservabilityTests
{
    [Fact]
    public void SecretRedactor_RedactsTokensPatsApiKeysCookiesAndUrlCredentials()
    {
        const string ghToken = "ghp_1234567890abcdef1234567890";
        const string apiKey = "trmb_secret_pipeline_key_99";
        const string protectedPat = "dp:v1:CfDJ8SyntheticProtectedPayload";
        const string cookieVal = "sess_super_secret_cookie_val";
        const string bearerVal = "eyJhbGciOiJSUzI1NiJ9.synthetic.sig";
        const string basicVal = "OnN5bnRoZXRpYy1wYXQ=";

        var input = $"Authorization: Bearer {bearerVal}; Basic {basicVal}; X-Api-Key: {apiKey}; " +
                    $"gh={ghToken}; pat={protectedPat}; Cookie: tromba.session={cookieVal}; " +
                    $"url=https://admin:hunter2@dev.azure.com/org?token=abc12345&ok=1";

        var redacted = SecretRedactor.Redact(input);

        Assert.DoesNotContain(ghToken, redacted);
        Assert.DoesNotContain(apiKey, redacted);
        Assert.DoesNotContain(protectedPat, redacted);
        Assert.DoesNotContain(cookieVal, redacted);
        Assert.DoesNotContain(bearerVal, redacted);
        Assert.DoesNotContain(basicVal, redacted);
        Assert.DoesNotContain("hunter2", redacted);
        Assert.DoesNotContain("abc12345", redacted);
        Assert.Contains("[REDACTED]", redacted);
        Assert.Contains("ok=1", redacted);

        Assert.True(SecretRedactor.IsSensitiveKey("PersonalAccessToken"));
        Assert.True(SecretRedactor.IsSensitiveKey("PasswordHash"));
        Assert.True(SecretRedactor.IsSensitiveKey("X-Api-Key"));
        Assert.True(SecretRedactor.IsSensitiveKey("pat"));
        Assert.True(SecretRedactor.IsSensitiveKey("AzdoPat"));
        Assert.False(SecretRedactor.IsSensitiveKey("ProjectSlug"));
        Assert.False(SecretRedactor.IsSensitiveKey("Path"));
        Assert.False(SecretRedactor.IsSensitiveKey("RequestPath"));
        Assert.False(SecretRedactor.IsSensitiveKey("PathBase"));
        Assert.Equal("[REDACTED]", SecretRedactor.RedactKeyValue("GitHubToken", "raw-value"));
    }

    [Theory]
    [InlineData("apiKey: raw-value")]
    [InlineData("NvdApiKey=raw-value")]
    [InlineData("NVD_API_KEY=raw-value")]
    public void SecretRedactor_RedactsTheNvdKeyInText(string text)
    {
        Assert.DoesNotContain("raw-value", SecretRedactor.Redact($"Request with {text}, failed"));
        Assert.Equal("Scan by ApiKeyId=42", SecretRedactor.Redact("Scan by ApiKeyId=42"));
    }

    [Fact]
    public void RedactingJsonConsoleFormatter_EmitsJsonWithTraceIdAndRedactsSecrets()
    {
        Activity.DefaultIdFormat = ActivityIdFormat.W3C;
        using var activity = new Activity("test.op");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.Start();

        var formatter = new RedactingJsonConsoleFormatter();
        using var writer = new StringWriter();
        var scopes = new LoggerExternalScopeProvider();
        using var scope = scopes.Push(new Dictionary<string, object?>
        {
            ["ProjectSlug"] = "billing-api",
            ["JobName"] = "FeedSync",
            ["RunId"] = "run-123",
            ["PersonalAccessToken"] = "super-secret-pat"
        });

        var state = new Dictionary<string, object?>
        {
            ["Outcome"] = "Succeeded",
            ["Authorization"] = "Bearer very-secret-jwt"
        };
        var ex = new InvalidOperationException("Failed calling https://user:secretpass@host.test with ghp_99999999999999");
        var entry = new LogEntry<IReadOnlyDictionary<string, object?>>(
            LogLevel.Error,
            "TrombaPortal.Test",
            new EventId(42, "TestEvent"),
            state,
            ex,
            (_, _) => "Request failed with X-Api-Key: trmb_live_key_123456");

        formatter.Write(in entry, scopes, writer);

        var line = writer.ToString().Trim();
        Assert.DoesNotContain("super-secret-pat", line);
        Assert.DoesNotContain("very-secret-jwt", line);
        Assert.DoesNotContain("secretpass", line);
        Assert.DoesNotContain("ghp_99999999999999", line);
        Assert.DoesNotContain("trmb_live_key_123456", line);

        using var doc = JsonDocument.Parse(line);
        var root = doc.RootElement;
        Assert.Equal(activity.TraceId.ToString(), root.GetProperty("traceId").GetString());
        Assert.Equal(activity.SpanId.ToString(), root.GetProperty("spanId").GetString());
        Assert.Equal("billing-api", root.GetProperty("ProjectSlug").GetString());
        Assert.Equal("FeedSync", root.GetProperty("JobName").GetString());
        Assert.Equal("run-123", root.GetProperty("RunId").GetString());
        Assert.Equal("Succeeded", root.GetProperty("Outcome").GetString());
        Assert.Equal("[REDACTED]", root.GetProperty("PersonalAccessToken").GetString());
        Assert.Equal("[REDACTED]", root.GetProperty("Authorization").GetString());
    }

    [Fact]
    public void TrombaTelemetry_EnforcesBoundedLabelsAcrossDomainMetrics()
    {
        var recorded = new List<(string Name, Dictionary<string, object?> Tags)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == TrombaTelemetry.MeterName)
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((inst, _, tags, _) =>
            recorded.Add((inst.Name, tags.ToArray().ToDictionary(t => t.Key, t => t.Value))));
        listener.SetMeasurementEventCallback<long>((inst, _, tags, _) =>
            recorded.Add((inst.Name, tags.ToArray().ToDictionary(t => t.Key, t => t.Value))));
        listener.Start();

        TrombaTelemetry.RecordIngestDuration(42.5, "unbounded-slug-value");
        TrombaTelemetry.RecordIngestWarnings(2, "scan");
        TrombaTelemetry.RecordIngestFailure("project_not_found");
        TrombaTelemetry.RecordJobRun("UnknownJobSlug", "Succeeded", "Manual");
        TrombaTelemetry.RecordAzdoRetry("http");
        TrombaTelemetry.RecordFeedFailure("ghsa");
        TrombaTelemetry.RecordAuthRejection(403, "TrombaSession");
        TrombaTelemetry.UpdateOutboxSnapshot(12.5, new Dictionary<string, long> { ["AzureDevOps"] = 3, ["Email"] = 2 });
        TrombaTelemetry.UpdateCraSnapshot(1, 2, 3);
        listener.RecordObservableInstruments();

        var ingestDuration = recorded.Last(r => r.Name == "tromba.ingest.duration");
        Assert.Equal("failed", ingestDuration.Tags["outcome"]);

        var jobRun = recorded.Last(r => r.Name == "tromba.jobs.runs");
        Assert.Equal("Other", jobRun.Tags["job_name"]);
        Assert.Equal("Succeeded", jobRun.Tags["status"]);

        var authRej = recorded.Last(r => r.Name == "tromba.auth.rejections");
        Assert.Equal("403", authRej.Tags["status_code"]);
        Assert.Equal("session", authRej.Tags["scheme"]);

        Assert.Contains(recorded, r => r.Name == "tromba.outbox.pending_oldest_age");
        Assert.Contains(recorded, r => r.Name == "tromba.outbox.dead_letter" && Equals(r.Tags["destination"], "AzureDevOps"));
        Assert.Contains(recorded, r => r.Name == "tromba.outbox.dead_letter" && Equals(r.Tags["destination"], "Email"));
        Assert.All(["tromba.cra.open_cases", "tromba.cra.overdue_steps", "tromba.cra.unassessed_signals"], name => Assert.Contains(recorded, r => r.Name == name && r.Tags.Count == 0));
        Assert.DoesNotContain(recorded, r => r.Tags.ContainsKey("project_slug") || r.Tags.ContainsKey("user"));
    }

    [Fact]
    public void ObservabilityOptions_DisablesOtlpWhenEmptyAndSanitizesLinks()
    {
        var opts = new ObservabilityOptions { TraceSamplingRatio = 2.5 };
        Assert.Null(opts.ResolveOtlpEndpoint(null));
        Assert.Equal(1.0, opts.EffectiveSamplingRatio);
        Assert.Equal("http://otel.local:4317/", opts.ResolveOtlpEndpoint("http://otel.local:4317")?.AbsoluteUri);

        Assert.Null(ObservabilityLinksOptions.SanitizeHttpUrl("javascript:alert(1)"));
        Assert.Null(ObservabilityLinksOptions.SanitizeHttpUrl("https://user:pass@grafana.local"));
        Assert.Equal("https://grafana.local/explore", ObservabilityLinksOptions.SanitizeHttpUrl("https://grafana.local/explore"));
    }
}
