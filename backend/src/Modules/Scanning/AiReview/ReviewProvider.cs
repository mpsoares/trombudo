using System.Diagnostics;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal sealed record ProviderResult(string? Content = null, string? Error = null, int Input = 0, int Output = 0, long Duration = 0)
{
    public AiUsageLog Usage(AiReviewSettings settings, AiReview? review = null)
    {
        decimal? cost = settings.InputCostPerMillionUsd == null && settings.OutputCostPerMillionUsd == null
            ? null : decimal.Round((Input * (settings.InputCostPerMillionUsd ?? 0)
                + Output * (settings.OutputCostPerMillionUsd ?? 0)) / 1_000_000, 6);
        if (cost >= 10000) cost = null;
        return new AiUsageLog
        {
            ProjectId = review?.ProjectId, ReviewId = review?.Id,
            Model = settings.Model!, OccurredAt = DateTimeOffset.UtcNow,
            Outcome = Error == null ? "Succeeded" : "Failed",
            InputTokens = Input, OutputTokens = Output, EstimatedCostUsd = cost
        };
    }
}

internal static class ReviewMetrics
{
    private static readonly System.Diagnostics.Metrics.Counter<long> Requests = TrombaTelemetry.Meter.CreateCounter<long>("tromba.ai_review.requests");
    private static readonly System.Diagnostics.Metrics.Counter<long> Tokens = TrombaTelemetry.Meter.CreateCounter<long>("tromba.ai_review.tokens");
    private static readonly System.Diagnostics.Metrics.Histogram<double> Duration = TrombaTelemetry.Meter.CreateHistogram<double>("tromba.ai_review.duration_ms", "ms");

    public static void Request(string outcome) => Requests.Add(1, new KeyValuePair<string, object?>("outcome", outcome));
    public static void Record(ProviderResult result)
    {
        Tokens.Add(result.Input, new KeyValuePair<string, object?>("direction", "input"));
        Tokens.Add(result.Output, new KeyValuePair<string, object?>("direction", "output"));
        Duration.Record(result.Duration);
    }
}

internal sealed class ReviewProvider(IHttpClientFactory factory, ProviderCredentials credentials, AiReviewOptions options,
    TrombaPortal.Infrastructure.IModuleAccess? modules = null, TrombaPortal.Infrastructure.IAiSpend? spend = null)
{
    public async Task<ProviderResult> SendAsync(AiReviewSettings settings, string system, string message, bool probe,
        CancellationToken ct, bool recordLiveMetrics = true)
    {
        var watch = Stopwatch.StartNew();
        var input = 0;
        var output = 0;
        ProviderResult Finish(string? error, string? content = null)
        {
            var result = new ProviderResult(content, error, input, output, watch.ElapsedMilliseconds);
            if (recordLiveMetrics) ReviewMetrics.Record(result);
            return result;
        }

        if (options.Normalize(settings.BaseUrl) != settings.BaseUrl || settings.BaseUrl == null)
            return Finish("provider_rejected");
        var url = settings.BaseUrl + "/chat/completions";
        if (!string.IsNullOrEmpty(settings.ApiVersionQuery)) url += "?api-version=" + Uri.EscapeDataString(settings.ApiVersionQuery);
        var body = new Dictionary<string, object>
        {
            ["model"] = settings.Model!,
            ["messages"] = new[] { new { role = "system", content = system }, new { role = "user", content = message } },
            [settings.OutputTokenParameter] = probe ? 16 : settings.MaxOutputTokens,
            ["response_format"] = new { type = "json_object" }
        };
        if (settings.Temperature is decimal temperature) body["temperature"] = temperature;

        using var client = factory.CreateClient("AiReview");
        for (var attempt = 0; ; attempt++)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(options.RequestTimeoutSeconds, 1, 1800)));
            var wait = TimeSpan.Zero;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
                if (settings.ApiKeyProtected != null)
                {
                    var key = credentials.Unprotect(settings.BaseUrl, settings.ApiKeyProtected);
                    var value = settings.AuthHeaderName.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ? "Bearer " + key : key;
                    if (!request.Headers.TryAddWithoutValidation(settings.AuthHeaderName, value))
                        return Finish("provider_rejected");
                }

                if (modules?.Allows("ai-review") == false) return Finish("ai_review_disabled");
                Guid? ticket = null;
                if (spend?.Reserve("review", settings.Model!, system, message, probe ? 16 : settings.MaxOutputTokens, out ticket) == false)
                    return Finish("byok_budget_unavailable");
                using var response = await client.SendAsync(request, timeout.Token);
                var status = (int)response.StatusCode;
                using var json = ReadJson(await response.Content.ReadAsByteArrayAsync(timeout.Token));
                if (json?.RootElement is { ValueKind: JsonValueKind.Object } root &&
                    root.TryGetProperty("usage", out var usage) && usage.ValueKind == JsonValueKind.Object)
                {
                    if (ticket.HasValue) spend!.Settle(ticket.Value, usage);
                    input += Count(usage, "prompt_tokens");
                    output += Count(usage, "completion_tokens");
                }
                if (response.IsSuccessStatusCode)
                {
                    if (json?.RootElement is not { ValueKind: JsonValueKind.Object } data ||
                        !data.TryGetProperty("choices", out var choices) || choices.ValueKind != JsonValueKind.Array ||
                        choices.GetArrayLength() == 0 || choices[0].ValueKind != JsonValueKind.Object)
                        return Finish("invalid_model_output");
                    var choice = choices[0];
                    if (choice.TryGetProperty("finish_reason", out var reason) && Text(reason) == "length")
                        return Finish(probe ? null : "output_truncated",
                            !recordLiveMetrics && choice.TryGetProperty("message", out var partial) &&
                            partial.ValueKind == JsonValueKind.Object && partial.TryGetProperty("content", out var fragment) ? Text(fragment) : null);
                    if (!choice.TryGetProperty("message", out var msg) || msg.ValueKind != JsonValueKind.Object ||
                        !msg.TryGetProperty("content", out var content) || Text(content) is not { } text)
                        return Finish("invalid_model_output");
                    return Finish(null, text);
                }
                if (status != 429 && status < 500) return Finish("provider_rejected");
                if (attempt > 0) return Finish(status == 429 ? "provider_rate_limited" : "provider_error");
                var retry = response.Headers.RetryAfter;
                wait = retry?.Delta ?? (retry?.Date - DateTimeOffset.UtcNow) ?? TimeSpan.Zero;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return Finish("provider_timeout"); }
            catch (CryptographicException) { return Finish("provider_error"); }
            catch (HttpRequestException)
            {
                if (attempt > 0) return Finish("provider_error");
            }
            await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(wait.TotalSeconds, 0, 30)), ct);
        }
    }

    private static int Count(JsonElement usage, string name) =>
        usage.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.Number &&
        field.TryGetInt32(out var count) && count is > 0 and <= int.MaxValue / 2 ? count : 0;

    /// <summary>Null when it is not a string, or holds text that is not valid Unicode.</summary>
    private static string? Text(JsonElement element)
    {
        try { return element.ValueKind == JsonValueKind.String ? element.GetString() : null; }
        catch (InvalidOperationException) { return null; }
    }

    private static JsonDocument? ReadJson(byte[] bytes)
    {
        try { return JsonDocument.Parse(bytes); }
        catch (JsonException) { return null; }
    }
}
