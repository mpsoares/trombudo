using System.Diagnostics;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning.Reviews;

namespace TrombaPortal.Modules.Scanning.AiFix;

internal sealed record AiFixProviderResult(
    bool Dispatched,
    bool HasReliableUsage,
    int InputTokens,
    int OutputTokens,
    string? Content,
    string? Error,
    long DurationMs);

/// <summary>
/// Single-attempt OpenAI-compatible client for Portal AI Fix.
/// Reuses the hardened <c>AiReview</c> HttpClient (SSRF guard, no redirects, no proxy, no body loggers)
/// and reports dispatch and usage reliability accurately for quota accounting.
/// </summary>
internal sealed class AiFixProvider(IHttpClientFactory factory, ProviderCredentials credentials, AiReviewOptions options,
    TrombaPortal.Infrastructure.IModuleAccess? modules = null, TrombaPortal.Infrastructure.IAiSpend? spend = null)
{
    public async Task<AiFixProviderResult> SendOnceAsync(
        AiReviewSettings settings,
        string model,
        string system,
        string message,
        CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();

        if (ct.IsCancellationRequested)
        {
            return new(false, false, 0, 0, null, "cancelled_before_dispatch", watch.ElapsedMilliseconds);
        }

        if (options.Normalize(settings.BaseUrl) != settings.BaseUrl || settings.BaseUrl == null)
        {
            return new(false, false, 0, 0, null, "provider_error", watch.ElapsedMilliseconds);
        }

        var url = settings.BaseUrl + "/chat/completions";
        if (!string.IsNullOrEmpty(settings.ApiVersionQuery))
        {
            url += "?api-version=" + Uri.EscapeDataString(settings.ApiVersionQuery);
        }

        var body = new Dictionary<string, object>
        {
            ["model"] = model,
            ["messages"] = new[]
            {
                new { role = "system", content = system },
                new { role = "user", content = message }
            },
            [settings.OutputTokenParameter] = settings.AiFixMaxOutputTokens,
            ["response_format"] = new { type = "json_object" }
        };
        if (settings.Temperature is decimal temperature)
        {
            body["temperature"] = temperature;
        }

        using var client = factory.CreateClient("AiReview");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(options.RequestTimeoutSeconds, 1, 1800)));

        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        if (settings.ApiKeyProtected != null)
        {
            try
            {
                var key = credentials.Unprotect(settings.BaseUrl, settings.ApiKeyProtected);
                var value = settings.AuthHeaderName.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
                    ? "Bearer " + key
                    : key;
                if (!request.Headers.TryAddWithoutValidation(settings.AuthHeaderName, value))
                {
                    return new(false, false, 0, 0, null, "provider_error", watch.ElapsedMilliseconds);
                }
            }
            catch (CryptographicException)
            {
                return new(false, false, 0, 0, null, "provider_error", watch.ElapsedMilliseconds);
            }
        }

        if (ct.IsCancellationRequested)
        {
            return new(false, false, 0, 0, null, "cancelled_before_dispatch", watch.ElapsedMilliseconds);
        }

        if (modules?.Allows("ai-fix") == false)
            return new(false, false, 0, 0, null, "ai_fix_disabled", watch.ElapsedMilliseconds);
        Guid? ticket = null;
        if (spend?.Reserve("fix", model, system, message, settings.AiFixMaxOutputTokens, out ticket) == false)
            return new(false, false, 0, 0, null, "byok_budget_unavailable", watch.ElapsedMilliseconds);
        var dispatched = true;
        try
        {
            using var response = await client.SendAsync(request, timeout.Token);
            var rawBytes = await response.Content.ReadAsByteArrayAsync(timeout.Token);
            using var json = ReadJson(rawBytes);

            var hasReliableUsage = false;
            var inputTokens = 0;
            var outputTokens = 0;
            if (json?.RootElement is { ValueKind: JsonValueKind.Object } root
                && root.TryGetProperty("usage", out var usage)
                && usage.ValueKind == JsonValueKind.Object
                && TryReadCount(usage, "prompt_tokens", out var p)
                && TryReadCount(usage, "completion_tokens", out var c))
            {
                if (ticket.HasValue) spend!.Settle(ticket.Value, usage);
                hasReliableUsage = true;
                inputTokens = p;
                outputTokens = c;
            }

            if (!response.IsSuccessStatusCode)
            {
                return new(dispatched, hasReliableUsage, inputTokens, outputTokens, null, "provider_error", watch.ElapsedMilliseconds);
            }

            if (json?.RootElement is not { ValueKind: JsonValueKind.Object } data
                || !data.TryGetProperty("choices", out var choices)
                || choices.ValueKind != JsonValueKind.Array
                || choices.GetArrayLength() == 0
                || choices[0].ValueKind != JsonValueKind.Object)
            {
                return new(dispatched, hasReliableUsage, inputTokens, outputTokens, null, "invalid_model_output", watch.ElapsedMilliseconds);
            }

            var choice = choices[0];
            if (choice.TryGetProperty("finish_reason", out var reason) && ReadText(reason) == "length")
            {
                return new(dispatched, hasReliableUsage, inputTokens, outputTokens, null, "output_truncated", watch.ElapsedMilliseconds);
            }

            if (!choice.TryGetProperty("message", out var msg)
                || msg.ValueKind != JsonValueKind.Object
                || !msg.TryGetProperty("content", out var content)
                || ReadText(content) is not { } text)
            {
                return new(dispatched, hasReliableUsage, inputTokens, outputTokens, null, "invalid_model_output", watch.ElapsedMilliseconds);
            }

            return new(dispatched, hasReliableUsage, inputTokens, outputTokens, text, null, watch.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(dispatched, false, 0, 0, null, "provider_timeout", watch.ElapsedMilliseconds);
        }
        catch (OperationCanceledException)
        {
            return new(dispatched, false, 0, 0, null, "client_cancelled", watch.ElapsedMilliseconds);
        }
        catch (HttpRequestException)
        {
            return new(dispatched, false, 0, 0, null, "provider_error", watch.ElapsedMilliseconds);
        }
    }

    private static bool TryReadCount(JsonElement usage, string name, out int value)
    {
        value = 0;
        if (usage.TryGetProperty(name, out var field)
            && field.ValueKind == JsonValueKind.Number
            && field.TryGetInt32(out var count)
            && count is >= 0 and <= int.MaxValue / 2)
        {
            value = count;
            return true;
        }

        return false;
    }

    private static string? ReadText(JsonElement element)
    {
        try
        {
            return element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static JsonDocument? ReadJson(byte[] bytes)
    {
        try
        {
            return JsonDocument.Parse(bytes);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
