using System.Text.Json;

namespace TrombaOperator;

public sealed class UsageReader(HttpClient client, IConfiguration config)
{
    public async Task<ResourceUsage?> ReadAsync(string installation, bool compose, CancellationToken ct)
    {
        var section = config.GetSection($"QuotaReaders:{installation}");
        if (section["Key"] is not { Length: >= 32 } key) return null;
        if (!Uri.TryCreate(compose ? "http://backend:8080" : section["Origin"], UriKind.Absolute, out var origin)
            || !compose && origin.Scheme != Uri.UriSchemeHttps) return null;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, "/internal/operator/usage"));
        request.Headers.Add("X-Quota-Key", key);
        try
        {
            using var response = await client.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;
            var usage = await response.Content.ReadFromJsonAsync<ResourceUsage>(ct);
            return usage?.Installation == installation ? usage : null;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException or JsonException)
        {
            return null;
        }
    }
}
