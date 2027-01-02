using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace TrombaOperator;

public sealed record StripePeriod(string SubscriptionId, bool Live, string Plan, string Status,
    DateTimeOffset Start, DateTimeOffset Until)
{
    public DateTimeOffset GraceEnd => Until.AddDays(7);

    public string State(DateTimeOffset now) => now >= GraceEnd ? "Expired" :
        now >= Until || Status is not ("active" or "trialing") ? "Grace" :
        Status == "trialing" ? "Trial" : "Active";

    public string? Proposal(DateTimeOffset now) => State(now) switch
    {
        "Expired" => "Starter",
        "Grace" => null,
        _ => Plan
    };
}

public interface ISubscriptionSource
{
    bool Configured { get; }
    bool Live { get; }
    Task<StripePeriod> ReadAsync(string subscriptionId, string? eventId, CancellationToken ct);
}

public sealed class StripeReader(HttpClient client, IConfiguration config) : ISubscriptionSource
{
    private readonly string? file = config["Stripe:KeyFile"];
    private readonly Dictionary<string, string> prices = ModulePlans.Names
        .Where(plan => !string.IsNullOrWhiteSpace(config["Stripe:Prices:" + plan]))
        .ToDictionary(plan => plan, plan => config["Stripe:Prices:" + plan]!);
    public bool Live => config["Stripe:Mode"] == "Live";
    public bool Configured => !string.IsNullOrWhiteSpace(file) && prices.Count > 0 &&
        prices.Values.Distinct().Count() == prices.Count && config["Stripe:Mode"] is "Test" or "Live" &&
        !(Live && config["OPERATOR_MODE"] == "Compose");

    private static bool ValidId(string? id, string prefix) => id is { Length: <= 255 } &&
        id.StartsWith(prefix, StringComparison.Ordinal) && id.Length > prefix.Length &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c == '_');

    private static ManagementException Invalid() => ManagementException.Conflict(
        "Stripe did not confirm the event, subscription, mode or configured price.");

    private async Task<JsonElement> GetAsync(string path, string key, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.stripe.com/v1/" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.ASCII.GetBytes(key + ":")));
        request.Headers.Add("Stripe-Version", "2025-03-31.basil");
        using var response = await client.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            throw new ManagementException(502, "Stripe lookup failed. Check IDs, read permissions and provider availability.");
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        if (json.GetProperty("livemode").GetBoolean() != Live) throw Invalid();
        return json;
    }

    public async Task<StripePeriod> ReadAsync(string subscriptionId, string? eventId, CancellationToken ct)
    {
        if (!Configured) throw ManagementException.Conflict("Configure restricted Stripe read access and plan prices.");
        if (!ValidId(subscriptionId, "sub_") || eventId != null && !ValidId(eventId, "evt_")) throw Invalid();
        try
        {
            var key = (await File.ReadAllTextAsync(file!, ct)).Trim();
            if (!ValidId(key, Live ? "rk_live_" : "rk_test_")) throw Invalid();
            if (eventId != null)
            {
                var evt = await GetAsync("events/" + eventId, key, ct);
                var entity = evt.GetProperty("data").GetProperty("object");
                if (evt.GetProperty("id").GetString() != eventId ||
                    evt.GetProperty("type").GetString()?.StartsWith("customer.subscription.", StringComparison.Ordinal) != true ||
                    entity.GetProperty("object").GetString() != "subscription" ||
                    entity.GetProperty("id").GetString() != subscriptionId) throw Invalid();
            }

            // An event can arrive late. Its historical fields never determine today's access.
            var sub = await GetAsync("subscriptions/" + subscriptionId, key, ct);
            if (sub.GetProperty("id").GetString() != subscriptionId || sub.GetProperty("object").GetString() != "subscription")
                throw Invalid();
            var items = sub.GetProperty("items");
            var data = items.GetProperty("data");
            if (items.GetProperty("has_more").GetBoolean() || data.GetArrayLength() != 1) throw Invalid();
            var item = data[0];
            var price = item.GetProperty("price").GetProperty("id").GetString();
            var plan = prices.SingleOrDefault(p => p.Value == price).Key ?? throw Invalid();
            var status = sub.GetProperty("status").GetString();
            static DateTimeOffset At(JsonElement obj, string property) =>
                DateTimeOffset.FromUnixTimeSeconds(obj.GetProperty(property).GetInt64());
            var start = At(item, "current_period_start");
            var until = status switch
            {
                "trialing" => At(sub, "trial_end"),
                "active" => At(item, "current_period_end"),
                "canceled" or "incomplete_expired" => At(sub, "ended_at"),
                "past_due" or "unpaid" or "paused" or "incomplete" => start,
                _ => throw Invalid()
            };
            if (sub.TryGetProperty("cancel_at", out var cancel) && cancel.ValueKind == JsonValueKind.Number &&
                At(sub, "cancel_at") < until) until = At(sub, "cancel_at");
            if (until > DateTimeOffset.MaxValue.AddDays(-7) ||
                status is "active" or "trialing" && until <= start) throw Invalid();
            return new(subscriptionId, Live, plan, status, start, until);
        }
        catch (Exception ex) when (ex is KeyNotFoundException or JsonException or InvalidOperationException or
            FormatException or ArgumentOutOfRangeException or NotSupportedException)
        {
            throw Invalid();
        }
    }
}
