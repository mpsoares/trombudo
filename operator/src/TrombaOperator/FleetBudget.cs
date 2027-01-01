using System.Text.Json;

namespace TrombaOperator;

public sealed record ModelPrice(string Model, decimal Input, decimal Cached, decimal Output);

public sealed record AiBudget(string Month, bool Paused, long ReviewTokens, decimal ReviewEur, long FixTokens,
    decimal FixEur, ModelPrice[] Prices)
{
    public bool Valid() => DateTime.TryParseExact(Month, "yyyy-MM", System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.None, out _) &&
        ReviewEur is >= 0 and <= 100000000 && FixEur is >= 0 and <= 100000000 &&
        ReviewTokens is >= 0 and <= 1000000000000 && FixTokens is >= 0 and <= 1000000000000 &&
        Prices is { Length: > 0 and <= 32 } && Prices.All(p => p != null && !string.IsNullOrWhiteSpace(p.Model)
            && p.Model.Length <= 160 && p.Model.Trim() == p.Model && !p.Model.Any(char.IsControl)
            && p.Input is > 0 and <= 1000000 && p.Output is > 0 and <= 1000000 && p.Cached >= 0 && p.Cached <= p.Input)
        && Prices.Select(p => p.Model).Distinct(StringComparer.Ordinal).Count() == Prices.Length;
}

public sealed record FleetSummary(string Month, decimal LimitEur, decimal ReservedEur, int Installations);

public sealed class FleetBudget(AccessSettings settings, IConfiguration config, TimeProvider clock)
{
    private readonly object gate = new();
    private readonly decimal limit = config.GetValue<decimal>("AI_FLEET_EUR");
    private readonly string file = Path.Combine(settings.AuditFolder, "byok-reservations.json");
    private string Month => clock.GetUtcNow().ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture);

    private Dictionary<string, Dictionary<string, decimal>> Load() =>
        File.Exists(file) ? JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, decimal>>>(
            File.ReadAllText(file)) ?? throw new JsonException() : new();

    public FleetSummary[] Summary()
    {
        lock (gate)
        {
            var months = Load();
            months.TryAdd(Month, []);
            return months.OrderByDescending(m => m.Key).Take(12)
                .Select(m => new FleetSummary(m.Key, limit, m.Value.Values.Sum(), m.Value.Count / 2)).ToArray();
        }
    }

    // One writer per Operator. Never release a reservation in its UTC month, including on deployment failure.
    public void Reserve(TenantPolicy policy, string? namespaceUid = null)
    {
        if (policy.Budget is not { Paused: false } budget) return;
        lock (gate)
        {
            var month = Month;
            if (!budget.Valid() || budget.Month != month)
                throw ManagementException.Conflict("Select the current UTC month and valid BYOK prices.");
            var months = Load();
            if (!months.TryGetValue(month, out var grants)) months[month] = grants = [];
            var installation = namespaceUid == null ? policy.Installation : policy.Installation + "/" + namespaceUid;
            var review = installation + "/review";
            var fix = installation + "/fix";
            if (grants.GetValueOrDefault(review) >= budget.ReviewEur && grants.GetValueOrDefault(fix) >= budget.FixEur) return;
            grants[review] = Math.Max(grants.GetValueOrDefault(review), budget.ReviewEur);
            grants[fix] = Math.Max(grants.GetValueOrDefault(fix), budget.FixEur);
            if (grants.Values.Sum() > limit)
                throw ManagementException.Conflict("Insufficient unreserved EUR in the monthly fleet limit.");
            using (var stream = new FileStream(file + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, months);
                stream.Flush(true);
            }
            File.Move(file + ".tmp", file, true);
        }
    }
}
