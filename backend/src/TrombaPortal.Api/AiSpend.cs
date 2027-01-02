using System.Text;
using System.Text.Json;
using TrombaPortal.Infrastructure;

namespace TrombaPortal.Api;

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

public sealed record CostMonth(string Month, string Workload, long Tokens, decimal EstimatedEur, decimal ReservedEur,
    int Unconfirmed, decimal ForecastEur, int AlertPercent);

public sealed class AiSpend(InstallationPolicy policy, TimeProvider clock, ILogger<AiSpend> logger) : IAiSpend
{
    public sealed record Hold(string Month, string Workload, ModelPrice Rate, long Revision,
        long Tokens, decimal Amount);
    public sealed class Totals
    {
        public long Tokens { get; set; }
        public decimal Cost { get; set; }
        public int Alert { get; set; }
    }
    public sealed class Ledger
    {
        public Dictionary<Guid, Hold> Pending { get; init; } = [];
        public Dictionary<string, Totals> Months { get; init; } = [];
    }

    private readonly object gate = new();
    private readonly string file = policy.CachePath + ".ai.json";
    private Ledger Load() => File.Exists(file) ? JsonSerializer.Deserialize<Ledger>(File.ReadAllText(file))
        ?? throw new JsonException() : new();

    private void Save(Ledger data)
    {
        using (var stream = new FileStream(file + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(stream, data);
            stream.Flush(true);
        }
        File.Move(file + ".tmp", file, true);
    }

    public bool Reserve(string workload, string model, string system, string message, int maxOutput, out Guid? id)
    {
        id = null;
        if (!policy.Managed) return true;
        lock (gate)
        {
            var current = policy.Refresh();
            if (policy.LocalDevelopment && current is { Budget: null } && workload is "review" or "fix" &&
                current.Modules?.Contains("ai-" + workload) == true)
                return true; // Keep existing portal limits until the first local BYOK allocation.
            var month = clock.GetUtcNow().ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture);
            if (current?.Budget is not { Paused: false } budget || budget.Month != month || maxOutput < 1 ||
                workload is not ("review" or "fix") || current.Modules?.Contains("ai-" + workload) != true ||
                budget.Prices.FirstOrDefault(p => p.Model == model) is not { } rate) return false;

            var tokens = workload == "fix" ? budget.FixTokens : budget.ReviewTokens;
            var euros = workload == "fix" ? budget.FixEur : budget.ReviewEur;
            // Conservative estimate includes both UTF-8 prompts and message framing.
            long input = 256L + Encoding.UTF8.GetByteCount(system) + Encoding.UTF8.GetByteCount(message);
            var amount = (input * rate.Input + maxOutput * rate.Output) / 1_000_000m;
            try
            {
                var data = Load();
                var key = month + "/" + workload;
                if (!data.Months.TryGetValue(key, out var totals)) data.Months[key] = totals = new();
                var holds = data.Pending.Values.Where(h => h.Month == month && h.Workload == workload).ToArray();
                var tokenTotal = totals.Tokens + holds.Sum(h => h.Tokens) + input + maxOutput;
                var euroTotal = totals.Cost + holds.Sum(h => h.Amount) + amount;
                if (tokenTotal > tokens || euroTotal > euros) return false;
                var ticket = Guid.NewGuid();
                data.Pending[ticket] = new(month, workload, rate, current.Revision, input + maxOutput, amount);
                var percent = Math.Max(100m * tokenTotal / tokens, 100m * euroTotal / euros);
                var previous = totals.Alert;
                foreach (var level in new[] { 70, 90, 100 })
                    if (percent >= level) totals.Alert = Math.Max(level, totals.Alert);
                Save(data);
                foreach (var level in new[] { 70, 90, 100 })
                    if (previous < level && totals.Alert >= level)
                        logger.LogWarning("BYOK budget including reservations reached {Percent}% for {Period}", level, key);
                id = ticket;
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                logger.LogError("BYOK ledger unavailable. Provider request denied.");
                return false;
            }
        }
    }

    private static bool Count(JsonElement value, string name, out int tokens)
    {
        tokens = 0;
        return value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var item)
            && item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out tokens) && tokens >= 0;
    }

    public void Settle(Guid id, JsonElement usage)
    {
        if (!Count(usage, "prompt_tokens", out var input) || input == 0 ||
            !Count(usage, "completion_tokens", out var output)) return;
        var cached = 0;
        if (usage.TryGetProperty("prompt_tokens_details", out var details) &&
            details.ValueKind == JsonValueKind.Object && details.TryGetProperty("cached_tokens", out _) &&
            (!Count(details, "cached_tokens", out cached) || cached > input)) return;
        lock (gate)
        {
            try
            {
                var data = Load();
                if (!data.Pending.Remove(id, out var hold)) return;
                var totals = data.Months[hold.Month + "/" + hold.Workload];
                totals.Tokens += (long)input + output;
                totals.Cost += ((input - cached) * hold.Rate.Input + cached * hold.Rate.Cached +
                    output * hold.Rate.Output) / 1_000_000m;
                Save(data);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                logger.LogError("BYOK settlement unavailable. Reservation retained.");
            }
        }
    }

    public CostMonth[] History()
    {
        if (!policy.Managed) return [];
        lock (gate)
        {
            var data = Load();
            var now = clock.GetUtcNow();
            return data.Months.OrderByDescending(m => m.Key).Take(24).Select(pair =>
            {
                var key = pair.Key.Split('/');
                var held = data.Pending.Values.Where(h => h.Month == key[0] && h.Workload == key[1]).ToArray();
                var cost = pair.Value.Cost;
                var forecast = key[0] == now.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture)
                    ? cost * DateTime.DaysInMonth(now.Year, now.Month) / now.Day : cost;
                return new CostMonth(key[0], key[1], pair.Value.Tokens, cost, held.Sum(h => h.Amount),
                    held.Length, forecast, pair.Value.Alert);
            }).ToArray();
        }
    }
}
