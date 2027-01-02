using System.Text.Json;

namespace TrombaOperator;

public interface IRolloutStore
{
    Task AddAsync(UpgradePlan plan, CancellationToken ct);
    Task<IReadOnlyList<UpgradePlan>> PlansAsync(Guid? id, CancellationToken ct);
    Task<IReadOnlyList<Operation>> AttemptsAsync(Guid id, CancellationToken ct);
}

public sealed partial class PostgresHistory
{
    public async Task AddAsync(UpgradePlan plan, CancellationToken ct)
    {
        await using var command = source.CreateCommand("INSERT INTO upgrade_plans (id, document) VALUES ($1, $2::jsonb)");
        command.Parameters.AddWithValue(plan.Id);
        command.Parameters.AddWithValue(JsonSerializer.Serialize(plan));
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<UpgradePlan>> PlansAsync(Guid? id, CancellationToken ct)
    {
        await using var command = source.CreateCommand(id == null
            ? "SELECT document FROM upgrade_plans ORDER BY created_at DESC LIMIT 20"
            : "SELECT document FROM upgrade_plans WHERE id = $1");
        if (id.HasValue) command.Parameters.AddWithValue(id.Value);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var plans = new List<UpgradePlan>();
        while (await reader.ReadAsync(ct)) plans.Add(JsonSerializer.Deserialize<UpgradePlan>(reader.GetString(0))!);
        return plans;
    }

    public Task<IReadOnlyList<Operation>> AttemptsAsync(Guid id, CancellationToken ct) =>
        QueryAsync($"SELECT {Columns} FROM operations WHERE rollout_id = $1", ct, id);
}
