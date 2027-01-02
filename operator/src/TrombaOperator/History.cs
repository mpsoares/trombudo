using System.Text.Json.Serialization;
using Npgsql;

namespace TrombaOperator;

[JsonConverter(typeof(JsonStringEnumConverter<CompanyAction>))]
public enum CompanyAction { Create, Suspend, Resume, Backup, Upgrade, Remove, Policy }

[JsonConverter(typeof(JsonStringEnumConverter<OperationResult>))]
public enum OperationResult { Running, Succeeded, Failed, Interrupted }

/// <param name="Version">Portal version that the company had or got.</param>
/// <param name="Result">Interrupted means that the tool stopped before it was done.</param>
public sealed record Operation(long Id, string Company, CompanyAction Action, string? Version, DateTimeOffset StartedAt,
    DateTimeOffset? EndedAt, OperationResult Result, string? Error);

public sealed class OperationRunningException() : Exception("Another operation of this company is still running.");

/// <summary>What the tool did. It never holds a password.</summary>
public interface IHistory
{
    /// <summary>Creates what is missing, and marks what a stopped tool left unfinished. Only once, at the start of the tool.</summary>
    Task PrepareAsync(CancellationToken ct);

    /// <exception cref="OperationRunningException">Only one operation of a company runs at a time.</exception>
    Task<Operation> StartAsync(string company, CompanyAction action, string? version, CancellationToken ct, Guid? rollout = null);

    Task EndAsync(long id, string? error, CancellationToken ct);

    /// <summary>The newest operation of every company.</summary>
    Task<IReadOnlyList<Operation>> LatestAsync(CancellationToken ct);

    /// <summary>Newest first.</summary>
    Task<IReadOnlyList<Operation>> OfAsync(string company, CancellationToken ct);
}

public sealed partial class PostgresHistory(ManagementSettings settings) : IHistory, IRolloutStore, IAsyncDisposable
{
    private const string Database = "tromba_operator";
    private const string Columns = "id, company, action, version, started_at, ended_at, result, error";
    private readonly NpgsqlDataSource source = NpgsqlDataSource.Create(settings.ConnectionString(Database));

    public async Task PrepareAsync(CancellationToken ct)
    {
        await using (var server = NpgsqlDataSource.Create(settings.ConnectionString("postgres")))
        {
            await using var exists = server.CreateCommand("SELECT 1 FROM pg_database WHERE datname = $1");
            exists.Parameters.AddWithValue(Database);
            if (await exists.ExecuteScalarAsync(ct) is null)
            {
                await using var create = server.CreateCommand($"CREATE DATABASE {Database}");
                await create.ExecuteNonQueryAsync(ct);
            }
            // The database users of the companies are on the same server.
            await using var close = server.CreateCommand($"REVOKE ALL ON DATABASE {Database} FROM PUBLIC");
            await close.ExecuteNonQueryAsync(ct);
        }
        // The index allows one unfinished operation per company.
        await using var schema = source.CreateCommand("""
            CREATE TABLE IF NOT EXISTS operator_access_audit (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                event jsonb NOT NULL);
            CREATE TABLE IF NOT EXISTS operations (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                company text NOT NULL,
                action text NOT NULL,
                version text,
                started_at timestamptz NOT NULL DEFAULT now(),
                ended_at timestamptz,
                result text NOT NULL DEFAULT 'Running',
                error text);
            CREATE TABLE IF NOT EXISTS upgrade_plans (
                id uuid PRIMARY KEY,
                created_at timestamptz NOT NULL DEFAULT now(),
                document jsonb NOT NULL);
            ALTER TABLE operations ADD COLUMN IF NOT EXISTS rollout_id uuid REFERENCES upgrade_plans(id);
            CREATE UNIQUE INDEX IF NOT EXISTS rollout_once ON operations (rollout_id, company) WHERE rollout_id IS NOT NULL;
            CREATE UNIQUE INDEX IF NOT EXISTS operations_running ON operations (company) WHERE ended_at IS NULL;
            CREATE INDEX IF NOT EXISTS operations_company ON operations (company, id DESC);
            UPDATE operations SET ended_at = now(), result = 'Interrupted' WHERE ended_at IS NULL;
            """);
        await schema.ExecuteNonQueryAsync(ct);
    }

    public async Task<Operation> StartAsync(string company, CompanyAction action, string? version, CancellationToken ct, Guid? rollout = null)
    {
        try
        {
            return (await QueryAsync($"INSERT INTO operations (company, action, version, rollout_id) VALUES ($1, $2, $3, $4) RETURNING {Columns}",
                ct, company, action.ToString(), version ?? (object)DBNull.Value, rollout ?? (object)DBNull.Value)).Single();
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new OperationRunningException();
        }
    }

    public Task EndAsync(long id, string? error, CancellationToken ct) => QueryAsync(
        $"UPDATE operations SET ended_at = now(), result = $2, error = $3 WHERE id = $1 RETURNING {Columns}",
        ct, id, (error is null ? OperationResult.Succeeded : OperationResult.Failed).ToString(), error ?? (object)DBNull.Value);

    public Task<IReadOnlyList<Operation>> LatestAsync(CancellationToken ct) =>
        QueryAsync($"SELECT DISTINCT ON (company) {Columns} FROM operations ORDER BY company, id DESC", ct);

    public Task<IReadOnlyList<Operation>> OfAsync(string company, CancellationToken ct) =>
        QueryAsync($"SELECT {Columns} FROM operations WHERE company = $1 ORDER BY id DESC LIMIT 50", ct, company);

    private async Task<IReadOnlyList<Operation>> QueryAsync(string sql, CancellationToken ct, params object[] parameters)
    {
        await using var command = source.CreateCommand(sql);
        foreach (var parameter in parameters) command.Parameters.Add(new NpgsqlParameter { Value = parameter });
        await using var reader = await command.ExecuteReaderAsync(ct);
        var operations = new List<Operation>();
        while (await reader.ReadAsync(ct))
        {
            operations.Add(new(reader.GetInt64(0), reader.GetString(1), Enum.Parse<CompanyAction>(reader.GetString(2)),
                reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetFieldValue<DateTimeOffset>(4),
                reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5), Enum.Parse<OperationResult>(reader.GetString(6)),
                reader.IsDBNull(7) ? null : reader.GetString(7)));
        }
        return operations;
    }

    public ValueTask DisposeAsync() => source.DisposeAsync();
}
