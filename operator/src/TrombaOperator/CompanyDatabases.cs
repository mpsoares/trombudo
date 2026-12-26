using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace TrombaOperator;

public interface ICompanyDatabases
{
    /// <summary>The database or its user exists.</summary>
    Task<bool> ExistsAsync(string name, CancellationToken ct);

    /// <summary>The database itself, without its user.</summary>
    Task<bool> HasDatabaseAsync(string name, CancellationToken ct);

    /// <summary>Other databases of this user, for example one that was set aside for a restore.</summary>
    Task<IReadOnlyList<string>> OthersOfAsync(string name, CancellationToken ct);

    /// <summary>Deletes the database and then its user, as far as they exist.</summary>
    Task DropAsync(string name, CancellationToken ct);

    /// <summary>Creates the user and its database, or gives the existing ones this password.</summary>
    Task EnsureAsync(string name, string password, CancellationToken ct);
}

/// <summary>Does what the SQL of the install guide does. Names come from a checked company name, so they need no quotes.</summary>
public sealed class CompanyDatabases(ManagementSettings settings) : ICompanyDatabases, IAsyncDisposable
{
    private readonly NpgsqlDataSource source = NpgsqlDataSource.Create(settings.ConnectionString("postgres"));

    public async Task<bool> ExistsAsync(string name, CancellationToken ct) =>
        await HasAsync("pg_roles WHERE rolname", name, ct) || await HasDatabaseAsync(name, ct);

    public Task<bool> HasDatabaseAsync(string name, CancellationToken ct) => HasAsync("pg_database WHERE datname", name, ct);

    public async Task<IReadOnlyList<string>> OthersOfAsync(string name, CancellationToken ct)
    {
        await using var command = source.CreateCommand(
            "SELECT datname FROM pg_database JOIN pg_roles ON pg_roles.oid = datdba WHERE rolname = $1 AND datname <> $1 ORDER BY datname");
        command.Parameters.AddWithValue(name);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var names = new List<string>();
        while (await reader.ReadAsync(ct)) names.Add(reader.GetString(0));
        return names;
    }

    public async Task DropAsync(string name, CancellationToken ct)
    {
        // Without FORCE: an open connection means that somebody still uses it.
        await RunAsync($"DROP DATABASE IF EXISTS {name}", ct);
        await RunAsync($"DROP ROLE IF EXISTS {name}", ct);
    }

    public async Task EnsureAsync(string name, string password, CancellationToken ct)
    {
        var verb = await HasAsync("pg_roles WHERE rolname", name, ct) ? "ALTER" : "CREATE";
        await RunAsync($"{verb} ROLE {name} LOGIN PASSWORD '{ScramVerifier(password)}'", ct);
        // The admin of a managed server is not a superuser and needs this for the next two.
        await RunAsync($"GRANT {name} TO CURRENT_USER", ct);
        if (!await HasDatabaseAsync(name, ct)) await RunAsync($"CREATE DATABASE {name} OWNER {name}", ct);
        await RunAsync($"REVOKE ALL ON DATABASE {name} FROM PUBLIC", ct);
    }

    /// <summary>
    /// The form in which PostgreSQL stores a password (RFC 5803). Many servers log every CREATE ROLE, and the password must not be in there.
    /// </summary>
    public static string ScramVerifier(string password, byte[]? salt = null)
    {
        const int iterations = 4096;
        salt ??= RandomNumberGenerator.GetBytes(16);
        var salted = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32);
        var storedKey = SHA256.HashData(HMACSHA256.HashData(salted, Encoding.ASCII.GetBytes("Client Key")));
        var serverKey = HMACSHA256.HashData(salted, Encoding.ASCII.GetBytes("Server Key"));
        return $"SCRAM-SHA-256${iterations}:{Convert.ToBase64String(salt)}${Convert.ToBase64String(storedKey)}:{Convert.ToBase64String(serverKey)}";
    }

    private async Task<bool> HasAsync(string where, string name, CancellationToken ct)
    {
        await using var command = source.CreateCommand($"SELECT 1 FROM {where} = $1");
        command.Parameters.AddWithValue(name);
        return await command.ExecuteScalarAsync(ct) is not null;
    }

    private async Task RunAsync(string sql, CancellationToken ct)
    {
        await using var command = source.CreateCommand(sql);
        await command.ExecuteNonQueryAsync(ct);
    }

    public ValueTask DisposeAsync() => source.DisposeAsync();
}
