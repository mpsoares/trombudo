using System.Text.Json.Nodes;
using Npgsql;

namespace TrombaOperator;

/// <summary>Only present when the tool may change companies. Without it, it shows them.</summary>
/// <param name="CompanyValues">Values of the chart tromba-portal for every new company.</param>
/// <param name="BackupFolder">A volume that outlasts the pod.</param>
public sealed record ManagementSettings(string Host, int Port, string User, string Password, string SslMode, string? Domain,
    JsonObject CompanyValues, string BackupFolder)
{
    public static ManagementSettings? From(IConfiguration configuration)
    {
        if (configuration["DATABASE_HOST"] is not { Length: > 0 } host) return null;
        return new(host, configuration.GetValue("DATABASE_PORT", 5432), Required("DATABASE_USER"), Required("DATABASE_ADMIN_PASSWORD"),
            configuration["DATABASE_SSL_MODE"] ?? "VerifyFull", configuration["COMPANY_DOMAIN"] is { Length: > 0 } domain ? domain : null,
            JsonNode.Parse(configuration["COMPANY_VALUES"] ?? "{}") as JsonObject ?? [], Required("BACKUP_FOLDER"));

        string Required(string name) => configuration[name] is { Length: > 0 } value
            ? value : throw new InvalidOperationException($"{name} is required together with DATABASE_HOST.");
    }

    public string ConnectionString(string database) => new NpgsqlConnectionStringBuilder
    {
        Host = Host,
        Port = Port,
        Username = User,
        Password = Password,
        Database = database,
        SslMode = Enum.Parse<SslMode>(SslMode),
        ApplicationName = "tromba-operator",
        Timeout = 5,
        CommandTimeout = 30,
        MaxPoolSize = 5,
    }.ConnectionString;
}
