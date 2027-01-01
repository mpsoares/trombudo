using System.Text;
using System.Text.Json;
using Npgsql;

namespace TrombaOperator;

public interface IAccessAudit
{
    Task<bool> WriteAsync(HttpContext context, string action, string outcome);
}

public sealed class AccessAudit(AccessSettings settings, ILogger<AccessAudit> logger,
    ManagementSettings? database = null) : IAccessAudit
{
    private readonly SemaphoreSlim gate = new(1);

    public async Task<bool> WriteAsync(HttpContext context, string action, string outcome)
    {
        var record = JsonSerializer.Serialize(new
        {
            time = DateTimeOffset.UtcNow,
            actor = context.User.Identity?.Name ?? "anonymous",
            tenant = context.Request.RouteValues["name"]?.ToString(),
            action, outcome, correlation = context.TraceIdentifier
        });
        if (database != null)
        {
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await using var db = new NpgsqlConnection(database.ConnectionString("tromba_operator"));
                await db.OpenAsync(deadline.Token);
                await using var command = new NpgsqlCommand(
                    "INSERT INTO operator_access_audit(event) VALUES ($1::jsonb)", db);
                command.Parameters.Add(new NpgsqlParameter<string> { TypedValue = record });
                await command.ExecuteNonQueryAsync(deadline.Token);
                return true;
            }
            catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
            {
                logger.LogWarning("Operator audit database unavailable. Using the audit volume.");
            }
        }

        await gate.WaitAsync();
        try
        {
            using var stream = new FileStream(Path.Combine(settings.AuditFolder, "access.jsonl"),
                FileMode.Append, FileAccess.Write, FileShare.Read);
            await stream.WriteAsync(Encoding.UTF8.GetBytes(record + "\n"));
            stream.Flush(flushToDisk: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogCritical("Operator audit volume unavailable");
            return false;
        }
        finally { gate.Release(); }
    }
}
