using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Governance.Services;

internal static class AuditLogger
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static string GetActor(ClaimsPrincipal user) =>
        user.Identity?.Name
        ?? user.FindFirstValue(ClaimTypes.NameIdentifier)
        ?? "unknown";

    public static void AddEntry(
        TrombaDbContext db,
        ClaimsPrincipal user,
        string action,
        string entityType,
        Guid entityId,
        object details,
        DateTimeOffset timestamp,
        bool selfApproved = false)
    {
        var json = JsonSerializer.SerializeToNode(details, JsonOptions)!.AsObject();
        // Only written when true, so that such an entry stands out and all others keep their form.
        if (selfApproved) json["selfApproved"] = true;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = GetActor(user),
            Action = action,
            EntityType = entityType,
            EntityId = entityId.ToString(),
            DetailsJson = json.ToJsonString(JsonOptions),
            Timestamp = timestamp
        });
    }

    public static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
