using System.Text.Json;
using System.Text.Json.Serialization;

namespace TrombaOperator;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record TenantPolicy(int SchemaVersion, string Installation, long Revision, string DisplayName,
    string Plan = "Starter", Dictionary<string, bool>? Overrides = null, AiBudget? Budget = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] RegionalDefaults? Locale = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] VerifiedRegions? Regions = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ResourceLimits? Limits = null)
{
    public string[] Modules => ModulePlans.Resolve(Plan, Overrides);

    public bool SameAs(TenantPolicy? other) => other != null && System.Text.Json.Nodes.JsonNode.DeepEquals(
        JsonSerializer.SerializeToNode(this), JsonSerializer.SerializeToNode(other));

    public bool ValidFor(string name) => ModulePlans.Valid(this) && Budget?.Valid() != false && SchemaVersion == 1 && Installation == name && Revision > 0 &&
        Limits?.Valid() != false && Locale?.Valid() != false && Regions?.Valid() != false &&
        !string.IsNullOrWhiteSpace(DisplayName) && DisplayName.Length <= 80 && !DisplayName.Any(char.IsControl);

    public void CheckNext(TenantPolicy? previous)
    {
        if (previous != null && !previous.ValidFor(Installation))
            throw ManagementException.Conflict("The installed policy is incompatible.");
        if (!SameAs(previous) && Revision - 1 != (previous?.Revision ?? 0))
            throw ManagementException.Conflict("Policy revision changed. Refresh and retry.");
    }

    public static PolicyStatus? Describe(IDictionary<string, string>? annotations, string name, bool ready)
    {
        if (annotations == null || !annotations.TryGetValue("tromba.dev/policy-schema", out var schema) || schema != "1")
            return null;
        annotations.TryGetValue("tromba.dev/policy-storage", out var storage);
        if (!annotations.TryGetValue("tromba.dev/policy", out var raw)) return new(null, null, StorageRequest: storage);
        var policy = JsonSerializer.Deserialize<TenantPolicy>(raw, JsonSerializerOptions.Web);
        return policy?.ValidFor(name) == true ? new(policy, ready ? policy.Revision : null, StorageRequest: storage) : null;
    }
}

public sealed record PolicyStatus(TenantPolicy? Desired, long? AppliedRevision, ResourceUsage? Usage = null, string? StorageRequest = null);

public sealed class LocalPolicy(string directory, FleetBudget? fleet = null)
{
    private readonly object gate = new();
    private readonly string path = Path.Combine(directory, "policy.json");

    public TenantPolicy? Read() => File.Exists(path)
        ? JsonSerializer.Deserialize<TenantPolicy>(File.ReadAllText(path), JsonSerializerOptions.Web) : null;

    public bool Publish(TenantPolicy next)
    {
        if (next.Limits is { BackendCpuMillicores: not null } or { BackendMemoryMiB: not null })
            throw ManagementException.Conflict("Compose cannot resize backend containers.");
        if (!next.ValidFor("local")) throw ManagementException.Conflict("Invalid local policy.");
        lock (gate)
        {
            var previous = Read();
            next.CheckNext(previous);
            if (next.SameAs(previous)) return false;
            if (next.Budget != null) (fleet ?? throw ManagementException.Conflict("Fleet accounting unavailable.")).Reserve(next);
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(next, JsonSerializerOptions.Web));
            File.Move(path + ".tmp", path, true);
            return true;
        }
    }
}

public static class PolicyEndpoints
{
    public static void MapPolicy(this WebApplication app)
    {
        app.MapGet("/api/ai-allocations", (HttpContext ctx) => ctx.RequestServices.GetService<FleetBudget>() is { } fleet
            ? Results.Ok(fleet.Summary()) : Results.NotFound()).WithName("GetAiAllocations").Produces<FleetSummary[]>();
        app.MapGet("/api/module-plans", (HttpContext ctx) => ctx.RequestServices.GetService<AccessSettings>() == null
            ? Results.NotFound() : Results.Ok(ModulePlans.Options))
            .WithName("GetModulePlans").Produces<ModuleOption[]>();
        app.MapPut("/api/companies/{name}/policy", async (string name, TenantPolicy document, HttpContext ctx, CancellationToken ct) =>
        {
            if (ctx.RequestServices.GetService<AccessSettings>() == null)
                return Results.Problem(statusCode: 403, detail: "Managed access is required.");
            if (!document.ValidFor(name)) return Results.Problem(statusCode: 400, detail: "Invalid policy document.");
            try
            {
                if (!await OperatorAccess.Audit(ctx, "PolicyRevision", document.Revision.ToString()))
                    return Results.Problem(statusCode: 503, detail: "Audit unavailable.");
                if (ctx.RequestServices.GetService<LocalPolicy>() is { } local)
                    return local.Publish(document) ? Results.Accepted() : Results.NoContent();
                if (ctx.RequestServices.GetService<CompanyManager>() is not { } manager)
                    return Results.Problem(statusCode: 409, detail: "Policy publishing is not configured.");
                var result = await manager.PublishPolicyAsync(name, document, ct);
                return Results.Json(result, statusCode: 202);
            }
            catch (ManagementException ex) { return Results.Problem(statusCode: ex.Status, detail: ex.Message); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                return Results.Problem(statusCode: 503, detail: "Cannot access policy storage.");
            }
        }).WithName("PublishPolicy").Produces(202).Produces(204).ProducesProblem(400).ProducesProblem(403)
            .ProducesProblem(409).ProducesProblem(503);
    }
}
