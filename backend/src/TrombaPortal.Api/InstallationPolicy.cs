using System.Text.Json;
using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure;

namespace TrombaPortal.Api;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record PolicyDocument(int SchemaVersion, string Installation, long Revision, string DisplayName,
    string[]? Modules = null, string? Plan = null, Dictionary<string, bool>? Overrides = null, AiBudget? Budget = null,
    RegionalDefaults? Locale = null, VerifiedRegions? Regions = null, ResourceLimits? Limits = null);

public sealed class InstallationPolicy : IModuleAccess, IRegionalSettings, IResourcePolicy
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict
    };
    private readonly object gate = new();
    private readonly string? target;
    private readonly string source;
    private readonly string cache;
    private readonly ILogger<InstallationPolicy> logger;
    private PolicyDocument? current;
    internal string CachePath => cache;
    public bool Managed => target != null;
    internal bool LocalDevelopment { get; }
    public string? Installation => target;
    public ResourceLimits? Limits => Refresh()?.Limits;
    private long rejected;
    public long Rejected => Interlocked.Read(ref rejected);
    public void Reject(string resource)
    {
        Interlocked.Increment(ref rejected);
        throw new QuotaExceededException(resource);
    }
    public RegionalDefaults? Locale => Refresh()?.Locale;
    public bool Allows(string? module) => module == null || !Managed || Refresh()?.Modules?.Contains(module) == true;
    public string[] DisabledModules() => Managed ? ModuleAccess.Optional.Except(Refresh()?.Modules ?? []).ToArray() : [];
    public long? ExpectedRevision { get; }

    public InstallationPolicy(IConfiguration config, ILogger<InstallationPolicy> logger, IHostEnvironment? environment = null)
    {
        this.logger = logger;
        target = config["Policy:Installation"];
        source = config["Policy:Source"] ?? "/policy/policy.json";
        cache = config["Policy:Cache"] ?? "/var/lib/tromba/last-policy.json";
        ExpectedRevision = config.GetValue<long?>("Policy:ExpectedRevision");
        LocalDevelopment = config.GetValue<bool>("Policy:LocalDevelopment");
        if (LocalDevelopment && (target != "local" || environment?.IsDevelopment() != true ||
            ExpectedRevision != null || !config.GetValue<bool>("DOTNET_RUNNING_IN_CONTAINER")))
            throw new InvalidOperationException("Local development policy requires the local Docker Development installation.");
        if (!config.GetSection("Policy").Exists()) return;
        if (string.IsNullOrWhiteSpace(target)) throw new InvalidOperationException("Policy installation is required.");
        current = Read(cache);
        Refresh();
    }

    private PolicyDocument? Read(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            var document = JsonSerializer.Deserialize<PolicyDocument>(File.ReadAllText(path), Json);
            if (document is { SchemaVersion: 1, Revision: > 0, DisplayName.Length: > 0 and <= 80 }
                && document.Limits?.Valid() != false && document.Budget?.Valid() != false
                && document.Locale?.Valid() != false && document.Regions?.Valid() != false
                && (document.Modules == null || document.Modules.All(key => ModuleAccess.Optional.Contains(key)))
                && document.Installation == target && !string.IsNullOrWhiteSpace(document.DisplayName)
                && !document.DisplayName.Any(char.IsControl)) return document;
            logger.LogWarning("Rejected incompatible policy or installation");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            logger.LogWarning("Cannot read installation policy");
        }
        return null;
    }

    public PolicyDocument? Refresh()
    {
        if (!Managed) return null;
        lock (gate)
        {
            var next = Read(source);
            if (LocalDevelopment && current?.Budget != null && next?.Budget == null) return current;
            if (next == null || next.Revision <= (current?.Revision ?? 0) ||
                ExpectedRevision is long expected && next.Revision != expected) return current;
            try
            {
                File.WriteAllText(cache + ".tmp", JsonSerializer.Serialize(next, Json));
                File.Move(cache + ".tmp", cache, true);
                current = next;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.LogError("Cannot persist policy revision {Revision}", next.Revision);
            }
            return current;
        }
    }
}
