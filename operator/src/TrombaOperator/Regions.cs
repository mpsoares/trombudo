using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace TrombaOperator;

public sealed record RegionalSettings(string Region, string Hosting, string[] Backup, string[] AiProcessing,
    string InitialPlan, int MaxAgeMinutes, string[] Peers)
{
    public static RegionalSettings Parse(string json)
    {
        var settings = JsonSerializer.Deserialize<RegionalSettings>(json, JsonSerializerOptions.Web);
        static bool Id(string? id) => id != null && Regex.IsMatch(id, @"\A[a-z0-9][a-z0-9-]{0,62}\z");
        static bool Locations(string[]? items) => items is { Length: > 0 } &&
            items.All(s => s != null && new VerifiedRegions(s).Valid()) && items.Distinct().Count() == items.Length;
        if (settings == null || !Id(settings.Region) || !Locations([settings.Hosting]) ||
            !Locations(settings.Backup) || !Locations(settings.AiProcessing) ||
            settings.InitialPlan is not ("Starter" or "Professional" or "Enterprise") ||
            settings.MaxAgeMinutes is < 1 or > 10080 || settings.Peers == null ||
            !settings.Peers.All(Id) || settings.Peers.Append(settings.Region).Distinct().Count() != settings.Peers.Length + 1)
            throw new InvalidOperationException("Invalid regional configuration.");
        return settings;
    }

    public void Require(VerifiedRegions? selection)
    {
        if (selection == null || selection.Hosting != Hosting || !Backup.Contains(selection.Backup) || !AiProcessing.Contains(selection.AiProcessing))
            throw ManagementException.Conflict("Select the local hosting location and eligible backup and AI locations.");
    }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record RegionalInstallation(string Uid, string Slug, string Health);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record RegionSnapshot(string Region, DateTimeOffset ObservedAt, RegionalInstallation[] Installations);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record SignedRegion(RegionSnapshot Snapshot, string Signature);
public sealed record PeerRegion(string Region, string Status, DateTimeOffset? ObservedAt, RegionalInstallation[] Installations);
public sealed record RegionalView(RegionalSettings? Settings, PeerRegion[] Observations);

public sealed class RegionExchange(RegionalSettings settings, AccessSettings access, TimeProvider clock)
{
    private readonly object gate = new();
    private const string Keys = "/regional-keys/";
    private string PathFor(string peer) => Path.Combine(access.AuditFolder, "region-" + peer + ".json");
    private bool Stale(RegionSnapshot snapshot) =>
        clock.GetUtcNow() - snapshot.ObservedAt >= TimeSpan.FromMinutes(settings.MaxAgeMinutes);

    private static byte[] Payload(RegionSnapshot snapshot) =>
        JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonSerializerOptions.Web);

    private static ManagementException Invalid() =>
        ManagementException.Conflict("Invalid, expired or previously imported regional snapshot.");

    private static void Validate(RegionSnapshot snapshot)
    {
        if (snapshot.Installations == null || snapshot.Installations.Any(i => i == null ||
            !Guid.TryParseExact(i.Uid, "D", out _) || i.Slug == null ||
            !Regex.IsMatch(i.Slug, @"\A[a-z0-9][a-z0-9-]{0,62}\z") ||
            !Enum.GetNames<CompanyState>().Contains(i.Health)) ||
            snapshot.Installations.DistinctBy(i => i.Uid, StringComparer.OrdinalIgnoreCase).Count() != snapshot.Installations.Length)
            throw Invalid();
    }

    public async Task<SignedRegion> ExportAsync(ICluster cluster, CompanyReader reader, CancellationToken ct)
    {
        var at = clock.GetUtcNow();
        var namespaces = await cluster.NamespacesAsync(ct);
        var rows = await Task.WhenAll(namespaces.Where(n => n.Metadata.Name.StartsWith(CompanyReader.Prefix, StringComparison.Ordinal))
            .Select(async n =>
            {
                var company = await reader.ReadAsync(n, ct);
                return new RegionalInstallation(n.Metadata.Uid, company.Name, company.State.ToString());
            }));
        var snapshot = new RegionSnapshot(settings.Region, at, rows);
        Validate(snapshot);
        using var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(KeysDirectory + "signing.pem"));
        return Sign(snapshot, key);
    }

    internal static SignedRegion Sign(RegionSnapshot snapshot, ECDsa key) =>
        new(snapshot, Convert.ToBase64String(key.SignData(Payload(snapshot), HashAlgorithmName.SHA256)));

    private void Verify(SignedRegion input, string peer)
    {
        if (input?.Snapshot == null || input.Snapshot.Region != peer || !settings.Peers.Contains(peer) ||
            input.Snapshot.ObservedAt > clock.GetUtcNow() || string.IsNullOrEmpty(input.Signature)) throw Invalid();
        Validate(input.Snapshot);
        using var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(KeysDirectory + peer + ".public.pem"));
        Span<byte> signature = stackalloc byte[132];
        if (!Convert.TryFromBase64String(input.Signature, signature, out var length) ||
            !key.VerifyData(Payload(input.Snapshot), signature[..length], HashAlgorithmName.SHA256)) throw Invalid();
    }

    public string KeysDirectory { get; init; } = Keys;

    public void Import(SignedRegion input)
    {
        var peer = input?.Snapshot?.Region ?? throw Invalid();
        Verify(input, peer);
        lock (gate)
        {
            var path = PathFor(peer);
            if (Stale(input.Snapshot) || File.Exists(path) && Read(path).Snapshot.ObservedAt >= input.Snapshot.ObservedAt)
                throw Invalid();
            using (var stream = new FileStream(path + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, input);
                stream.Flush(true);
            }
            File.Move(path + ".tmp", path, true);
        }
    }

    private static SignedRegion Read(string path) =>
        JsonSerializer.Deserialize<SignedRegion>(File.ReadAllText(path)) ?? throw Invalid();

    public RegionalView View()
    {
        lock (gate) return new(settings, settings.Peers.Select(peer =>
        {
            var path = PathFor(peer);
            if (!File.Exists(path)) return new PeerRegion(peer, "Unknown", null, []);
            try
            {
                var input = Read(path);
                Verify(input, peer);
                var snapshot = input.Snapshot;
                return new PeerRegion(peer, Stale(snapshot) ? "Stale" : "Current", snapshot.ObservedAt, snapshot.Installations);
            }
            catch (Exception ex) when (Unavailable(ex) || ex is ManagementException)
            {
                return new PeerRegion(peer, "Unavailable", null, []);
            }
        }).ToArray());
    }

    internal static bool Unavailable(Exception ex) => ex is IOException or UnauthorizedAccessException or
        JsonException or CryptographicException or ArgumentException;
}

public static class RegionEndpoints
{
    public static void MapRegions(this WebApplication app)
    {
        var group = app.MapGroup("/api/regions").AddEndpointFilter(async (context, next) =>
        {
            if (context.HttpContext.RequestServices.GetService<AccessSettings>() == null) return Results.NotFound();
            try { return await next(context); }
            catch (ManagementException ex) { return Results.Problem(ex.Message, statusCode: ex.Status); }
            catch (Exception ex) when (RegionExchange.Unavailable(ex))
            {
                return Results.Problem("Regional keys or storage unavailable.", statusCode: 503);
            }
        }).ProducesProblem(409).ProducesProblem(503);

        static RegionExchange? Service(HttpContext ctx) => ctx.RequestServices.GetService<RegionExchange>();
        group.MapGet("", (HttpContext ctx) => Service(ctx)?.View() ?? new RegionalView(null, []))
            .WithName("GetRegions");
        group.MapPost("/export", async (HttpContext ctx, CancellationToken ct) =>
        {
            if (Service(ctx) is not { } service) return Results.NotFound();
            return Results.Ok(await service.ExportAsync(ctx.RequestServices.GetRequiredService<ICluster>(),
                ctx.RequestServices.GetRequiredService<CompanyReader>(), ct));
        }).WithName("ExportRegion").Produces<SignedRegion>();
        group.MapPost("/import", ([Microsoft.AspNetCore.Mvc.FromBody] SignedRegion input, HttpContext ctx) =>
        {
            if (Service(ctx) is not { } service) return Results.NotFound();
            service.Import(input);
            return Results.NoContent();
        }).WithName("ImportRegion").WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(1024 * 1024)).Produces(204);
    }
}
