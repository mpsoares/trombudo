using System.Security.Cryptography;

namespace TrombaOperator;

public sealed record SandboxAction(string Action, Guid Version, string? Plan = null, int? Days = null,
    string? Region = null, VerifiedRegions? Placement = null, SignedRegion? Import = null);
public sealed record SandboxRegion(string Name, string Uid, bool Offline, VerifiedRegions Placement);
public sealed record SandboxView(Guid Version, DateTimeOffset Now, TenantPolicy Policy, SubscriptionSummary? Subscription,
    string[]? ProposedModules, SandboxRegion[] Regions, PeerRegion[] Observations);

public sealed class DeveloperSandbox : IDisposable
{
    private sealed class DemoClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Provider : ISubscriptionSource
    {
        public bool Configured => true;
        public bool Live => false;
        public StripePeriod? Period { get; set; }
        public Task<StripePeriod> ReadAsync(string subscriptionId, string? eventId, CancellationToken ct) =>
            Task.FromResult(Period ?? throw Invalid());
    }

    private static ManagementException Invalid() => ManagementException.Conflict("Invalid demo action. Refresh the sandbox and try again.");

    private sealed class Demo : IDisposable
    {
        private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("operator-sandbox-");
        private readonly DemoClock clock = new();
        private readonly Provider provider = new();
        private readonly LocalPolicy policy;
        private readonly Subscriptions subscriptions;
        private readonly RegionExchange exchange;
        private readonly Dictionary<string, ECDsa> keys = new();
        private readonly Dictionary<string, SandboxRegion> regions = new();
        private Guid version = Guid.NewGuid();
        private static readonly string[] Names = ["West Europe", "North Europe", "East US"];

        public Demo()
        {
            var access = new AccessSettings("", "", "", "", null, "", "", folder.FullName);
            policy = new(folder.FullName);
            policy.Publish(new(1, "local", 1, "Demo tenant", "Professional", new() { ["reports"] = true }));
            subscriptions = new(access, provider, clock, policy);
            exchange = new(new("demo", "demo", Names, Names, "Professional", 1440, Names), access, clock)
                { KeysDirectory = folder.FullName + Path.DirectorySeparatorChar };
            foreach (var name in Names)
            {
                var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                keys.Add(name, key);
                File.WriteAllText(Path.Combine(folder.FullName, name + ".public.pem"), key.ExportSubjectPublicKeyInfoPem());
                regions.Add(name, new(name, Guid.NewGuid().ToString(), false, new(name, name, name)));
            }
        }

        public void Check(Guid expected)
        {
            if (version != expected) throw Invalid();
        }

        private SandboxRegion Find(string? name) =>
            name != null && regions.TryGetValue(name, out var region) ? region : throw Invalid();

        public SignedRegion Export(string name)
        {
            var region = Find(name);
            if (region.Offline) throw ManagementException.Conflict("Demo region offline. No fallback was selected.");
            return RegionExchange.Sign(new(name, clock.Now, [new(region.Uid, "acme", "Running")]), keys[name]);
        }

        public async Task<SandboxView> View()
        {
            var row = (await subscriptions.ListAsync(true, default)).Records.SingleOrDefault();
            var current = policy.Read()!;
            var modules = row?.Proposal is { } plan ? (current with { Plan = plan }).Modules : null;
            return new(version, clock.Now, current, row, modules, regions.Values.ToArray(), exchange.View().Observations);
        }

        public async Task Apply(SandboxAction input)
        {
            var now = clock.Now;
            switch (input.Action)
            {
                case "advance" when input.Days is 1 or 7 or 30 && now.Year < 9999:
                    clock.Now = now.AddDays(input.Days.Value);
                    break;
                case "trial" or "pay" or "renew" or "cancel":
                    var old = provider.Period;
                    var plan = input.Plan ?? old?.Plan;
                    if (plan is not ("Starter" or "Professional" or "Enterprise") ||
                        input.Action is "renew" or "cancel" && (old == null || plan != old.Plan)) throw Invalid();
                    var period = input.Action switch
                    {
                        "trial" => new StripePeriod("sub_demo", false, plan, "trialing", now, now.AddDays(7)),
                        "cancel" when old!.Until > now => old with { Status = "canceled", Until = now },
                        "cancel" => throw Invalid(),
                        "renew" => new("sub_demo", false, plan, "active", now, (old!.Until > now ? old.Until : now).AddDays(30)),
                        _ => new("sub_demo", false, plan, "active", now, now.AddDays(30))
                    };
                    var prior = (await View()).Subscription;
                    provider.Period = period;
                    try { await subscriptions.SyncAsync("local", new("sub_demo", prior?.Version ?? 0), default); }
                    catch { provider.Period = old; throw; }
                    break;
                case "confirm":
                    var view = await View();
                    if (view.Subscription == null || input.Plan == null) throw Invalid();
                    await subscriptions.ConfirmAsync("local", new(view.Subscription.Version, view.Policy.Revision, input.Plan), default);
                    break;
                case "outage":
                    var target = Find(input.Region);
                    regions[target.Name] = target with { Offline = !target.Offline };
                    break;
                case "place":
                    var local = Find(input.Region);
                    if (local.Offline) throw ManagementException.Conflict("Restore this region before changing placement.");
                    string[] backups = local.Name == "East US" ? ["East US"] : ["West Europe", "North Europe"];
                    var settings = new RegionalSettings(local.Name, local.Name, backups, [local.Name], "Professional", 1440, []);
                    settings.Require(input.Placement);
                    if (Find(input.Placement!.Backup).Offline)
                        throw ManagementException.Conflict("The selected backup region is offline.");
                    regions[local.Name] = local with { Placement = input.Placement };
                    break;
                case "import" when input.Import != null:
                    exchange.Import(input.Import);
                    break;
                default: throw Invalid();
            }
            version = Guid.NewGuid();
        }

        public void Dispose()
        {
            foreach (var key in keys.Values) key.Dispose();
            folder.Delete(true);
        }
    }

    private readonly SemaphoreSlim gate = new(1);
    private Demo demo = new();

    public async Task<SandboxView> Run(SandboxAction? input = null)
    {
        await gate.WaitAsync();
        try
        {
            if (input != null)
            {
                demo.Check(input.Version);
                if (input.Action == "reset")
                {
                    var previous = demo;
                    demo = new();
                    previous.Dispose();
                }
                else await demo.Apply(input);
            }
            return await demo.View();
        }
        finally { gate.Release(); }
    }

    public async Task<SignedRegion> Export(string region)
    {
        await gate.WaitAsync();
        try { return demo.Export(region); }
        finally { gate.Release(); }
    }

    public void Dispose()
    {
        demo.Dispose();
        gate.Dispose();
    }
}

public static class SandboxEndpoints
{
    public static void MapSandbox(this WebApplication app)
    {
        static DeveloperSandbox? Service(HttpContext ctx) => ctx.RequestServices.GetService<DeveloperSandbox>();
        var group = app.MapGroup("/api/sandbox").AddEndpointFilter(async (context, next) =>
        {
            if (Service(context.HttpContext) == null) return Results.NotFound();
            try { return await next(context); }
            catch (ManagementException ex) { return Results.Problem(ex.Message, statusCode: ex.Status); }
            catch (Exception ex) when (RegionExchange.Unavailable(ex))
            {
                return Results.Problem("Demo storage or signing keys unavailable.", statusCode: 503);
            }
        }).ProducesProblem(409).ProducesProblem(503);
        group.MapGet("", async (HttpContext ctx, CancellationToken ct) => Results.Ok(await Service(ctx)!.Run()))
            .WithName("GetSandbox").Produces<SandboxView>();
        group.MapPost("", (SandboxAction input, HttpContext ctx) => Service(ctx)!.Run(input))
            .WithName("RunSandbox").WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(1024 * 1024)).Produces<SandboxView>();
        group.MapPost("/export/{region}", (string region, HttpContext ctx) => Service(ctx)!.Export(region))
            .WithName("ExportSandbox").Produces<SignedRegion>();
    }
}
