using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using YamlDotNet.RepresentationModel;

namespace TrombaOperator;

public sealed record ReleasePin(string Version, string ChartSha256)
{
    public static ReleasePin? Read(PortalRelease portal)
    {
        if (!System.Version.TryParse(portal.Version, out var version) || version.Build < 0 ||
            version.Revision != -1 || version.ToString() != portal.Version || !File.Exists(portal.Chart)) return null;
        using var file = File.OpenRead(portal.Chart);
        var digest = Convert.ToHexString(SHA256.HashData(file));
        file.Position = 0;
        using var tar = new TarReader(new GZipStream(file, CompressionMode.Decompress));
        while (tar.GetNextEntry() is { } entry)
        {
            if (entry.Name != "tromba-portal/Chart.yaml" || entry.DataStream == null) continue;
            var yaml = new YamlStream();
            using var reader = new StreamReader(entry.DataStream);
            yaml.Load(reader);
            if (yaml.Documents.SingleOrDefault()?.RootNode is not YamlMappingNode map) return null;
            string? Field(string key) => map.Children.TryGetValue(key, out var node) ? (node as YamlScalarNode)?.Value : null;
            return Field("name") == "tromba-portal" && Field("version") == portal.Version && Field("appVersion") == portal.Version
                ? new ReleasePin(portal.Version, digest) : null;
        }
        return null;
    }
}

public sealed record Selection(string Company, string FromVersion, string Channel);
public sealed record RolloutRequest(ReleasePin Release, DateTimeOffset Start, DateTimeOffset End, Selection[] Targets);
public sealed record UpgradeTarget(Selection Selection, string NamespaceUid);
public sealed record UpgradePlan(Guid Id, ReleasePin Release, DateTimeOffset Start, DateTimeOffset End, UpgradeTarget[] Targets);
public sealed record RolloutStatus(UpgradePlan Plan, IReadOnlyList<Operation> Attempts, string? Next, string State);
public sealed record RolloutList(ReleasePin? Release, IReadOnlyList<RolloutStatus> Plans);

public sealed class RolloutGate(UpgradePlan plan, UpgradeTarget target, ICluster cluster, PortalRelease portal, TimeProvider clock)
{
    public UpgradePlan Plan => plan;

    public void RequireSource(Company company)
    {
        if (company.Name != target.Selection.Company || company.State != CompanyState.Running ||
            company.VersionStatus != VersionStatus.Behind || company.Version != target.Selection.FromVersion)
            throw ManagementException.Conflict("The selected company or its version changed. Review the rollout.");
    }

    public async Task CheckAsync(CancellationToken ct)
    {
        var ns = (await cluster.NamespacesAsync(ct)).SingleOrDefault(n =>
            n.Metadata.Name == CompanyReader.Prefix + target.Selection.Company);
        if (ns == null || ns.Metadata.Uid != target.NamespaceUid || ns.Metadata.DeletionTimestamp != null)
            throw ManagementException.Conflict("The installation changed. Create a new plan.");
        if (ReleasePin.Read(portal) != plan.Release)
            throw ManagementException.Conflict("The pinned chart or release changed.");
        var now = clock.GetUtcNow();
        if (now < plan.Start || now >= plan.End)
            throw ManagementException.Conflict("Outside the maintenance window.");
    }
}

public sealed class RolloutPlanner(IRolloutStore store, ICluster cluster, CompanyReader reader,
    CompanyManager manager, PortalRelease portal, TimeProvider clock)
{
    private static readonly string[] Channels = ["Beta", "Preview", "Stable"];

    public static RolloutStatus Evaluate(UpgradePlan plan, IReadOnlyList<Operation> attempts, ReleasePin? release, DateTimeOffset now)
    {
        RolloutStatus Status(string state, string? next = null) => new(plan, attempts, next, state);
        foreach (var target in plan.Targets)
        {
            var step = attempts.SingleOrDefault(o => o.Company == target.Selection.Company);
            if (step != null)
            {
                if (step.Result != OperationResult.Succeeded) return Status(step.Result.ToString());
                continue;
            }
            if (plan.Release != release) return Status("Release changed");
            if (now < plan.Start) return Status("Scheduled");
            if (now >= plan.End) return Status("Expired");
            return Status("Ready", target.Selection.Company);
        }
        return Status("Completed");
    }

    public async Task<RolloutList> ListAsync(CancellationToken ct)
    {
        var release = ReleasePin.Read(portal);
        var plans = new List<RolloutStatus>();
        foreach (var plan in await store.PlansAsync(null, ct))
            plans.Add(Evaluate(plan, await store.AttemptsAsync(plan.Id, ct), release, clock.GetUtcNow()));
        return new(release, plans);
    }

    public async Task<UpgradePlan> CreateAsync(RolloutRequest request, CancellationToken ct)
    {
        if (request.Release == null || request.Release != ReleasePin.Read(portal))
            throw ManagementException.Conflict("Refresh the pinned portal release.");
        if (request.Start == default || request.Start >= request.End || request.End <= clock.GetUtcNow())
            throw ManagementException.Conflict("Provide a maintenance window that has not ended.");
        if (request.Targets is not { Length: > 0 } || request.Targets.Any(t => t == null || !Channels.Contains(t.Channel)) ||
            request.Targets.Select(t => t.Company).Distinct().Count() != request.Targets.Length)
            throw ManagementException.Conflict("Choose distinct companies and valid deployment groups.");

        var namespaces = await cluster.NamespacesAsync(ct);
        var companies = (await reader.ListAsync(ct)).Companies;
        var targets = new List<UpgradeTarget>();
        foreach (var item in request.Targets.OrderBy(t => Array.IndexOf(Channels, t.Channel)))
        {
            var company = companies.SingleOrDefault(c => c.Name == item.Company);
            var uid = namespaces.SingleOrDefault(n => n.Metadata.Name == CompanyReader.Prefix + item.Company)?.Metadata.Uid;
            if (string.IsNullOrEmpty(uid) || company is not { State: CompanyState.Running, VersionStatus: VersionStatus.Behind }
                || company.Version != item.FromVersion || company.Maintenance)
                throw ManagementException.Conflict("A selected installation is no longer eligible. Refresh the company list.");
            targets.Add(new(item, uid));
        }
        var plan = new UpgradePlan(Guid.NewGuid(), request.Release, request.Start.ToUniversalTime(),
            request.End.ToUniversalTime(), targets.ToArray());
        await store.AddAsync(plan, ct);
        return plan;
    }

    public async Task<Operation> AdvanceAsync(Guid id, string name, CancellationToken ct)
    {
        var plan = (await store.PlansAsync(id, ct)).SingleOrDefault()
            ?? throw ManagementException.Conflict("Unknown rollout.");
        var status = Evaluate(plan, await store.AttemptsAsync(id, ct), ReleasePin.Read(portal), clock.GetUtcNow());
        if (status.Next != name) throw ManagementException.Conflict("This company is not the next eligible step.");
        var gate = new RolloutGate(plan, plan.Targets.Single(t => t.Selection.Company == name), cluster, portal, clock);
        await gate.CheckAsync(ct);
        return await manager.UpgradeAsync(name, ct, gate);
    }

    public static void Register(RouteGroupBuilder group)
    {
        static RolloutPlanner Managed(HttpContext context) => context.RequestServices.GetService<AccessSettings>() != null
            ? context.RequestServices.GetRequiredService<RolloutPlanner>()
            : throw new ManagementException(403, "Managed access is required.");
        group.MapGet("/rollouts", async (HttpContext context, CancellationToken ct) =>
            Results.Ok(await Managed(context).ListAsync(ct))).WithName("GetRollouts").Produces<RolloutList>();
        group.MapPost("/rollouts", async (RolloutRequest request, HttpContext context, CancellationToken ct) =>
            Results.Ok(await Managed(context).CreateAsync(request, ct))).WithName("PlanRollout").Produces<UpgradePlan>();
        group.MapPost("/rollouts/{id:guid}/next/{name}", async (Guid id, string name, HttpContext context, CancellationToken ct) =>
            Results.Json(await Managed(context).AdvanceAsync(id, name, ct), statusCode: 202))
            .WithName("AdvanceRollout").Produces<Operation>(202);
    }
}
