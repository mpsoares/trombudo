using System.Text.Json;

namespace TrombaOperator;

public sealed record SubscriptionSync(string SubscriptionId, long Version, string? EventId = null);
public sealed record PlanConfirmation(long Version, long PolicyRevision, string Plan);
public sealed record PreviousEntitlements(long Revision, string Plan, string[] Modules,
    Dictionary<string, bool>? Overrides, string RequestedPlan, DateTimeOffset ConfirmedAt);
public sealed record SubscriptionSummary(string Name, long Version, string Plan, string State, string BillingStatus,
    DateTimeOffset Start, DateTimeOffset Until, DateTimeOffset GraceEnd, DateTimeOffset CheckedAt,
    string? SubscriptionId, string? Proposal, PreviousEntitlements? Previous);
public sealed record SubscriptionList(bool Configured, bool Live, SubscriptionSummary[] Records);

public sealed class Subscriptions(AccessSettings access, ISubscriptionSource stripe, TimeProvider clock,
    LocalPolicy? local = null, ICluster? cluster = null, CompanyReader? reader = null, CompanyManager? manager = null)
{
    private sealed record Entry(string Installation, string Name, long Version, StripePeriod Period,
        DateTimeOffset CheckedAt, HashSet<string> Events, List<PreviousEntitlements> History);

    // One writer per Operator, as for the BYOK reservation ledger.
    private readonly SemaphoreSlim gate = new(1);
    private readonly string file = Path.Combine(access.AuditFolder, "subscriptions.json");

    private List<Entry> Load() => File.Exists(file)
        ? JsonSerializer.Deserialize<List<Entry>>(File.ReadAllText(file)) ?? throw new JsonException()
        : [];

    private void Save(List<Entry> records)
    {
        using (var stream = new FileStream(file + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(stream, records);
            stream.Flush(true);
        }
        File.Move(file + ".tmp", file, true);
    }

    private async Task<Dictionary<string, string>> Installations(CancellationToken ct)
    {
        if (local != null) return new() { ["local"] = "compose/local" };
        if (cluster == null || manager == null) return [];
        return (await cluster.NamespacesAsync(ct))
            .Where(n => n.Metadata.DeletionTimestamp == null && !string.IsNullOrEmpty(n.Metadata.Uid)
                && n.Metadata.Name.StartsWith(CompanyReader.Prefix, StringComparison.Ordinal))
            .ToDictionary(n => n.Metadata.Name[CompanyReader.Prefix.Length..], n => n.Metadata.Uid);
    }

    public async Task<SubscriptionList> ListAsync(bool owner, CancellationToken ct)
    {
        var entries = Load().Where(e => e.Period.Live == stripe.Live).ToList();
        if (entries.Count == 0) return new(stripe.Configured, stripe.Live, []);
        var installations = await Installations(ct);
        var now = clock.GetUtcNow();
        return new(stripe.Configured, stripe.Live, entries
            .Where(e => installations.GetValueOrDefault(e.Name) == e.Installation)
            .Select(e => new SubscriptionSummary(e.Name, e.Version, e.Period.Plan, e.Period.State(now), e.Period.Status,
                e.Period.Start, e.Period.Until, e.Period.GraceEnd, e.CheckedAt,
                owner ? e.Period.SubscriptionId : null, owner ? e.Period.Proposal(now) : null,
                owner ? e.History.LastOrDefault() : null)).ToArray());
    }

    private static ManagementException Stale() =>
        ManagementException.Conflict("Subscription or policy changed. Refresh and review the current proposal.");

    public async Task SyncAsync(string name, SubscriptionSync input, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var installation = (await Installations(ct)).GetValueOrDefault(name) ?? throw Stale();
            var records = Load();
            var sameMode = records.Where(e => e.Period.Live == stripe.Live);
            var prior = sameMode.SingleOrDefault(e => e.Installation == installation);
            if (input.EventId != null && sameMode.FirstOrDefault(e => e.Events.Contains(input.EventId)) is { } seen)
            {
                if (seen == prior && seen.Period.SubscriptionId == input.SubscriptionId) return;
                throw ManagementException.Conflict("This event belongs to another subscription.");
            }
            if (input.Version != (prior?.Version ?? 0)) throw Stale();
            if (sameMode.Any(e => e.Installation != installation && e.Period.SubscriptionId == input.SubscriptionId))
                throw ManagementException.Conflict("Subscription already linked to another installation.");
            if (input.EventId != null && prior?.Period.SubscriptionId != input.SubscriptionId)
                throw ManagementException.Conflict("Link the subscription before importing its events.");
            if (prior != null && prior.Period.SubscriptionId != input.SubscriptionId &&
                prior.Period.State(clock.GetUtcNow()) != "Expired")
                throw ManagementException.Conflict("The existing subscription has not expired.");
            var period = await stripe.ReadAsync(input.SubscriptionId, input.EventId, ct);
            var events = prior?.Events ?? [];
            if (input.EventId != null) events.Add(input.EventId);
            if (prior != null) records.Remove(prior);
            records.Add(new(installation, name, input.Version + 1, period, clock.GetUtcNow(), events, prior?.History ?? []));
            Save(records);
        }
        finally { gate.Release(); }
    }

    public async Task ConfirmAsync(string name, PlanConfirmation request, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var installation = (await Installations(ct)).GetValueOrDefault(name) ?? throw Stale();
            var records = Load();
            var prior = records.SingleOrDefault(e => e.Installation == installation && e.Period.Live == stripe.Live);
            if (prior == null || prior.Version != request.Version) throw Stale();

            var policy = local?.Read();
            if (reader != null)
            {
                var company = (await reader.ListAsync(ct)).Companies.SingleOrDefault(c => c.Name == name);
                if (company?.Policy?.AppliedRevision != request.PolicyRevision) throw Stale();
                policy = company.Policy.Desired;
            }
            if (policy == null || policy.Revision != request.PolicyRevision || policy.Plan == request.Plan)
                throw Stale();

            var current = await stripe.ReadAsync(prior.Period.SubscriptionId, null, ct);
            var now = clock.GetUtcNow();
            if (current != prior.Period)
            {
                records[records.IndexOf(prior)] = prior with { Period = current, Version = prior.Version + 1, CheckedAt = now };
                Save(records);
                throw Stale();
            }
            if (current.Proposal(now) is not { } target || target != request.Plan) throw Stale();
            var next = policy with { Revision = checked(policy.Revision + 1), Plan = target };
            if (!next.ValidFor(name)) throw ManagementException.Conflict("Review conflicting module overrides first.");

            // Keep the accepted intent before dispatch. Applied status comes from the existing policy revision.
            prior.History.Add(new(policy.Revision, policy.Plan, policy.Modules, policy.Overrides, target, now));
            records[records.IndexOf(prior)] = prior with { Version = prior.Version + 1, CheckedAt = now };
            Save(records);
            if (local != null) local.Publish(next);
            else await manager!.PublishPolicyAsync(name, next, ct, installation);
        }
        finally { gate.Release(); }
    }
}
