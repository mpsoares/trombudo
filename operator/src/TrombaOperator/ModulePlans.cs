namespace TrombaOperator;

public sealed record ModuleOption(string Key, string Label, bool Available, string[] IncludedIn);

public static class ModulePlans
{
    public static readonly string[] Names = ["Starter", "Professional", "Enterprise"];
    private static readonly string[] Paid = ["Professional", "Enterprise"];

    public static readonly ModuleOption[] Options =
    [
        new("sla", "SLA management", true, Paid),
        new("war-room", "War Room", true, Paid),
        new("watchlist", "Watchlist", true, Paid),
        new("ai-review", "AI PR review", true, Paid),
        new("ai-fix", "AI Fix", true, Paid),
        new("ai-triage", "AI review triage", true, Paid),
        new("reports", "Advanced reports", true, Paid),
        new("integrations", "External integrations", true, Paid),
        new("sso", "SSO", false, ["Enterprise"]),
        new("branding", "Custom branding", false, ["Enterprise"])
    ];

    public static string[] Resolve(string plan, Dictionary<string, bool>? overrides) =>
        Options.Where(o => o.Available && (overrides?.GetValueOrDefault(o.Key, o.IncludedIn.Contains(plan))
            ?? o.IncludedIn.Contains(plan))).Select(o => o.Key).ToArray();

    public static bool Valid(TenantPolicy policy) => Names.Contains(policy.Plan) &&
        (policy.Overrides == null || policy.Overrides.Keys.All(key => Options.Any(o => o.Available && o.Key == key))) &&
        (!policy.Modules.Contains("ai-triage") || policy.Modules.Contains("ai-review"));
}
