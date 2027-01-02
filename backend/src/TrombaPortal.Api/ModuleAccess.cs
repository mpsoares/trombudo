namespace TrombaPortal.Api;

public static class ModuleAccess
{
    public static readonly string[] Optional =
        ["sla", "war-room", "watchlist", "ai-review", "ai-fix", "ai-triage", "reports", "integrations"];

    public static string? ForJob(string name) => name switch
    {
        "WatchlistSync" => "watchlist",
        "ReportGenerator" or "ReportsDigest" => "reports",
        "SlaAlerts" => "sla",
        "OutboxDispatcher" => "integrations",
        _ => null
    };

    // Match route templates, never user-supplied slugs or encoded paths.
    public static IEnumerable<string> ForRoute(string template)
    {
        foreach (var segment in template.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var module = segment.ToLowerInvariant() switch
            {
                "sla" or "sla-policies" => "sla",
                "incidents" => "war-room",
                "watchlist-rules" or "system-advisories" => "watchlist",
                "ai-review" or "ai-reviews" or "pr-reviews" => "ai-review",
                "ai-fix" or "ai-fix-budget" => "ai-fix",
                "reports" or "exports" => "reports",
                "integrations" when !template.Contains("/integrations/advisory-feeds") => "integrations",
                "work-item" or "work-items" => "integrations",
                _ => null
            };
            if (module != null) yield return module;
        }
        if (template.Contains("/integrations/executive-digest")) yield return "reports";
        if (template.Contains("/ai-reviews/findings")) yield return "ai-triage";
    }

    public static async Task Enforce(HttpContext context, RequestDelegate next)
    {
        var policy = context.RequestServices.GetRequiredService<InstallationPolicy>();
        if (policy.Managed && context.GetEndpoint() is RouteEndpoint route &&
            ForRoute(route.RoutePattern.RawText ?? "").Any(key => !policy.Allows(key)))
        {
            await Results.Problem(statusCode: 403, title: "Module unavailable for this installation").ExecuteAsync(context);
            return;
        }
        await next(context);
    }
}
