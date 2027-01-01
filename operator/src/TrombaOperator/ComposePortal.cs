namespace TrombaOperator;

public sealed class ComposePortal(HttpClient client, IConfiguration configuration, LocalPolicy? policy = null, UsageReader? usage = null)
{
    private readonly int port = configuration.GetValue("FRONTEND_PORT", 5173);

    public async Task<CompaniesResponse> ReadAsync(CancellationToken ct, bool includePolicy = false)
    {
        long? applied = null;
        var backend = ReadyAsync("http://backend:8080/readyz", ct, revision => applied = revision);
        var frontend = ReadyAsync("http://frontend/", ct);
        var proxy = ReadyAsync("http://frontend/health", ct);
        var problems = new List<string>();
        if (!await backend) problems.Add("Backend readiness check failed.");
        if (!await frontend) problems.Add("Frontend home page unavailable.");
        if (!await proxy && problems.Count == 0) problems.Add("Frontend proxy cannot reach the portal health endpoint.");

        var local = new Company("Local portal", "compose", null,
            problems.Count == 0 ? CompanyState.Running : CompanyState.NotReady,
            $"http://127.0.0.1:{port}", null, VersionStatus.Unknown, false, problems);
        if (includePolicy && policy != null)
            local = local with { Policy = new PolicyStatus(policy.Read(), applied, usage == null ? null : await usage.ReadAsync("local", true, ct)) };
        return new CompaniesResponse("local", false, [local]);
    }

    private async Task<bool> ReadyAsync(string url, CancellationToken ct, Action<long>? applied = null)
    {
        try
        {
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.IsSuccessStatusCode && response.Headers.TryGetValues("X-Tromba-Policy-Revision", out var values)
                && long.TryParse(values.FirstOrDefault(), out var revision))
                applied?.Invoke(revision);
            return response.StatusCode == System.Net.HttpStatusCode.OK;
        }
        catch (HttpRequestException) { return false; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return false; }
    }
}
