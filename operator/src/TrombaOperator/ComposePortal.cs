namespace TrombaOperator;

public sealed class ComposePortal(HttpClient client, IConfiguration configuration)
{
    private readonly int port = configuration.GetValue("FRONTEND_PORT", 5173);

    public async Task<CompaniesResponse> ReadAsync(CancellationToken ct)
    {
        var backend = ReadyAsync("http://backend:8080/readyz", ct);
        var frontend = ReadyAsync("http://frontend/", ct);
        var problems = new List<string>();
        if (!await backend) problems.Add("Backend readiness check failed.");
        if (!await frontend) problems.Add("Frontend home page unavailable.");

        var local = new Company("Local portal", "compose", null,
            problems.Count == 0 ? CompanyState.Running : CompanyState.NotReady,
            $"http://127.0.0.1:{port}", null, VersionStatus.Unknown, false, problems);
        return new CompaniesResponse("local", false, [local]);
    }

    private async Task<bool> ReadyAsync(string url, CancellationToken ct)
    {
        try
        {
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            return response.StatusCode == System.Net.HttpStatusCode.OK;
        }
        catch (HttpRequestException) { return false; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return false; }
    }
}
