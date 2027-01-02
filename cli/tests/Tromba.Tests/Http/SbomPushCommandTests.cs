using System.Net;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>`tromba sbom push` sends an SBOM and asks the portal nothing, so that a vendor key is enough.</summary>
public sealed class SbomPushCommandTests : IDisposable
{
    private const string Key = "trmb_vendor_secret";
    private const string Accepted = """
        {"scanId":"22222222-2222-2222-2222-222222222222","projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"acme-app","branch":"main",
         "baselineMoved":true,"counts":{"components":3,"imported":2,"direct":1,"transitive":1,"duplicates":0,"skipped":{}},"warnings":["1 component was left out"]}
        """;

    private readonly PortalSuppressionTests.Repo _repo = new("lodash", "4.17.20");
    private readonly MockHttpHandler _http;
    private Func<int, HttpResponseMessage> _answer = _ => MockHttpHandler.Json(Accepted, HttpStatusCode.Created);
    private int _calls;

    public SbomPushCommandTests() => _http = new MockHttpHandler(_ => _answer(++_calls));

    private string SbomFile
    {
        get
        {
            var file = Path.Combine(_repo.Root, "vendor.cdx.json");
            File.WriteAllText(file, """{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}""");
            return file;
        }
    }

    [Fact]
    public async Task A_file_is_sent_as_it_is()
    {
        var run = await RunAsync("push", SbomFile, "--portal-project", "Acme-App", "--portal-branch", "main", "--commit-sha", "abc1234", "--product-version", "4.2");

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        var sent = OnlyRequest();
        Assert.Contains("""{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}""", sent.Body);
        Assert.Contains("vendor.cdx.json", sent.Body);
        Assert.Equal(("acme-app", "main", "abc1234", "4.2"), (Field(sent, "projectSlug"), Field(sent, "branch"), Field(sent, "commitSha"), Field(sent, "productVersion")));
        Assert.Contains("Sent 2 of 3 component(s) to acme-app, branch main: this is now the project's inventory", run.Output);
        Assert.Contains("https://portal/projects/11111111-1111-1111-1111-111111111111", run.Output);
        Assert.Contains("warning: 1 component was left out", run.Error);
    }

    [Fact]
    public async Task Generate_sends_an_sbom_of_the_folder_without_findings_and_asks_nothing_else()
    {
        var run = await RunAsync("push", "--generate", _repo.Root, "--portal-project", "acme-app");

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        var sent = OnlyRequest();
        Assert.Contains("pkg:npm/lodash@4.17.20", sent.Body);
        Assert.Contains("\"specVersion\": \"1.6\"", sent.Body);
        Assert.DoesNotContain("\"vulnerabilities\"", sent.Body);
        Assert.DoesNotContain("name=productVersion", sent.Body);
    }

    [Fact]
    public async Task Generate_sends_nothing_when_the_sbom_would_be_incomplete()
    {
        File.Delete(Path.Combine(_repo.Root, "package-lock.json"));

        var run = await RunAsync("push", "--generate", _repo.Root, "--portal-project", "acme-app");

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains("nothing was sent", run.Error);
        Assert.Empty(_http.Requests);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, """{"detail":"This API key may only send SBOMs to its own vendor project."}""", "its own vendor project")]
    [InlineData(HttpStatusCode.BadRequest, """{"title":"x","errors":{"branch":["branch is required."]}}""", "branch is required.")]
    [InlineData(HttpStatusCode.Unauthorized, "", "check --api-key")]
    [InlineData(HttpStatusCode.InternalServerError, "<html>trmb_vendor_secret</html>", "HTTP 500")]
    [InlineData(HttpStatusCode.NotFound, """{"detail":"no key trmb_vendor_secret here"}""", "[redacted]")]
    [InlineData(HttpStatusCode.Created, "{}", "unexpected answer")]
    public async Task A_refusal_exits_2_and_says_why(HttpStatusCode status, string body, string why)
    {
        _answer = _ => MockHttpHandler.Json(body, status);

        var run = await RunAsync("push", SbomFile, "--portal-project", "acme-app");

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains(why, run.Error);
    }

    [Fact]
    public async Task A_busy_portal_is_asked_again()
    {
        _answer = call => call < 3 ? MockHttpHandler.Status(call == 1 ? HttpStatusCode.TooManyRequests : HttpStatusCode.ServiceUnavailable)
            : MockHttpHandler.Json(Accepted, HttpStatusCode.Created);

        var run = await RunAsync("push", SbomFile, "--portal-project", "acme-app");

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        Assert.Equal(3, _http.Requests.Count);
        Assert.All(_http.Requests, r => Assert.Contains("CycloneDX", r.Body));
    }

    [Fact]
    public async Task An_unreachable_portal_exits_2()
    {
        _answer = _ => throw new HttpRequestException("DNS failure");

        var run = await RunAsync("push", SbomFile, "--portal-project", "acme-app");

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains("portal unreachable", run.Error);
    }

    [Theory]
    [InlineData("which project", "push", "FILE")]
    [InlineData("name the SBOM file", "push", "--portal-project", "acme-app")]
    [InlineData("missing.json", "push", "missing.json", "--portal-project", "acme-app")]
    [InlineData("unknown option", "push", "FILE", "--push")]
    [InlineData("unknown command", "pull")]
    public async Task Wrong_use_sends_nothing(string why, params string[] args)
    {
        var run = await RunAsync([.. args.Select(a => a == "FILE" ? SbomFile : a)]);

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains(why, run.Error);
        Assert.Empty(_http.Requests);
    }

    private MockHttpHandler.Request OnlyRequest()
    {
        var request = Assert.Single(_http.Requests);
        Assert.Equal((HttpMethod.Post, "/api/v1/sbom-imports", Key), (request.Method, request.Path, request.Headers["X-Api-Key"]));
        return request;
    }

    private static string Field(MockHttpHandler.Request request, string name)
    {
        var lines = request.Body.Split("\r\n");
        var at = Array.FindIndex(lines, l => l.StartsWith("Content-Disposition", StringComparison.Ordinal) && l.EndsWith($"name={name}", StringComparison.Ordinal));
        Assert.True(at >= 0, $"{name} was not sent");
        return lines[Array.IndexOf(lines, "", at) + 1];
    }

    /// <summary>Every run checks that the key is not shown.</summary>
    private async Task<(int Exit, string Output, string Error)> RunAsync(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = name => name switch { "TROMBA_PORTAL_URL" => "https://portal", "TROMBA_API_KEY" => Key, _ => null },
            HttpHandler = _http,
        };
        var exit = await CliApp.RunAsync(["sbom", .. args, "--verbose"], stdout, stderr, false, deps, TestContext.Current.CancellationToken);
        Assert.DoesNotContain(Key, stdout.ToString() + stderr);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    public void Dispose()
    {
        _http.Dispose();
        _repo.Dispose();
    }
}
