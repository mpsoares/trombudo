using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tromba.Ci;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary><c>tromba ado pr-comment</c> against an in-process fake of the Azure DevOps Git REST API.</summary>
public sealed class AdoCommandTests
{
    private const string Me = "11111111-1111-1111-1111-111111111111";
    private const string Base = "/org/proj-id/_apis/git/repositories/repo-id/pullRequests/42";

    private static Dictionary<string, string?> PipelineEnv(string? token = "job-token") => new()
    {
        ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.com/org/",
        ["SYSTEM_TEAMPROJECTID"] = "proj-id",
        ["SYSTEM_TEAMPROJECT"] = "Project With Spaces",
        ["BUILD_REPOSITORY_ID"] = "repo-id",
        ["BUILD_REPOSITORY_PROVIDER"] = "TfsGit",
        ["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "42",
        ["BUILD_BUILDID"] = "7",
        ["SYSTEM_ACCESSTOKEN"] = token,
    };

    /// <summary>Minimal stateful fake: connectionData, threads list/create/patch, comment patch, statuses.</summary>
    private sealed class FakeAdo
    {
        public JsonArray Threads { get; } = [];
        public List<JsonObject> Statuses { get; } = [];
        public HttpStatusCode? FailAll { get; init; }
        private int _nextId = 100;

        public MockHttpHandler Handler() => new(Route);

        private HttpResponseMessage Route(MockHttpHandler.Request r)
        {
            if (FailAll is { } fail)
            {
                return MockHttpHandler.Status(fail);
            }

            Assert.Equal("dev.azure.com", r.Uri.Host);
            if (r.Path == "/org/_apis/connectionData")
            {
                return MockHttpHandler.Json($$$"""{"authenticatedUser":{"id":"{{{Me}}}"}}""");
            }

            Assert.Contains("api-version=7.1", r.Uri.Query, StringComparison.Ordinal);
            var path = r.Path;
            if (path == Base + "/threads" && r.Method == HttpMethod.Get)
            {
                return MockHttpHandler.Json(new JsonObject { ["value"] = Threads.DeepClone(), ["count"] = Threads.Count }.ToJsonString());
            }

            if (path == Base + "/threads" && r.Method == HttpMethod.Post)
            {
                var body = JsonNode.Parse(r.Body)!.AsObject();
                var id = _nextId++;
                var comment = body["comments"]![0]!.AsObject();
                var thread = new JsonObject
                {
                    ["id"] = id,
                    ["status"] = body["status"]!.GetValue<string>(),
                    ["comments"] = new JsonArray(new JsonObject { ["id"] = 1, ["content"] = comment["content"]!.GetValue<string>(), ["author"] = new JsonObject { ["id"] = Me } }),
                };
                Threads.Add(thread);
                return MockHttpHandler.Json(thread.ToJsonString());
            }

            if (path == Base + "/iterations" && r.Method == HttpMethod.Get)
            {
                return MockHttpHandler.Json("""{"value":[{"id":1,"sourceRefCommit":{"commitId":"aaa"}},{"id":3,"sourceRefCommit":{"commitId":"ccc"}},{"id":2,"sourceRefCommit":{"commitId":"bbb"}}],"count":3}""");
            }

            if (path == Base + "/statuses" && r.Method == HttpMethod.Post)
            {
                Statuses.Add(JsonNode.Parse(r.Body)!.AsObject());
                return MockHttpHandler.Json("{}");
            }

            if (r.Method.Method == "PATCH" && path.StartsWith(Base + "/threads/", StringComparison.Ordinal))
            {
                var parts = path[(Base.Length + "/threads/".Length)..].Split('/');
                var thread = Threads.First(t => t!["id"]!.GetValue<int>() == int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture))!.AsObject();
                var body = JsonNode.Parse(r.Body)!.AsObject();
                if (parts.Length == 1)
                {
                    thread["status"] = body["status"]!.GetValue<string>();
                }
                else
                {
                    var c = thread["comments"]!.AsArray().First(x => x!["id"]!.GetValue<int>() == int.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture))!;
                    c["content"] = body["content"]!.GetValue<string>();
                }

                return MockHttpHandler.Json("{}");
            }

            throw new InvalidOperationException($"unexpected {r.Method} {r.PathAndQuery}");
        }
    }

    private static async Task<TestSupport.CliResult> Run(MockHttpHandler h, Dictionary<string, string?> env, params string[] args)
    {
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = h,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = k => env.GetValueOrDefault(k),
        };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(["ado", .. args], stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static string Write(string content, string name = "body.md")
    {
        var p = Path.Combine(TestSupport.NewTempDir(), name);
        File.WriteAllText(p, content);
        return p;
    }

    private static string Report(string policy, string assessment = "complete", int findings = 2) =>
        Write($$"""{"policyStatus":"{{policy}}","assessmentStatus":"{{assessment}}","findings":[{{string.Join(",", Enumerable.Repeat("{}", findings))}}]}""", "report.json");

    [Fact]
    public async Task First_run_creates_one_thread_then_edits_it_in_place_and_closes_it_when_the_gate_passes()
    {
        var ado = new FakeAdo();
        var h = ado.Handler();
        var r1 = await Run(h, PipelineEnv(), "pr-comment", "--body", Write("## Tromba\n2 findings"), "--report", Report("fail"));
        Assert.Equal(0, r1.ExitCode);
        Assert.Contains("created (active)", r1.Stderr, StringComparison.Ordinal);
        Assert.Single(ado.Threads);
        var content = ado.Threads[0]!["comments"]![0]!["content"]!.GetValue<string>();
        Assert.StartsWith(AdoPullRequestPublisher.Marker("default") + "\n## Tromba", content, StringComparison.Ordinal);
        Assert.All(h.Requests.Where(q => q.Path != "/org/_apis/connectionData"), q => Assert.Equal("Bearer job-token", q.Headers["Authorization"]));

        // Same body, same verdict: nothing is written.
        var before = h.Requests.Count;
        var r2 = await Run(h, PipelineEnv(), "pr-comment", "--body", Write("## Tromba\n2 findings"), "--report", Report("fail"));
        Assert.Contains("unchanged", r2.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(h.Requests.Skip(before), q => q.Method != HttpMethod.Get);

        // Gate passes: comment edited, thread closed, still one thread.
        var r3 = await Run(h, PipelineEnv(), "pr-comment", "--body", Write("## Tromba\nclean"), "--report", Report("pass", findings: 0));
        Assert.Equal(0, r3.ExitCode);
        Assert.Contains("updated (closed)", r3.Stderr, StringComparison.Ordinal);
        Assert.Single(ado.Threads);
        Assert.Equal("closed", ado.Threads[0]!["status"]!.GetValue<string>());
        Assert.EndsWith("clean\n", ado.Threads[0]!["comments"]![0]!["content"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Marker_comments_by_other_identities_and_other_keys_are_ignored()
    {
        var ado = new FakeAdo();
        ado.Threads.Add(new JsonObject
        {
            ["id"] = 5,
            ["status"] = "active",
            ["comments"] = new JsonArray(new JsonObject { ["id"] = 1, ["content"] = AdoPullRequestPublisher.Marker("default") + "\nspoof", ["author"] = new JsonObject { ["id"] = "someone-else" } }),
        });
        ado.Threads.Add(new JsonObject
        {
            ["id"] = 6,
            ["status"] = "active",
            ["comments"] = new JsonArray(new JsonObject { ["id"] = 1, ["content"] = AdoPullRequestPublisher.Marker("npm") + "\nother scan", ["author"] = new JsonObject { ["id"] = Me } }),
        });
        var r = await Run(ado.Handler(), PipelineEnv(), "pr-comment", "--body", Write("x"));
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(3, ado.Threads.Count);
        Assert.Equal("spoof", ado.Threads[0]!["comments"]![0]!["content"]!.GetValue<string>().Split('\n')[1]);
    }

    [Theory]
    [InlineData("fail", "complete", "failed")]
    [InlineData("pass", "complete", "succeeded")]
    [InlineData("fail", "partial", "error")]
    [InlineData("pass", "failed", "error")]
    public async Task Status_maps_the_report_verdict(string policy, string assessment, string expected)
    {
        var ado = new FakeAdo();
        var r = await Run(ado.Handler(), PipelineEnv(), "pr-comment", "--body", Write("x"), "--report", Report(policy, assessment), "--status", "--status-name", "nuget");
        Assert.Equal(0, r.ExitCode);
        var s = Assert.Single(ado.Statuses);
        Assert.Equal(expected, s["state"]!.GetValue<string>());
        Assert.Equal("tromba", s["context"]!["genre"]!.GetValue<string>());
        Assert.Equal("nuget", s["context"]!["name"]!.GetValue<string>());
        Assert.Equal("https://dev.azure.com/org/proj-id/_build/results?buildId=7", s["targetUrl"]!.GetValue<string>());
        Assert.Equal(3, s["iterationId"]!.GetValue<int>());
        // A partial assessment never closes the thread.
        Assert.Equal(policy == "pass" && assessment == "complete" ? "closed" : "active", ado.Threads[0]!["status"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("BBB", 2)] // the scanned commit's iteration, even after a newer push
    [InlineData("unknown", 3)] // otherwise the latest
    public async Task Status_is_posted_on_the_scanned_iteration(string sourceCommit, int expected)
    {
        var ado = new FakeAdo();
        var env = PipelineEnv();
        env["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = sourceCommit;
        var r = await Run(ado.Handler(), env, "pr-comment", "--body", Write("x"), "--report", Report("pass"), "--status");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(expected, Assert.Single(ado.Statuses)["iterationId"]!.GetValue<int>());
    }

    [Fact]
    public async Task Non_pr_builds_and_non_azure_repos_are_skipped_without_network()
    {
        var env = PipelineEnv();
        env.Remove("SYSTEM_PULLREQUEST_PULLREQUESTID");
        var noNet = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network")));
        var r = await Run(noNet, env, "pr-comment", "--body", Write("x"));
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("not a pull request build", r.Stderr, StringComparison.Ordinal);

        var gh = PipelineEnv();
        gh["BUILD_REPOSITORY_PROVIDER"] = "GitHub";
        var r2 = await Run(noNet, gh, "pr-comment", "--body", Write("x"));
        Assert.Equal(0, r2.ExitCode);
        Assert.Contains("GitHub", r2.Stderr, StringComparison.Ordinal);
        Assert.Empty(noNet.Requests);
    }

    [Fact]
    public async Task Pat_wins_over_job_token_and_missing_token_is_an_error()
    {
        var ado = new FakeAdo();
        var h = ado.Handler();
        var env = PipelineEnv();
        env[AdoAuth.PatVariable] = "pat";
        Assert.Equal(0, (await Run(h, env, "pr-comment", "--body", Write("x"))).ExitCode);
        Assert.All(h.Requests, q => Assert.Equal("Basic " + Convert.ToBase64String(":pat"u8.ToArray()), q.Headers["Authorization"]));

        var none = await Run(new FakeAdo().Handler(), PipelineEnv(token: null), "pr-comment", "--body", Write("x"));
        Assert.Equal(2, none.ExitCode);
        Assert.Contains("SYSTEM_ACCESSTOKEN", none.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "Contribute to pull requests")]
    [InlineData(HttpStatusCode.Unauthorized, "token rejected")]
    public async Task Http_failures_explain_the_fix_and_never_echo_the_token(HttpStatusCode code, string hint)
    {
        var r = await Run(new FakeAdo { FailAll = code }.Handler(), PipelineEnv(), "pr-comment", "--body", Write("x"));
        Assert.Equal(2, r.ExitCode);
        Assert.Contains(hint, r.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("job-token", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Creating_requests_are_not_retried()
    {
        var posts = 0;
        var h = new MockHttpHandler(r =>
        {
            if (r.Method == HttpMethod.Post)
            {
                posts++;
                return MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable);
            }

            return r.Path.EndsWith("/connectionData", StringComparison.Ordinal)
                ? MockHttpHandler.Json($$$"""{"authenticatedUser":{"id":"{{{Me}}}"}}""")
                : MockHttpHandler.Json("""{"value":[]}""");
        });
        var r = await Run(h, PipelineEnv(), "pr-comment", "--body", Write("x"));
        Assert.Equal(2, r.ExitCode);
        Assert.Equal(1, posts);
    }

    [Theory]
    [InlineData("http://dev.azure.com/org/")]
    [InlineData("https://user:pw@dev.azure.com/org/")]
    [InlineData("not a url")]
    public async Task Collection_uri_must_be_plain_https(string uri)
    {
        var env = PipelineEnv();
        env["SYSTEM_COLLECTIONURI"] = uri;
        var r = await Run(new FakeAdo().Handler(), env, "pr-comment", "--body", Write("x"));
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("https", r.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("pw@", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Overrides_escape_segments_and_dry_run_sends_nothing()
    {
        var noNet = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network")));
        var r = await Run(noNet, new Dictionary<string, string?>(), "pr-comment", "--body", Write("hello"), "--org-url", "https://ado.example.com/tfs/Coll", "--project", "My Proj", "--repository", "r/x", "--pull-request", "9", "--dry-run", "--key", "nuget");
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("https://ado.example.com/tfs/Coll/My%20Proj/_apis/git/repositories/r%2Fx/pullRequests/9", r.Stdout, StringComparison.Ordinal);
        Assert.Contains(AdoPullRequestPublisher.Marker("nuget") + "\nhello\n", r.Stdout, StringComparison.Ordinal);
        Assert.Empty(noNet.Requests);
    }

    [Theory]
    [InlineData("--status")]
    [InlineData("--key", "bad key")]
    [InlineData("--pull-request", "0")]
    [InlineData("--bogus")]
    public async Task Usage_errors(params string[] extra)
    {
        var r = await Run(new FakeAdo().Handler(), PipelineEnv(), ["pr-comment", "--body", Write("x"), .. extra]);
        Assert.Equal(2, r.ExitCode);
    }

    [Fact]
    public void Oversized_bodies_are_truncated_at_a_line_boundary()
    {
        var body = string.Join("\n", Enumerable.Range(0, 20_000).Select(i => $"line {i} " + new string('x', 20)));
        var c = AdoPullRequestPublisher.ComposeContent("default", body);
        Assert.True(c.Length <= AdoPullRequestPublisher.MaxCommentChars + 1);
        Assert.Contains("_Comment truncated", c, StringComparison.Ordinal);
        Assert.Matches(@"\nline \d+ x{20}\n\n_Comment truncated", c);
    }

    [Fact]
    public void Report_verdict_rejects_non_reports()
    {
        Assert.Throws<AdoException>(() => ReportVerdict.Read(Write("""{"foo":1}""", "x.json")));
        Assert.Throws<AdoException>(() => ReportVerdict.Read(Write("not json", "x.json")));
        Assert.Equal("policy fail, assessment complete, 1 finding", ReportVerdict.Read(Report("fail", findings: 1)).Describe());
    }
}
