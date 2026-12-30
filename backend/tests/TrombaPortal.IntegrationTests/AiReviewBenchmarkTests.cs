using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AiReviewBenchmarkTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private const string BenchUrl = "/api/v1/ai-reviews/benchmarks";

    private static ProposeBenchmarkSetRequest SampleSet(string name = "OWASP Core") => new(
        name,
        "Labeled synthetic evaluation cases",
        [
            new BenchmarkCase(
                "sqli-raw",
                "SQL injection in query string",
                "src/OrdersController.cs",
                "@@ -10,5 +10,5 @@\n public void Run(string id) {\n-  var q = \"SELECT * FROM t WHERE id = @id\";\n+  var q = $\"SELECT * FROM t WHERE id = '{id}'\";\n }",
                [new BenchmarkExpectedFinding("src/OrdersController.cs", 12, 12, "CodeSecurity", "CWE-89")]),
            new BenchmarkCase(
                "clean-param",
                "Clean parameterized query (negative case)",
                "src/UsersController.cs",
                "@@ -20,4 +20,4 @@\n public void Get(string id) {\n+  var q = \"SELECT id FROM users WHERE id = @id\";\n }",
                [])
        ]);

    private async Task<BenchmarkRunDetail> WaitRun(Guid runId, string expected = "Completed")
    {
        for (var i = 0; i < 150; i++)
        {
            var detail = await Admin.GetFromJsonAsync<BenchmarkRunDetail>($"{BenchUrl}/runs/{runId}");
            if (detail!.Run.Status == expected) return detail;
            if (detail.Run.Status is not ("Queued" or "Running"))
                Assert.Fail($"Unexpected run status {detail.Run.Status}: {detail.Run.ErrorMessage}");
            await Task.Delay(35);
        }
        throw new TimeoutException("Benchmark run did not finish in time.");
    }

    [Fact]
    public async Task EvaluationSetWorkflowEnforcesRolesValidationVersioningAndApproval()
    {
        using var dev = Client(AuthRoles.Dev);
        using var appsec = Client(AuthRoles.AppSecAuditor);
        using var license = Client(AuthRoles.LicenseAuditor);

        // LicenseAuditor alone has no access.
        Assert.Equal(HttpStatusCode.Forbidden, (await license.GetAsync($"{BenchUrl}/sets")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await license.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet())).StatusCode);

        // Rejects unredacted secrets and disallowed paths.
        var secretCase = SampleSet("Bad Secret") with
        {
            Cases = [SampleSet().Cases[0] with { DiffHunks = "@@ -1,2 +1,2 @@\n+Password=super-secret-value;" }]
        };
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsJsonAsync($"{BenchUrl}/sets", secretCase)).StatusCode);
        var badPathCase = SampleSet("Bad Path") with
        {
            Cases = [SampleSet().Cases[0] with { FilePath = ".env.production" }]
        };
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsJsonAsync($"{BenchUrl}/sets", badPathCase)).StatusCode);

        // Dev proposes version 1 -> Pending.
        var createResp = await dev.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet());
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var v1 = (await createResp.Content.ReadFromJsonAsync<BenchmarkSetDetail>())!;
        Assert.Equal(1, v1.Version);
        Assert.Equal("Pending", v1.Status);

        // Duplicate pending proposal for same name -> 409 Conflict.
        Assert.Equal(HttpStatusCode.Conflict, (await dev.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet())).StatusCode);

        // Dev cannot approve.
        Assert.Equal(HttpStatusCode.Forbidden,
            (await dev.PostAsJsonAsync($"{BenchUrl}/sets/{v1.Id}/decision", new DecideBenchmarkSetRequest("Approve"))).StatusCode);

        // Admin cannot run a Pending set.
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings)).EnsureSuccessStatusCode();
        var pendingRun = await Admin.PostAsJsonAsync($"{BenchUrl}/runs",
            new StartBenchmarkRunRequest(v1.Id, [new BenchmarkModelSpec("model-a")]));
        Assert.Equal(HttpStatusCode.BadRequest, pendingRun.StatusCode);

        // AppSecAuditor rejects v1, Dev proposes v2, AppSecAuditor approves v2.
        var rejectResp = await appsec.PostAsJsonAsync($"{BenchUrl}/sets/{v1.Id}/decision", new DecideBenchmarkSetRequest("Reject"));
        rejectResp.EnsureSuccessStatusCode();
        Assert.Equal("Rejected", (await rejectResp.Content.ReadFromJsonAsync<BenchmarkSetSummary>())!.Status);
        // Repeated decision -> 409.
        Assert.Equal(HttpStatusCode.Conflict,
            (await appsec.PostAsJsonAsync($"{BenchUrl}/sets/{v1.Id}/decision", new DecideBenchmarkSetRequest("Approve"))).StatusCode);

        var v2Resp = await dev.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet());
        Assert.Equal(HttpStatusCode.Created, v2Resp.StatusCode);
        var v2 = (await v2Resp.Content.ReadFromJsonAsync<BenchmarkSetDetail>())!;
        Assert.Equal(2, v2.Version);
        var approveResp = await appsec.PostAsJsonAsync($"{BenchUrl}/sets/{v2.Id}/decision", new DecideBenchmarkSetRequest("Approve"));
        approveResp.EnsureSuccessStatusCode();
        Assert.Equal("Approved", (await approveResp.Content.ReadFromJsonAsync<BenchmarkSetSummary>())!.Status);

        // Audit logs contain metadata only (never diff code).
        var audits = await Db.AuditLogs.Where(a => a.EntityType == "AiBenchmark").ToListAsync();
        Assert.Equal(4, audits.Count);
        Assert.All(audits, a => Assert.DoesNotContain("SELECT * FROM", a.DetailsJson));
    }

    [Fact]
    public async Task MissingLabelsCannotSilentlyBecomeACleanCase()
    {
        var unlabeled = new { caseId = "demo", title = "Example", filePath = "A.cs", diffHunks = "@@ -1 +1 @@\n+Example();" };
        var response = await Admin.PostAsJsonAsync($"{BenchUrl}/sets", new { name = "Missing labels", cases = new[] { unlabeled } });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var noLabels = SampleSet("Null labels") with { Cases = [SampleSet().Cases[0] with { ExpectedFindings = null! }] };
        Assert.Equal(HttpStatusCode.BadRequest, (await Admin.PostAsJsonAsync($"{BenchUrl}/sets", noLabels)).StatusCode);
        Assert.Empty(await Db.Set<AiBenchmarkSet>().ToListAsync());
    }

    [Theory]
    [InlineData("src/example.cs", 15, 1, 0, 0)]
    [InlineData("src/Example.cs", 900, 0, 1, 1)]
    [InlineData("src/Example.cs", 25, 1, 0, 0)]
    [InlineData("src/Example.cs", 26, 0, 1, 1)]
    [InlineData("src/Example.cs", null, 0, 0, 0)]
    public async Task ScoresOriginalPredictionsAndSeparatesFailures(string path, int? line, int tp, int fp, int fn)
    {
        await Enable();
        const string file = "src/Example.cs";
        var proposal = new ProposeBenchmarkSetRequest("Comparison", null,
            [new("example", "Example", file, "@@ -15 +15 @@\n-Previous();\n+Current();",
                [new(file, 15, 15, "CodeSecurity")])]);
        var response = await Admin.PostAsJsonAsync($"{BenchUrl}/sets", proposal);
        var set = (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<BenchmarkSetDetail>())!;
        (await Admin.PostAsJsonAsync($"{BenchUrl}/sets/{set.Id}/decision", new DecideBenchmarkSetRequest("Approve"))).EnsureSuccessStatusCode();
        Respond = _ => Task.FromResult(Answer(line == null ? "invalid" : JsonSerializer.Serialize(new
        {
            findings = new[] { new { filePath = path, startLine = line, title = "Example", category = "CodeSecurity" } }
        })));
        var start = await Admin.PostAsJsonAsync($"{BenchUrl}/runs", new StartBenchmarkRunRequest(set.Id, [new("demo")]));
        var run = await WaitRun((await start.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<BenchmarkRunSummary>())!.Id);
        var result = Assert.Single(run.Results);
        Assert.Null(result.PreviewExpiresAt);
        Assert.Equal(HttpStatusCode.NotFound, (await Admin.GetAsync($"{BenchUrl}/results/{result.Id}/preview")).StatusCode);
        if (line == null) Assert.Equal("invalid_json", result.ErrorReason);
        var score = Assert.Single(run.Run.Scores);
        Assert.Equal(line == null ? "Failed" : "Succeeded", result.Outcome);
        Assert.Equal((tp, fp, fn), (result.TruePositives, result.FalsePositives, result.FalseNegatives));
        Assert.Equal((tp, fp, fn), (score.TruePositives, score.FalsePositives, score.FalseNegatives));
        Assert.Equal(line == null ? 1d : 0d, score.FailureRate);
        if (line == null)
        {
            var stored = await Db.Set<AiBenchmarkResult>().SingleAsync(r => r.RunId == run.Run.Id);
            Assert.Equal(0, stored.FalseNegatives);
            stored.FalseNegatives = 1; // Historical failed runs stored the number of expected labels.
            await Db.SaveChangesAsync();
            Assert.Equal(0, Assert.Single((await WaitRun(run.Run.Id)).Results).FalseNegatives);
        }
    }

    [Fact]
    public async Task ComparesModelsWithEquivalentInputsScoresAccuratelyAndIsolatesFromLiveTraffic()
    {
        // Seed a retained live finding with distinct secret-like text to guarantee benchmark never pulls retained code.
        await Enable(content: true);
        Respond = _ => Task.FromResult(Answer(JsonSerializer.Serialize(new
        {
            findings = new[]
            {
                new
                {
                    filePath = "A.cs", startLine = 2, endLine = 2, title = "Live finding",
                    severity = "High", confidence = "High", category = "CodeSecurity", cweId = "CWE-79",
                    explanation = "LIVE_RETAINED_CONTENT_MUST_NOT_APPEAR_IN_BENCHMARK",
                    suggestedFix = "Fix live"
                }
            }
        })));
        var liveReview = await Wait((await Submit(Request())).ReviewId);
        Assert.Equal(1, liveReview.FindingsCount);
        var liveUsageBefore = await Db.Set<AiUsageLog>().CountAsync();
        var liveReviewsBefore = await Db.Set<AiReview>().CountAsync();
        var liveFindingsBefore = await Db.Set<AiReviewFinding>().CountAsync();
        while (Calls.TryDequeue(out _)) { }

        // Propose and approve evaluation set.
        var setResp = await Admin.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet("Prod Eval"));
        setResp.EnsureSuccessStatusCode();
        var set = (await setResp.Content.ReadFromJsonAsync<BenchmarkSetDetail>())!;
        (await Admin.PostAsJsonAsync($"{BenchUrl}/sets/{set.Id}/decision", new DecideBenchmarkSetRequest("Approve"))).EnsureSuccessStatusCode();

        // Only Admin can start a run.
        using var appsec = Client(AuthRoles.AppSecAuditor);
        var runReq = new StartBenchmarkRunRequest(set.Id, [
            new BenchmarkModelSpec("model-accurate", InputCostPerMillionUsd: 1.0m, OutputCostPerMillionUsd: 2.0m),
            new BenchmarkModelSpec("model-noisy", InputCostPerMillionUsd: 0.5m, OutputCostPerMillionUsd: 1.0m)
        ]);
        Assert.Equal(HttpStatusCode.Forbidden, (await appsec.PostAsJsonAsync($"{BenchUrl}/runs", runReq)).StatusCode);

        // Mock model responses:
        // model-accurate: finds CWE-89 on sqli-raw (TP=1, FP=0, FN=0), finds nothing on clean-param (TP=0, FP=0, FN=0) -> P=1.0, R=1.0
        // model-noisy: finds CWE-89 on sqli-raw AND a false positive on clean-param (TP=1, FP=1, FN=0) -> P=0.5, R=1.0
        Respond = async req =>
        {
            var body = await req.Content!.ReadAsStringAsync();
            Assert.DoesNotContain("LIVE_RETAINED_CONTENT_MUST_NOT_APPEAR_IN_BENCHMARK", body);
            using var doc = JsonDocument.Parse(body);
            var model = doc.RootElement.GetProperty("model").GetString();
            var userMsg = doc.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
            var isSqli = userMsg.Contains("OrdersController.cs", StringComparison.Ordinal);

            if (isSqli)
            {
                return Answer(JsonSerializer.Serialize(new
                {
                    findings = new[]
                    {
                        new { filePath = "src/OrdersController.cs", startLine = 12, endLine = 12, title = "SQLi", severity = "High", confidence = "High", category = "CodeSecurity", cweId = "CWE-89" }
                    }
                }));
            }

            if (model == "model-noisy")
            {
                return Answer(JsonSerializer.Serialize(new
                {
                    findings = new[]
                    {
                        new { filePath = "src/UsersController.cs", startLine = 21, endLine = 21, title = "Spurious", severity = "Low", confidence = "Low", category = "CodeSecurity", cweId = "CWE-89" }
                    }
                }));
            }

            return Answer("""{"findings":[]}""");
        };

        var startResp = await Admin.PostAsJsonAsync($"{BenchUrl}/runs", runReq);
        Assert.Equal(HttpStatusCode.Accepted, startResp.StatusCode);
        var queued = (await startResp.Content.ReadFromJsonAsync<BenchmarkRunSummary>())!;
        var completed = await WaitRun(queued.Id);

        Assert.Equal(4, Calls.Count); // 2 models x 2 cases
        var messages = Calls.Select(body =>
        {
            using var request = JsonDocument.Parse(body);
            return request.RootElement.GetProperty("messages").GetRawText();
        }).GroupBy(text => text).ToArray();
        Assert.Equal(2, messages.Length);
        Assert.All(messages, group => Assert.Equal(2, group.Count()));
        Assert.Equal(set.CasesSha256, completed.Run.CasesSha256);
        Assert.Equal(4, completed.Results.Length);

        var accurate = completed.Run.Scores.Single(s => s.Model == "model-accurate");
        Assert.Equal(1.0, accurate.Precision!.Value, 6);
        Assert.Equal(1.0, accurate.Recall!.Value, 6);
        Assert.Equal(1.0, accurate.F1Score!.Value, 6);
        Assert.Equal(0, accurate.FailedCases);
        Assert.Equal(60, accurate.TotalTokens); // 2 cases x (20 in + 10 out)
        Assert.Equal(0.000080m, accurate.EstimatedCostUsd);

        var noisy = completed.Run.Scores.Single(s => s.Model == "model-noisy");
        Assert.Equal(0.5, noisy.Precision!.Value, 6);
        Assert.Equal(1.0, noisy.Recall!.Value, 6);
        Assert.Equal(1, noisy.FalsePositives);
        Assert.Equal(0.000040m, noisy.EstimatedCostUsd);

        // Live traffic tables MUST be completely untouched by benchmark execution.
        Assert.Equal(liveUsageBefore, await Db.Set<AiUsageLog>().CountAsync());
        Assert.Equal(liveReviewsBefore, await Db.Set<AiReview>().CountAsync());
        Assert.Equal(liveFindingsBefore, await Db.Set<AiReviewFinding>().CountAsync());

        // AppSec/Dev can list runs and inspect results.
        var runs = await appsec.GetFromJsonAsync<BenchmarkRunSummary[]>($"{BenchUrl}/runs");
        Assert.Contains(runs!, r => r.Id == completed.Run.Id);
    }

    [Fact]
    public async Task PreviewRequiresAdminAndExplicitCaptureAndIsPurged()
    {
        await Enable();
        var proposal = await Admin.PostAsJsonAsync($"{BenchUrl}/sets", SampleSet());
        var set = (await proposal.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<BenchmarkSetDetail>())!;
        (await Admin.PostAsJsonAsync($"{BenchUrl}/sets/{set.Id}/decision", new DecideBenchmarkSetRequest("Approve"))).EnsureSuccessStatusCode();
        Respond = _ => Task.FromResult(Answer("""{"findings":[{"filePath":"src/OrdersController.cs","startLine":12,"title":"Bearer secret123","cweId":89}]}"""));
        var start = await Admin.PostAsJsonAsync($"{BenchUrl}/runs", new StartBenchmarkRunRequest(set.Id, [new("demo")], true));
        var run = await WaitRun((await start.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<BenchmarkRunSummary>())!.Id);
        var result = run.Results.Single(r => r.CaseId == "sqli-raw");
        Assert.Equal(1, result.TruePositives);
        Assert.Equal("CWE-89", Assert.Single(result.Predicted!).CweId);
        Assert.Equal(result.Expected, result.Predicted);
        Assert.DoesNotContain("secret123", JsonSerializer.Serialize(run));
        var url = $"{BenchUrl}/results/{result.Id}/preview";
        using var auditor = Client(AuthRoles.AppSecAuditor);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync(url)).StatusCode);
        var response = await Admin.GetAsync(url);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var preview = (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<BenchmarkPreview>())!;
        Assert.Contains("[REDACTED_SECRET]", preview.Text);
        Assert.DoesNotContain("secret123", preview.Text);
        Assert.InRange(preview.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(1439), DateTimeOffset.UtcNow.AddHours(24));
        (await Admin.PostAsync("/api/v1/admin/ai-review/purge-snippets", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.NotFound, (await Admin.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task RestartReconcilesInterruptedBenchmarkRuns()
    {
        var set = new AiBenchmarkSet
        {
            Name = "Restart Set", NameKey = "restart set", Version = 1, Status = "Approved",
            CasesJson = "[]", CasesSha256 = "abc", ProposedBy = "tests", ProposedAt = DateTimeOffset.UtcNow
        };
        Db.Add(set);
        await Db.SaveChangesAsync();
        Db.AddRange(
            new AiBenchmarkRun { BenchmarkSetId = set.Id, SetName = set.Name, SetVersion = 1, CasesSha256 = "abc", PromptVersion = "v1", Status = "Queued", ModelsJson = "[]", CreatedBy = "tests", CreatedAt = DateTimeOffset.UtcNow },
            new AiBenchmarkRun { BenchmarkSetId = set.Id, SetName = set.Name, SetVersion = 1, CasesSha256 = "abc", PromptVersion = "v1", Status = "Running", ModelsJson = "[]", CreatedBy = "tests", CreatedAt = DateTimeOffset.UtcNow });
        await Db.SaveChangesAsync();

        await using var restarted = Start();
        using var client = restarted.CreateClient();
        Assert.Equal(2, await Db.Set<AiBenchmarkRun>().CountAsync(r => r.Status == "Failed" && r.ErrorMessage == "worker_restarted"));
    }
}
