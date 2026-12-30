using System.Text.Json;
using System.Threading.Channels;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal sealed record AiBenchmarkWorkItem(
    Guid RunId,
    AiReviewSettings ProviderBaseSettings,
    BenchmarkCase[] Cases,
    BenchmarkModelSpec[] Models,
    bool CapturePreviews);

internal sealed class BenchmarkQueue
{
    private const int Capacity = 16;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Channel<AiBenchmarkWorkItem> _channel = Channel.CreateBounded<AiBenchmarkWorkItem>(Capacity);

    public async Task<IDisposable> EnterAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        return new Lease(_gate);
    }

    private sealed class Lease(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    public bool Full => _channel.Reader.Count >= Capacity;

    public bool TryEnqueue(AiBenchmarkWorkItem item) => _channel.Writer.TryWrite(item);

    public ValueTask<AiBenchmarkWorkItem> ReadAsync(CancellationToken ct) => _channel.Reader.ReadAsync(ct);
}

internal sealed class AiBenchmarkWorker(
    IServiceScopeFactory scopes,
    BenchmarkQueue queue,
    ReviewProvider provider,
    BenchmarkPreviews previews,
    ILogger<AiBenchmarkWorker> logger) : BackgroundService
{
    public override async Task StartAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var stale = await db.Set<AiBenchmarkRun>()
            .Where(r => r.Status == "Queued" || r.Status == "Running")
            .ToListAsync(ct);
        if (stale.Count != 0)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var run in stale)
            {
                run.Status = "Failed";
                run.ErrorMessage = "worker_restarted";
                run.CompletedAt = now;
            }
            await db.SaveChangesAsync(ct);
        }
        await base.StartAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var item = await queue.ReadAsync(stoppingToken);
            try
            {
                await RunAsync(item, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                logger.LogError("AI benchmark run {RunId} failed unexpectedly.", item.RunId);
                try
                {
                    using var scope = scopes.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                    var run = await db.Set<AiBenchmarkRun>().FindAsync([item.RunId], CancellationToken.None);
                    if (run != null && run.Status is "Queued" or "Running")
                    {
                        run.Status = "Failed";
                        run.ErrorMessage = "benchmark_error";
                        run.CompletedAt = DateTimeOffset.UtcNow;
                        await db.SaveChangesAsync(CancellationToken.None);
                    }
                }
                catch (Exception)
                {
                    logger.LogError("Could not mark AI benchmark run {RunId} as failed.", item.RunId);
                }
            }
        }
    }

    private async Task RunAsync(AiBenchmarkWorkItem item, CancellationToken ct)
    {
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var run = await db.Set<AiBenchmarkRun>().FindAsync([item.RunId], ct);
            if (run == null || run.Status != "Queued") return;
            run.Status = "Running";
            await db.SaveChangesAsync(ct);
        }

        // Build once per case so the random delimiter is identical across models in this run.
        var cases = item.Cases.Select(c => (Test: c, Prompt: ReviewPrompt.CreateForBenchmark(item.ProviderBaseSettings, c))).ToArray();
        // Benchmark traffic stays completely separate from ai_reviews and ai_usage_logs.
        foreach (var modelSpec in item.Models)
        {
            var modelSettings = new AiReviewSettings
            {
                BaseUrl = item.ProviderBaseSettings.BaseUrl,
                ApiKeyProtected = item.ProviderBaseSettings.ApiKeyProtected,
                AuthHeaderName = item.ProviderBaseSettings.AuthHeaderName,
                ApiVersionQuery = item.ProviderBaseSettings.ApiVersionQuery,
                CustomOrgGuidance = item.ProviderBaseSettings.CustomOrgGuidance,
                Model = modelSpec.Model,
                OutputTokenParameter = modelSpec.OutputTokenParameter,
                MaxOutputTokens = modelSpec.MaxOutputTokens,
                Temperature = modelSpec.Temperature,
                InputCostPerMillionUsd = modelSpec.InputCostPerMillionUsd ?? item.ProviderBaseSettings.InputCostPerMillionUsd,
                OutputCostPerMillionUsd = modelSpec.OutputCostPerMillionUsd ?? item.ProviderBaseSettings.OutputCostPerMillionUsd
            };

            foreach (var (testCase, prompt) in cases)
            {
                ct.ThrowIfCancellationRequested();
                var result = await provider.SendAsync(modelSettings, prompt.System, prompt.Message, probe: false,
                    ct, recordLiveMetrics: false);

                List<AiReviewFinding> predicted = [];
                if (result.Error == null)
                {
                    try { predicted = ReviewOutput.Parse(result.Content!, prompt, benchmark: true); }
                    catch (JsonException ex)
                    {
                        // Only fixed codes can leave the parser. JSON paths can contain arbitrary model text.
                        var reason = ex.Path switch
                        {
                            "$.findings" => "invalid_findings_array",
                            "$.required" => "missing_title_or_path",
                            "$.range" => "invalid_line_range",
                            "$.cweId" => "invalid_cwe_id",
                            "$.startLine" or "$.endLine" => "invalid_line_number",
                            null => "invalid_json",
                            _ => "invalid_finding_field"
                        };
                        result = result with { Error = reason };
                    }
                }

                var expectedCount = testCase.ExpectedFindings.Length;
                var (tp, fp, fn) = result.Error == null
                    ? BenchmarkScoring.ScoreCase(testCase.ExpectedFindings, predicted)
                    : (0, 0, 0);

                var row = new AiBenchmarkResult
                {
                    RunId = item.RunId,
                    Model = modelSpec.Model,
                    CaseId = testCase.CaseId,
                    Outcome = result.Error == null ? "Succeeded" : "Failed",
                    ErrorReason = result.Error,
                    PredictionsJson = result.Error == null
                        ? JsonSerializer.Serialize(predicted.Select(f => new BenchmarkExpectedFinding(
                            f.FilePath, f.StartLine, f.EndLine, f.Category, f.CweId)))
                        : null,
                    ExpectedCount = expectedCount,
                    PredictedCount = result.Error == null ? predicted.Count : 0,
                    TruePositives = tp,
                    FalsePositives = fp,
                    FalseNegatives = fn,
                    LatencyMs = result.Duration,
                    InputTokens = result.Input,
                    OutputTokens = result.Output,
                    EstimatedCostUsd = BenchmarkScoring.ComputeCost(result.Input, result.Output,
                        modelSettings.InputCostPerMillionUsd, modelSettings.OutputCostPerMillionUsd)
                };

                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                if (item.CapturePreviews && !string.IsNullOrWhiteSpace(result.Content))
                    previews.Capture(row.Id, result.Content);
                db.Add(row);
                await db.SaveChangesAsync(ct);
            }
        }

        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var run = await db.Set<AiBenchmarkRun>().FindAsync([item.RunId], ct);
            if (run != null && run.Status == "Running")
            {
                run.Status = "Completed";
                run.CompletedAt = DateTimeOffset.UtcNow;
                await db.SaveChangesAsync(ct);
            }
        }
    }
}
