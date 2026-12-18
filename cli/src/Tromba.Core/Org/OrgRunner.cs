using System.Diagnostics;
using System.Text.Json;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Org;

/// <summary>Scan callback: repository, previous report to diff against (or null).</summary>
public delegate Task<ScanOutcome> OrgScan(OrgRepo repo, string? baselinePath, CancellationToken ct);

/// <summary>
/// Org-wide run: scans every repository (bounded parallelism), writes <c>repos/&lt;slug&gt;/report.json</c> + <c>report.html</c>,
/// diffs each repository against its previous report (baseline new/resolved), appends <c>history.json</c>, and writes the
/// aggregate <c>org-summary.json</c> and <c>index.html</c>. One repository failing never stops the others.
/// </summary>
public static class OrgRunner
{
    public const string HistoryFile = "history.json";
    public const string SummaryFile = "org-summary.json";
    public const string IndexFile = "index.html";
    public const string LastCompleteReportFile = "last-complete-report.json";

    public static async Task<OrgSummary> RunAsync(
        IReadOnlyList<OrgRepo> repos, string outDir, OrgScan scan, int parallel, int keepRuns, bool diffPrevious,
        Func<DateTimeOffset> clock, Action<string> progress, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.Combine(outDir, "repos"));
        var historyPath = Path.Combine(outDir, HistoryFile);
        var history = OrgHistory.Load(historyPath);

        var results = new OrgRepoResult[repos.Count];
        using var gate = new SemaphoreSlim(Math.Max(1, parallel));
        var tasks = repos.Select(async (repo, i) =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                results[i] = await ScanOne(repo, outDir, scan, diffPrevious, progress, ct).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }
        }).ToList();
        await Task.WhenAll(tasks).ConfigureAwait(false);

        var ok = results.Where(r => r.Report is not null).ToList();
        var totals = OrgCounts.Sum(ok.Select(OrgCounts.Of));
        var now = ScanPipeline.FormatTimestamp(clock());
        var run = new OrgRun(now, totals, ok.ToDictionary(r => r.Repo.Slug, OrgCounts.Of, StringComparer.Ordinal));
        history.Add(run);
        var kept = history.Skip(Math.Max(0, history.Count - keepRuns)).ToList();
        OrgHistory.Save(historyPath, kept, keepRuns);

        var summary = new OrgSummary
        {
            GeneratedAt = now,
            Source = ok.Select(r => r.Report!.Metadata.AdvisorySource).Distinct(StringComparer.Ordinal).FirstOrDefault() ?? "",
            Repos = results,
            Totals = totals,
            Shared = OrgSummary.SharedPackages(results),
            History = kept,
            ExitCode = results.Select(r => r.ExitCode).DefaultIfEmpty(0).Max(),
        };

        AtomicFile.Write(Path.Combine(outDir, SummaryFile), SummaryJson(summary));
        AtomicFile.Write(Path.Combine(outDir, IndexFile), FileUtil.Utf8NoBom.GetBytes(OrgIndexRenderer.Render(summary)));
        return summary;
    }

    private static async Task<OrgRepoResult> ScanOne(OrgRepo repo, string outDir, OrgScan scan, bool diffPrevious, Action<string> progress, CancellationToken ct)
    {
        var dir = Path.Combine(outDir, "repos", repo.Slug);
        Directory.CreateDirectory(dir);
        var reportPath = Path.Combine(dir, "report.json");
        var lastCompletePath = Path.Combine(dir, LastCompleteReportFile);
        if (!Engine.Baseline.IsCompleteReport(lastCompletePath) && Engine.Baseline.IsCompleteReport(reportPath))
        {
            AtomicFile.Write(lastCompletePath, File.ReadAllBytes(reportPath));
        }

        string? baseline = diffPrevious && Engine.Baseline.IsCompleteReport(lastCompletePath) ? lastCompletePath : null;
        var sw = Stopwatch.StartNew();
        ScanOutcome outcome;
        try
        {
            outcome = await scan(repo, baseline, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or HttpRequestException)
        {
            progress($"{repo.Name}: error: {ex.Message}");
            return new OrgRepoResult { Repo = repo, FatalError = ex.Message, ExitCode = ExitCodes.OperationalError, DurationSeconds = sw.Elapsed.TotalSeconds };
        }

        if (outcome.FatalError is not null)
        {
            progress($"{repo.Name}: error: {outcome.FatalError}");
            return new OrgRepoResult { Repo = repo, FatalError = outcome.FatalError, ExitCode = ExitCodes.OperationalError, DurationSeconds = sw.Elapsed.TotalSeconds };
        }

        var report = outcome.Report;
        var reportBytes = JsonReport.Serialize(report);
        AtomicFile.Write(reportPath, reportBytes);
        if (report.AssessmentStatus == AssessmentStatuses.Complete)
        {
            if (report.Metadata.ReportView is { Kind: "filtered" } view)
            {
                if (outcome.AllActiveFindings.Count == view.Total)
                    AtomicFile.Write(lastCompletePath, JsonReport.Serialize(outcome.FullReport()));
            }
            else if (report.Metadata.ReportView is null or { Kind: "full" })
            {
                AtomicFile.Write(lastCompletePath, reportBytes);
            }
        }

        AtomicFile.Write(Path.Combine(dir, "report.html"), FileUtil.Utf8NoBom.GetBytes(HtmlRenderer.Render(report, FileManifestLocator.ForTarget(repo.Path))));
        var plan = ActionPlan.Build(report);
        // A repository with no NuGet/npm inputs AND no applicable/failed managed scanner work is reported as empty.
        var isEmpty = report.Coverage.Discovered == 0
            && (report.Managed is null || report.Managed.Runs.All(x => x.Status == ManagedRunStatuses.Inapplicable));
        var exit = isEmpty ? ExitCodes.Ok : ExitCodes.Compute(report.AssessmentStatus, report.PolicyStatus);
        var mNote = report.Managed is { } ms ? $", managed {ms.Findings.Count} finding(s)" : "";
        progress($"{repo.Name}: {report.Findings.Count} finding(s){mNote}, assessment {report.AssessmentStatus}, policy {report.PolicyStatus} ({sw.Elapsed.TotalSeconds:0.0}s)");
        return new OrgRepoResult
        {
            Repo = repo,
            Report = report,
            ExitCode = exit,
            DurationSeconds = sw.Elapsed.TotalSeconds,
            QuickWinPackages = plan.QuickWins,
            AffectedPackages = plan.TotalPackages,
        };
    }

    public static byte[] SummaryJson(OrgSummary s)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("schema", "tromba-org-summary/1");
            w.WriteString("generatedAt", s.GeneratedAt);
            w.WriteString("toolVersion", ToolInfo.Version);
            w.WriteString("advisorySource", s.Source);
            w.WriteNumber("exitCode", s.ExitCode);
            w.WritePropertyName("totals");
            Counts(w, s.Totals);
            if (s.History.Count > 1)
            {
                w.WritePropertyName("previousTotals");
                Counts(w, s.History[^2].Totals);
            }

            w.WriteStartArray("repos");
            foreach (var r in s.ByRisk)
            {
                w.WriteStartObject();
                w.WriteString("name", r.Repo.Name);
                w.WriteString("slug", r.Repo.Slug);
                w.WriteString("path", r.Repo.Path);
                w.WriteString("status", r.Status);
                w.WriteNumber("exitCode", r.ExitCode);
                if (r.FatalError is not null)
                {
                    w.WriteString("error", r.FatalError);
                }
                else
                {
                    w.WriteString("assessmentStatus", r.Report!.AssessmentStatus);
                    w.WriteString("policyStatus", r.Report.PolicyStatus);
                    w.WritePropertyName("counts");
                    Counts(w, OrgCounts.Of(r));
                    w.WriteNumber("affectedPackages", r.AffectedPackages);
                    w.WriteNumber("quickWinPackages", r.QuickWinPackages);
                    w.WriteNumber("coveragePercent", Math.Round(r.Coverage, 1));
                    if (r.New is { } n) w.WriteNumber("new", n);
                    if (r.Resolved is { } res) w.WriteNumber("resolved", res);
                    if (r.Report.Managed is { } mSec)
                    {
                        w.WriteStartObject("managed");
                        w.WriteNumber("runs", mSec.Runs.Count);
                        w.WriteNumber("failedRuns", mSec.Runs.Count(x => x.Status == ManagedRunStatuses.Failed));
                        w.WriteNumber("findings", mSec.Findings.Count);
                        w.WriteNumber("blocking", mSec.Findings.Count(mf => r.Report.Metadata.PolicyDecision?.BlocksManaged(mf) == true));
                        w.WriteEndObject();
                    }

                    w.WriteString("report", $"repos/{r.Repo.Slug}/report.json");
                    w.WriteString("html", $"repos/{r.Repo.Slug}/report.html");
                }

                w.WriteNumber("durationSeconds", Math.Round(r.DurationSeconds, 2));
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("sharedPackages");
            foreach (var p in s.Shared.Where(p => p.Repos.Count > 1))
            {
                w.WriteStartObject();
                w.WriteString("ecosystem", p.Ecosystem);
                w.WriteString("name", p.Name);
                w.WriteString("version", p.Version);
                w.WriteString("maxSeverity", p.MaxSeverity);
                w.WriteBoolean("kev", p.Kev);
                if (p.TargetFix is not null) w.WriteString("targetFix", p.TargetFix);
                w.WriteNumber("advisories", p.Advisories);
                w.WriteStartArray("repos");
                foreach (var r in p.Repos) w.WriteStringValue(r);
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return ms.ToArray();
    }

    private static void Counts(Utf8JsonWriter w, OrgCounts c)
    {
        w.WriteStartObject();
        w.WriteNumber("critical", c.Critical);
        w.WriteNumber("high", c.High);
        w.WriteNumber("medium", c.Medium);
        w.WriteNumber("low", c.Low);
        w.WriteNumber("unknown", c.Unknown);
        w.WriteNumber("kev", c.Kev);
        w.WriteNumber("fixable", c.Fixable);
        w.WriteNumber("findings", c.Findings);
        w.WriteEndObject();
    }
}
