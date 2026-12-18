using System.Security.Cryptography;
using System.Text.Json;
using Tromba.Tests.Unit;

namespace Tromba.Tests.Integration;

public class CliTests
{
    private static readonly string Src = "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        // Mixed fixture minus the intentionally broken/unsupported inputs → complete assessment.
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    [Fact]
    public async Task Json_report_goes_to_stdout_validates_against_schema_and_stderr_carries_warnings()
    {
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json");
        Assert.Equal(2, r.ExitCode); // broken lockfile → partial → 2 wins over policy fail
        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        Assert.Equal("partial", root.GetProperty("assessmentStatus").GetString());
        Assert.Equal("fail", root.GetProperty("policyStatus").GetString());
        Assert.Contains("NPM_LOCK_PARSE_ERROR", r.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("NPM_LOCK_PARSE_ERROR", r.Stdout.Split('\n')[0], StringComparison.Ordinal);

        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, root));

        var meta = root.GetProperty("metadata");
        Assert.Equal("2026-01-02T03:04:05Z", meta.GetProperty("scanTimestamp").GetString());
        Assert.True(Path.IsPathRooted(meta.GetProperty("targetPath").GetString()));
        Assert.Equal(1, meta.GetProperty("withdrawnFiltered").GetInt32());
        Assert.All(meta.GetProperty("assessedFiles").EnumerateArray(), f => Assert.Matches("^[0-9a-f]{64}$", f.GetProperty("sha256").GetString()!));
        Assert.DoesNotContain("\\u003E", r.Stdout, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\r", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Findings_cover_merge_severity_fix_and_chain_expectations()
    {
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json");
        using var doc = JsonDocument.Parse(r.Stdout);
        var findings = doc.RootElement.GetProperty("findings").EnumerateArray().ToList();
        string Id(JsonElement f) => f.GetProperty("advisory").GetProperty("id").GetString()!;
        Assert.Equal(
            ["GHSA-ghhp-997w-qr28", "GHSA-67hx-6x53-jw92", "GHSA-5crp-9r3c-p9vr", "GHSA-35jh-r3h4-6jhm", "GHSA-ms00-0000-0000", "GHSA-sqlc-0000-0000", "GHSA-fa00-0000-0000", "GHSA-legacy-0000-0000"],
            findings.Select(Id));

        var nj = findings.Single(f => Id(f) == "GHSA-5crp-9r3c-p9vr");
        Assert.Equal(["CVE-2024-21907", "NUGET-2024-0001"], nj.GetProperty("advisory").GetProperty("aliases").EnumerateArray().Select(a => a.GetString()));
        Assert.Equal("2023-12-01T00:00:00Z", nj.GetProperty("advisory").GetProperty("published").GetString());
        Assert.Equal("high", nj.GetProperty("severity").GetProperty("normalized").GetString());
        Assert.Equal(7.5, nj.GetProperty("severity").GetProperty("rawScore").GetDouble());
        Assert.Equal("major", nj.GetProperty("upgradeType").GetString());
        Assert.Equal(3, nj.GetProperty("locations").GetArrayLength());

        var stew = findings.Single(f => Id(f) == "GHSA-ghhp-997w-qr28");
        Assert.Equal("4.5.1", stew.GetProperty("recommendedFix").GetString());
        Assert.Equal(["Api.csproj", "Acme.Http@1.0.0", "System.Text.Encodings.Web@4.5.0"], stew.GetProperty("dependencyPath").EnumerateArray().Select(a => a.GetString()));

        // v4-only advisory: scored from the CVSS:4.0 vector (6.9 medium), outranking its LOW database label.
        var ms = findings.Single(f => Id(f) == "GHSA-ms00-0000-0000");
        Assert.Equal("medium", ms.GetProperty("severity").GetProperty("normalized").GetString());
        Assert.Equal(6.9, ms.GetProperty("severity").GetProperty("rawScore").GetDouble());
        Assert.Equal("CVSS_V4 (GHSA-ms00-0000-0000)", ms.GetProperty("severity").GetProperty("source").GetString());

        var fa = findings.Single(f => Id(f) == "GHSA-fa00-0000-0000");
        Assert.True(fa.GetProperty("testOnly").GetBoolean());
        Assert.False(fa.GetProperty("isFixable").GetBoolean());

        var babel = findings.Single(f => Id(f) == "GHSA-67hx-6x53-jw92");
        Assert.Equal("critical", babel.GetProperty("severity").GetProperty("normalized").GetString());
        Assert.False(babel.GetProperty("severity").TryGetProperty("rawScore", out _));
        Assert.True(babel.GetProperty("dependencyContext").GetProperty("isDev").GetBoolean());
        Assert.Equal("7.23.2", babel.GetProperty("recommendedFix").GetString());

        var metrics = doc.RootElement.GetProperty("metrics");
        Assert.Equal(8, metrics.GetProperty("totalFindings").GetInt32());
        Assert.Equal(1, metrics.GetProperty("testOnlyFindings").GetInt32());
    }

    [Fact]
    public async Task Exit_codes_zero_one_two()
    {
        var repo = CleanRepo();
        Assert.Equal(1, (await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json")).ExitCode);
        Assert.Equal(0, (await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none")).ExitCode);
        Assert.Equal(0, (await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--min-severity", "critical", "--filter-affects-policy", "--fail-on", "critical", "--exclude-advisory", "GHSA-ghhp-997w-qr28,CVE-2023-45133")).ExitCode);
        Assert.Equal(1, (await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none", "--fail-on-unassessed")).ExitCode);
        Assert.Equal(2, (await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json", "--fail-on", "none")).ExitCode);
    }

    [Fact]
    public async Task No_assessable_projects_is_failed_exit_two()
    {
        var empty = TestSupport.NewTempDir();
        var r = await TestSupport.RunCli("scan", empty, "--source", Src, "--format", "json");
        Assert.Equal(2, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        Assert.Equal("failed", doc.RootElement.GetProperty("assessmentStatus").GetString());
        Assert.Equal("not-evaluated", doc.RootElement.GetProperty("policyStatus").GetString());
        Assert.Equal("NO_ASSESSABLE_PROJECTS", doc.RootElement.GetProperty("operationalErrors")[0].GetProperty("code").GetString());
    }

    [Fact]
    public async Task Provider_failure_is_failed_and_bad_advisory_file_is_partial()
    {
        var repo = CleanRepo();
        var missing = await TestSupport.RunCli("scan", repo, "--source", "local:" + Path.Combine(repo, "nope"), "--format", "json");
        Assert.Equal(2, missing.ExitCode);
        using (var doc = JsonDocument.Parse(missing.Stdout))
        {
            Assert.Equal("failed", doc.RootElement.GetProperty("assessmentStatus").GetString());
        }

        var adv = TestSupport.CopyToTemp(TestSupport.Advisories);
        File.WriteAllText(Path.Combine(adv, "bad.json"), "{ not json");
        var partial = await TestSupport.RunCli("scan", repo, "--source", "local:" + adv, "--format", "json");
        Assert.Equal(2, partial.ExitCode);
        using var pdoc = JsonDocument.Parse(partial.Stdout);
        Assert.Equal("partial", pdoc.RootElement.GetProperty("assessmentStatus").GetString());
        Assert.Equal(8, pdoc.RootElement.GetProperty("findings").GetArrayLength()); // partial results still emitted
    }

    [Theory]
    [InlineData("scan", "--bogus")]
    [InlineData("scan", "--format", "xml")]
    [InlineData("scan", "--fixable-only", "--unfixable-only")]
    [InlineData("scan", "--max-width", "20")]
    [InlineData("scan", "--source", "pypi")]
    [InlineData("scan", "--source", "local:")]
    [InlineData("scan", "--tui", "--no-tui")]
    [InlineData("tui", "--tui", "--no-tui")]
    [InlineData("scan", "--split-by", "service")]
    [InlineData("scan", "--exclude-package", "pypi:x")]
    [InlineData("scan", "--min-coverage", "101")]
    [InlineData("scan", "a", "b")]
    public async Task Usage_errors_exit_two_with_empty_stdout(params string[] args)
    {
        var withSource = args.Length > 1 && args.Contains("--source") ? args : [.. args, "--source", Src];
        var r = await TestSupport.RunCli(withSource);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.StartsWith("error:", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Help_and_version_exit_zero_on_stdout()
    {
        var h = await TestSupport.RunCli("--help");
        Assert.Equal(0, h.ExitCode);
        Assert.Contains("PRIVACY & NETWORK", h.Stdout, StringComparison.Ordinal);
        var v = await TestSupport.RunCli("--version");
        // The release workflow builds with -p:Version=<tag>, so compare with the built version instead of a literal.
        Assert.Equal($"tromba {Tromba.Model.ToolInfo.Version}\n", v.Stdout);
        Assert.Matches(@"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$", Tromba.Model.ToolInfo.Version);
    }

    [Fact]
    public async Task Output_is_written_atomically_and_never_overwritten_on_fatal_error()
    {
        var outDir = TestSupport.NewTempDir();
        var outFile = Path.Combine(outDir, "report.json");
        File.WriteAllText(outFile, "previous");

        var bad = await TestSupport.RunCli("scan", Path.Combine(outDir, "missing-target"), "--source", Src, "--format", "json", "--output", outFile);
        Assert.Equal(2, bad.ExitCode);
        Assert.Equal("previous", File.ReadAllText(outFile));

        var badArgs = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json", "--output", outFile, "--sort", "nope");
        Assert.Equal(2, badArgs.ExitCode);
        Assert.Equal("previous", File.ReadAllText(outFile));

        var ok = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--format", "json", "--output", outFile);
        Assert.Equal(1, ok.ExitCode);
        Assert.Equal("", ok.Stdout);
        var bytes = File.ReadAllBytes(outFile);
        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, "no BOM");
        using var _ = JsonDocument.Parse(bytes);
        Assert.Equal(["report.json"], Directory.GetFiles(outDir).Select(Path.GetFileName)); // no temp files left

        var noParent = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--output", Path.Combine(outDir, "nope", "r.json"));
        Assert.Equal(2, noParent.ExitCode);
    }

    [Fact]
    public async Task Repeated_runs_are_byte_identical()
    {
        var repo = CleanRepo();
        var a = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        var b = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        Assert.Equal(a.Stdout, b.Stdout);
        var ta = await TestSupport.RunCli("scan", repo, "--source", Src, "--view", "detailed", "--show-coverage", "all");
        var tb = await TestSupport.RunCli("scan", repo, "--source", Src, "--view", "detailed", "--show-coverage", "all");
        Assert.Equal(ta.Stdout, tb.Stdout);
    }

    [Fact]
    public async Task Scan_never_mutates_the_target_tree()
    {
        var repo = CleanRepo();
        static Dictionary<string, string> Snapshot(string dir) => Directory.GetFileSystemEntries(dir, "*", SearchOption.AllDirectories)
            .ToDictionary(p => p, p => File.Exists(p) ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))) + File.GetLastWriteTimeUtc(p).Ticks : "dir", StringComparer.Ordinal);
        var before = Snapshot(repo);
        await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        await TestSupport.RunCli("scan", repo, "--source", Src);
        Assert.Equal(before, Snapshot(repo));
    }

    [Fact]
    public async Task Table_output_sanitizes_escape_sequences_and_respects_width()
    {
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--view", "detailed", "--max-width", "80");
        Assert.DoesNotContain('\u001b', r.Stdout);
        Assert.All(r.Stdout.Split('\n'), line => Assert.True(line.Length <= 80, line));
        var wide = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--max-width", "0");
        Assert.Contains("introduced by: Api.csproj -> Acme.Http@1.0.0 -> System.Text.Encodings.Web@4.5.0", wide.Stdout, StringComparison.Ordinal);
        Assert.Contains("WARNING:", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Table_summary_lines_wrap_instead_of_truncating()
    {
        var r = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--max-width", "80");
        var lines = r.Stdout.Split('\n');
        Assert.All(lines, line => Assert.True(line.Length <= 80, line));
        foreach (var prefix in new[] { "Coverage:", "Findings:", "Scope:", "Boundary:" })
        {
            Assert.DoesNotContain(lines, l => l.StartsWith(prefix, StringComparison.Ordinal) && l.EndsWith('…'));
        }

        var text = string.Join(' ', lines.Select(l => l.Trim()));
        Assert.Contains("excluded advisories 0", text, StringComparison.Ordinal);
        Assert.Contains("test-only 1", text, StringComparison.Ordinal);
        Assert.Contains("outside scanned coverage.", text, StringComparison.Ordinal);
        Assert.Contains("upgrade compatibility.", text, StringComparison.Ordinal);

        // At the default width the package column is not capped below what fits.
        var grouped = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--group-by", "package");
        Assert.Contains("NuGet:System.Text.Encodings.Web ", grouped.Stdout, StringComparison.Ordinal);
        Assert.Contains("NuGet:Microsoft.Data.SqlClient ", grouped.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Clean_result_is_qualified_by_scope_source_and_timestamp()
    {
        var repo = CleanRepo();
        var advDir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(advDir, "none.json"), "[]");
        // --max-width 0: the sentence embeds the temp path, which can be long enough to wrap (Windows runners).
        var r = await TestSupport.RunCli("scan", repo, "--source", "local:" + advDir, "--max-width", "0");
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("No known vulnerabilities found in 7 assessed inventories against Local (", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("2026-01-02T03:04:05Z", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Default_interactive_launch_without_tty_runs_cli_mode()
    {
        var r = await TestSupport.RunCli(CleanRepo(), "--source", Src, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        using var _ = JsonDocument.Parse(r.Stdout);
    }
}
