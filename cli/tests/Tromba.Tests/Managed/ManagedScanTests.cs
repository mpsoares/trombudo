using System.Text.Json;
using Tromba.Cli;
using Tromba.Config;
using Tromba.Engine;
using Tromba.Managed;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>Managed scanner (Milestone 3.7) contract, native compatibility, and execution tests.</summary>
public sealed class ManagedScanTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private sealed class CountingFakeScanner : IManagedScanner
    {
        public int Calls { get; private set; }

        public Task<ManagedScanResult> ExecuteAsync(ManagedScanRequest request, CancellationToken ct)
        {
            Calls++;
            throw new InvalidOperationException("Managed scanner should not be called during native scans");
        }
    }

    [Fact]
    public async Task M01_native_scan_never_invokes_managed_scanner_and_omits_managed_json_and_loads_legacy_baselines()
    {
        var repo = CleanRepo();
        var fake = new CountingFakeScanner();
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = TestSupport.Deps.HttpHandler,
            Delay = TestSupport.Deps.Delay,
            RestoreRunnerFactory = TestSupport.Deps.RestoreRunnerFactory,
            ToolRunnerFactory = TestSupport.Deps.ToolRunnerFactory,
            ManagedScannerFactory = (_, _) => fake,
        };

        var stdout1 = new StringWriter { NewLine = "\n" };
        var stderr1 = new StringWriter { NewLine = "\n" };
        var exit1 = await CliApp.RunAsync(["scan", repo, "--no-tui", "--source", Src, "--enrich", "none", "--format", "json"],
            stdout1, stderr1, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.PolicyFailure, exit1);
        Assert.Equal(0, fake.Calls);

        var json1 = stdout1.ToString();
        using (var doc = JsonDocument.Parse(json1))
        {
            Assert.False(doc.RootElement.TryGetProperty("managed", out _));
            Assert.Equal(AssessmentStatuses.Complete, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(PolicyStatuses.Fail, doc.RootElement.GetProperty("policyStatus").GetString());
            Assert.Equal(8, doc.RootElement.GetProperty("metrics").GetProperty("totalFindings").GetInt32());
        }

        // Determinism under fixed clock: a second native scan produces byte-identical JSON.
        var stdout2 = new StringWriter { NewLine = "\n" };
        var stderr2 = new StringWriter { NewLine = "\n" };
        var exit2 = await CliApp.RunAsync(["scan", repo, "--no-tui", "--source", Src, "--enrich", "none", "--format", "json"],
            stdout2, stderr2, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        Assert.Equal(exit1, exit2);
        Assert.Equal(json1, stdout2.ToString());
        Assert.Equal(0, fake.Calls);

        // Legacy native baseline (no "managed" section) still loads cleanly and diffs accurately.
        var basePath = Path.Combine(TestSupport.NewTempDir(), "legacy-baseline.json");
        File.WriteAllText(basePath, json1);
        var loaded = Baseline.Load(basePath);
        Assert.Equal(8, loaded.Count);
        Assert.True(Baseline.IsCompleteReport(basePath));
    }

    [Fact]
    public async Task M01_synthetic_managed_evidence_serializes_with_stable_wire_names_and_survives_projection()
    {
        var repo = CleanRepo();
        var opts = ArgParser.Parse(["scan", repo, "--no-tui", "--source", Src, "--enrich", "none"]).Options;
        var outcome = await ScanPipeline.ExecuteAsync(opts, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var report = outcome.Report;
        var nativeTotal = report.Metrics.TotalFindings;
        Assert.Equal(8, nativeTotal);

        var findings = new List<ManagedFinding>
        {
            new()
            {
                RunId = "trivy:secrets",
                Engine = ManagedEngines.Trivy,
                Category = ManagedCategories.Secrets,
                Id = "trivy:secrets:src/Api/appsettings.json:aws-access-key-id:12",
                RuleId = "aws-access-key-id",
                Severity = Severities.Critical,
                OriginalSeverity = "CRITICAL",
                Title = "AWS Access Key ID",
                Target = "src/Api/appsettings.json",
                Guidance = "Rotate the credential and remove it from source control.",
                StartLine = 12,
                EndLine = 12,
                DetectorCategory = "AWS",
            },
            new()
            {
                RunId = "trivy:iac",
                Engine = ManagedEngines.Trivy,
                Category = ManagedCategories.Iac,
                Id = "trivy:iac:Dockerfile:DS002:4",
                RuleId = "DS002",
                Severity = Severities.High,
                OriginalSeverity = "HIGH",
                Title = "Image user should not be 'root'",
                Target = "Dockerfile",
                Guidance = "Add a non-root USER instruction.",
                StartLine = 4,
                EndLine = 4,
                Resource = "Dockerfile",
                ArtifactType = "dockerfile",
            },
            new()
            {
                RunId = "trivy:containers:1",
                Engine = ManagedEngines.Trivy,
                Category = ManagedCategories.Containers,
                Id = "trivy:containers:registry.example/team/api@sha256:abc:CVE-2024-0001:openssl@3.0.1",
                RuleId = "CVE-2024-0001",
                Severity = Severities.High,
                OriginalSeverity = "HIGH",
                Title = "OpenSSL buffer issue",
                Target = "registry.example/team/api@sha256:abc",
                Guidance = "Rebuild image with openssl >= 3.0.2.",
                ImageReference = "registry.example/team/api@sha256:abc",
                ResolvedDigest = "sha256:abc",
                PackageType = "debian",
                PackageName = "openssl",
                InstalledVersion = "3.0.1",
                FixedVersion = "3.0.2",
                Os = "debian 12.8",
                Platform = "linux/amd64",
            },
        };

        report.Managed = new ManagedScanSection
        {
            Runs =
            [
                new ManagedRun
                {
                    Id = "trivy:secrets",
                    Engine = ManagedEngines.Trivy,
                    EngineVersion = "0.77.0",
                    Category = ManagedCategories.Secrets,
                    Target = ".",
                    Status = ManagedRunStatuses.Complete,
                    DurationSeconds = 0.42,
                    FindingCount = 1,
                    CoverageNote = "1 secret reported; file count not reported by engine",
                    EngineMetadata = new ManagedEngineMetadata(SchemaVersion: 2),
                },
                new ManagedRun
                {
                    Id = "trivy:iac",
                    Engine = ManagedEngines.Trivy,
                    EngineVersion = "0.77.0",
                    Category = ManagedCategories.Iac,
                    Target = ".",
                    Status = ManagedRunStatuses.Complete,
                    DurationSeconds = 0.31,
                    FindingCount = 1,
                    EvaluatedChecks = 10,
                    CoverageNote = "10 IaC checks evaluated",
                    EngineMetadata = new ManagedEngineMetadata(SchemaVersion: 2, CheckBundleDigest: "sha256:def"),
                },
                new ManagedRun
                {
                    Id = "trivy:containers:1",
                    Engine = ManagedEngines.Trivy,
                    EngineVersion = "0.77.0",
                    Category = ManagedCategories.Containers,
                    Target = "registry.example/team/api@sha256:abc",
                    ResolvedTarget = "registry.example/team/api@sha256:abc",
                    Platform = "linux/amd64",
                    Os = "debian 12.8",
                    Status = ManagedRunStatuses.Complete,
                    DurationSeconds = 1.25,
                    FindingCount = 1,
                    EvaluatedPackages = 48,
                    CoverageNote = "48 OS and library packages scanned",
                    EngineMetadata = new ManagedEngineMetadata(SchemaVersion: 2, DbUpdatedAt: "2026-12-14T07:10:27Z"),
                },
            ],
            Findings = findings,
            Metrics = ManagedMetrics.Compute(findings, findings.Count),
        };

        // Full and filtered projections must preserve managed evidence without changing native metrics.
        var full = outcome.FullReport();
        Assert.Equal(nativeTotal, full.Metrics.TotalFindings);
        Assert.NotNull(full.Managed);
        Assert.Equal(3, full.Managed!.Runs.Count);
        Assert.Equal(3, full.Managed.Findings.Count);
        Assert.Equal(3, full.Managed.Metrics.TotalFindings);

        var criticalOnly = report.Findings.Where(f => f.Severity.Normalized == Severities.Critical).ToList();
        var filtered = ReportViews.Project(report, criticalOnly, nativeTotal, ["severity=critical"]);
        Assert.Equal(2, filtered.Metrics.DisplayedFindings);
        Assert.Equal(nativeTotal, filtered.Metrics.TotalFindings);
        Assert.NotNull(filtered.Managed);
        Assert.Equal(3, filtered.Managed!.Findings.Count);
        Assert.Equal(3, filtered.Managed.Runs.Count);

        // Serialization via ReportJsonContext (NativeAOT source-generated) uses expected camelCase wire names.
        var serialized = JsonReport.SerializeToString(full);
        using var doc = JsonDocument.Parse(serialized);
        var managed = doc.RootElement.GetProperty("managed");
        Assert.Equal(3, managed.GetProperty("runs").GetArrayLength());
        Assert.Equal(3, managed.GetProperty("findings").GetArrayLength());

        var firstRun = managed.GetProperty("runs")[0];
        Assert.Equal("trivy:secrets", firstRun.GetProperty("id").GetString());
        Assert.Equal("trivy", firstRun.GetProperty("engine").GetString());
        Assert.Equal("0.77.0", firstRun.GetProperty("engineVersion").GetString());
        Assert.Equal("secrets", firstRun.GetProperty("category").GetString());
        Assert.Equal("complete", firstRun.GetProperty("status").GetString());
        Assert.Equal(2, firstRun.GetProperty("engineMetadata").GetProperty("schemaVersion").GetInt32());

        var secret = managed.GetProperty("findings")[0];
        Assert.Equal("aws-access-key-id", secret.GetProperty("ruleId").GetString());
        Assert.Equal("AWS", secret.GetProperty("detectorCategory").GetString());
        Assert.Equal(12, secret.GetProperty("startLine").GetInt32());
        Assert.Equal("active", secret.GetProperty("disposition").GetString());

        var metrics = managed.GetProperty("metrics");
        Assert.Equal(3, metrics.GetProperty("totalFindings").GetInt32());
        Assert.Equal(1, metrics.GetProperty("bySeverity").GetProperty("critical").GetInt32());
        Assert.Equal(2, metrics.GetProperty("bySeverity").GetProperty("high").GetInt32());
        Assert.Equal(1, metrics.GetProperty("byCategory").GetProperty("secrets").GetInt32());
        Assert.Equal(1, metrics.GetProperty("byCategory").GetProperty("iac").GetInt32());
        Assert.Equal(1, metrics.GetProperty("byCategory").GetProperty("containers").GetInt32());

        // Schema sanity check: schemas/report.v1.schema.json declares "managed" with runs/findings/metrics.
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        var managedSchema = schema.RootElement.GetProperty("properties").GetProperty("managed").GetProperty("properties");
        Assert.True(managedSchema.TryGetProperty("runs", out _));
        Assert.True(managedSchema.TryGetProperty("findings", out _));
        Assert.True(managedSchema.TryGetProperty("metrics", out _));
    }

    // ------------------------------------------------------------------ M02: Trusted execution & probe

    private sealed class FakeProcessRunner(Func<ManagedProcessSpec, CancellationToken, ManagedProcessResult> handler) : IManagedProcessRunner
    {
        public List<ManagedProcessSpec> Specs { get; } = [];

        public Task<ManagedProcessResult> RunAsync(ManagedProcessSpec spec, CancellationToken ct)
        {
            Specs.Add(spec);
            return Task.FromResult(handler(spec, ct));
        }
    }

    private static byte[] Utf8(string s) => System.Text.Encoding.UTF8.GetBytes(s);

    private const string Trivy077VersionJson = """
        {
          "Version": "0.77.0",
          "VulnerabilityDB": {"Version": 2, "UpdatedAt": "2026-12-14T07:10:27Z"},
          "JavaDB": {"Version": 1, "UpdatedAt": "2026-12-07T01:00:23Z"},
          "CheckBundle": {"Digest": "sha256:b591e9190cff"}
        }
        """;

    [Fact]
    public void M02_executable_resolver_rejects_relative_and_target_local_binaries_and_scrubs_trivy_env()
    {
        var root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "tromba-m02-target"));
        var insideBin = Path.Combine(root, "trivy.exe");
        var trustedDir = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "tromba-m02-trusted"));
        var trustedBin = Path.Combine(trustedDir, "trivy.exe");

        // Relative --trivy-path rejected.
        var rel = TrivyProbe.ResolveExecutable("trivy.exe", root, _ => "", _ => true, isWindows: true);
        Assert.False(rel.Ok);
        Assert.Equal("TRIVY_PATH_INVALID", rel.ProblemCode);

        // Explicit --trivy-path inside scanned target rejected.
        var untrusted = TrivyProbe.ResolveExecutable(insideBin, root, _ => "", p => p == insideBin, isWindows: true);
        Assert.False(untrusted.Ok);
        Assert.Equal("TRIVY_PATH_UNTRUSTED", untrusted.ProblemCode);

        // PATH with "." and target dir skips both and picks trusted dir outside target.
        var pathEnv = $".;{root};{trustedDir}";
        var fromPath = TrivyProbe.ResolveExecutable(null, root, k => k == "PATH" ? pathEnv : null, p => p == insideBin || p == trustedBin, isWindows: true);
        Assert.True(fromPath.Ok);
        Assert.Equal(trustedBin, fromPath.ExecutablePath);

        // Missing everywhere -> TRIVY_NOT_FOUND.
        var missing = TrivyProbe.ResolveExecutable(null, root, _ => trustedDir, _ => false, isWindows: true);
        Assert.False(missing.Ok);
        Assert.Equal("TRIVY_NOT_FOUND", missing.ProblemCode);

        // Version compatibility: minimum 0.58.0, accepts 0.77.0 and future minors (0.85.1), rejects 0.40.0.
        Assert.True(TrivyProbe.IsVersionSupported("0.58.0"));
        Assert.True(TrivyProbe.IsVersionSupported("0.77.0"));
        Assert.True(TrivyProbe.IsVersionSupported("0.85.1"));
        Assert.False(TrivyProbe.IsVersionSupported("0.40.0"));
        Assert.False(TrivyProbe.IsVersionSupported("not-a-version"));

        // Environment scrubbing strips uncontrolled TRIVY_* while keeping approved cache/auth + OS/proxy vars.
        var scrubbed = ManagedProcessDefaults.ScrubEnvironment(new Dictionary<string, string?>
        {
            ["PATH"] = trustedDir,
            ["HTTP_PROXY"] = "http://proxy:8080",
            ["TRIVY_CACHE_DIR"] = "/cache/trivy",
            ["TRIVY_REGISTRY_TOKEN"] = "tok",
            ["TRIVY_CONFIG"] = "/evil/trivy.yaml",
            ["TRIVY_IGNOREFILE"] = "/evil/.trivyignore",
            ["TRIVY_SECRET_CONFIG"] = "/evil/secret.yaml",
            ["TRIVY_MODULES"] = "/evil/mod",
            ["TRIVY_EXIT_CODE"] = "0",
        });
        Assert.True(scrubbed.ContainsKey("PATH"));
        Assert.True(scrubbed.ContainsKey("HTTP_PROXY"));
        Assert.True(scrubbed.ContainsKey("TRIVY_CACHE_DIR"));
        Assert.True(scrubbed.ContainsKey("TRIVY_REGISTRY_TOKEN"));
        Assert.False(scrubbed.ContainsKey("TRIVY_CONFIG"));
        Assert.False(scrubbed.ContainsKey("TRIVY_IGNOREFILE"));
        Assert.False(scrubbed.ContainsKey("TRIVY_SECRET_CONFIG"));
        Assert.False(scrubbed.ContainsKey("TRIVY_MODULES"));
        Assert.False(scrubbed.ContainsKey("TRIVY_EXIT_CODE"));
    }

    [Fact]
    public async Task M02_scanner_handles_lifecycle_failures_spaces_caching_and_cancellation()
    {
        var targetWithSpaces = Path.Combine(TestSupport.NewTempDir(), "my repo with spaces");
        Directory.CreateDirectory(targetWithSpaces);
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), "trivy.exe");
        File.WriteAllText(trustedBin, "");
        var cwd = TestSupport.NewTempDir();
        const string Canary = "CANARY-STDERR-SECRET-999111";

        // 1. Incompatible Trivy version fails cleanly before scanning.
        var oldRunner = new FakeProcessRunner((_, _) => new ManagedProcessResult(false, false, false, false, false, 0, Utf8("""{"Version":"0.40.0"}"""), "", TimeSpan.FromMilliseconds(5)));
        var oldScanner = new TrivyScanner(oldRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var oldRes = await oldScanner.ExecuteAsync(new ManagedScanRequest(ManagedEngines.Trivy, ManagedCategories.Secrets, targetWithSpaces, cwd, [], trustedBin), TestContext.Current.CancellationToken);
        Assert.Equal(ManagedRunStatuses.Failed, oldRes.Run.Status);
        Assert.Equal("TRIVY_UNSUPPORTED_VERSION", oldRes.Run.ProblemCode);
        Assert.Single(oldRunner.Specs); // only probed version, never ran fs scan

        // 2. Denied, timeout, overflow, nonzero exit (with canary in stderr), and cancellation.
        foreach (var (scenario, expectedCode) in new (Func<ManagedProcessResult> Make, string Code)[]
        {
            (() => new ManagedProcessResult(false, true, false, false, false, -1, [], Canary, TimeSpan.FromMilliseconds(1)), "TRIVY_ACCESS_DENIED"),
            (() => new ManagedProcessResult(false, false, true, false, false, -1, [], Canary, TimeSpan.FromSeconds(300)), "TRIVY_TIMEOUT"),
            (() => new ManagedProcessResult(false, false, false, true, false, -1, [], Canary, TimeSpan.FromMilliseconds(20)), "TRIVY_OUTPUT_OVERFLOW"),
            (() => new ManagedProcessResult(false, false, false, false, false, 2, [], Canary, TimeSpan.FromMilliseconds(10)), "TRIVY_EXECUTION_FAILED"),
        })
        {
            var r = new FakeProcessRunner((spec, _) =>
                spec.Arguments[0] == "--version"
                    ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                    : scenario());
            var sc = new TrivyScanner(r, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
            var res = await sc.ExecuteAsync(new ManagedScanRequest(ManagedEngines.Trivy, ManagedCategories.Secrets, targetWithSpaces, cwd, ["samples/**", "--evil-flag"], trustedBin), TestContext.Current.CancellationToken);
            Assert.Equal(ManagedRunStatuses.Failed, res.Run.Status);
            Assert.Equal(expectedCode, res.Run.ProblemCode);
            Assert.DoesNotContain(Canary, res.Run.ProblemMessage ?? "", StringComparison.Ordinal);
            Assert.All(res.Errors ?? [], e => Assert.DoesNotContain(Canary, e.Message, StringComparison.Ordinal));

            // Verify argument boundaries: space-containing target is a single final arg, leading-dash exclude skipped, safe exclude kept.
            var scanSpec = r.Specs[1];
            Assert.Equal(cwd, scanSpec.WorkingDirectory);
            Assert.Equal(Path.GetFullPath(targetWithSpaces), scanSpec.Arguments[^1]);
            Assert.Contains("--skip-dirs", scanSpec.Arguments);
            Assert.Contains("samples", scanSpec.Arguments);
            Assert.DoesNotContain("--evil-flag", scanSpec.Arguments);
            Assert.Contains("--config=", scanSpec.Arguments);
            Assert.Contains("--ignorefile=", scanSpec.Arguments);
            Assert.Contains("--secret-config=", scanSpec.Arguments);
        }

        // 3. Cancellation throws OperationCanceledException promptly.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelScanner = new TrivyScanner(new FakeProcessRunner((_, _) => throw new InvalidOperationException()), fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            cancelScanner.ExecuteAsync(new ManagedScanRequest(ManagedEngines.Trivy, ManagedCategories.Secrets, targetWithSpaces, cwd, [], trustedBin), cts.Token));

        // 4. Probe is cached once across multiple runs on the same scanner instance.
        var cleanEnvelope = Utf8("""{"SchemaVersion":2,"ArtifactName":"x","ArtifactType":"filesystem"}""");
        var probeCount = 0;
        var cacheRunner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                probeCount++;
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            return new ManagedProcessResult(false, false, false, false, false, 0, cleanEnvelope, "", TimeSpan.FromMilliseconds(5));
        });
        var cachedScanner = new TrivyScanner(cacheRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var r1 = await cachedScanner.ExecuteAsync(new ManagedScanRequest(ManagedEngines.Trivy, ManagedCategories.Secrets, targetWithSpaces, cwd, [], trustedBin), TestContext.Current.CancellationToken);
        var r2 = await cachedScanner.ExecuteAsync(new ManagedScanRequest(ManagedEngines.Trivy, ManagedCategories.Secrets, targetWithSpaces, cwd, [], trustedBin), TestContext.Current.CancellationToken);
        Assert.Equal(ManagedRunStatuses.Complete, r1.Run.Status);
        Assert.Equal(ManagedRunStatuses.Complete, r2.Run.Status);
        Assert.Equal(1, probeCount);
        Assert.Equal("0.77.0", r1.Run.EngineVersion);
        Assert.Equal("2026-12-14T07:10:27Z", r1.Run.EngineMetadata?.DbUpdatedAt);
    }

    // ------------------------------------------------------------------ M03: Safe secret decoding & redaction

    [Fact]
    public void M03_secret_decoder_allowlists_safe_fields_redacts_canary_and_deduplicates()
    {
        const string Canary = "CANARY-SECRET-MATERIAL-424242";
        var payload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "Trivy": {"Version": "0.77.0"},
              "ArtifactName": "/repo",
              "ArtifactType": "filesystem",
              "UnknownAdditiveField": "{{Canary}}",
              "Results": [
                {
                  "Target": ".\\src\\Api\\appsettings.json",
                  "Class": "secret",
                  "Secrets": [
                    {
                      "RuleID": "aws-access-key-id",
                      "Category": "AWS",
                      "Severity": "CRITICAL",
                      "Title": "AWS Key {{Canary}}",
                      "Description": "Desc {{Canary}}",
                      "StartLine": 14,
                      "EndLine": 14,
                      "Match": "{{Canary}}",
                      "Layer": {"DiffID": "{{Canary}}"},
                      "Code": {"Lines": [{"Number": 14, "Content": "key={{Canary}}"}]}
                    },
                    {
                      "RuleID": "aws-access-key-id",
                      "Category": "AWS",
                      "Severity": "CRITICAL",
                      "Title": "Duplicate entry {{Canary}}",
                      "StartLine": 14,
                      "EndLine": 14,
                      "Match": "{{Canary}}"
                    },
                    {
                      "RuleID": "generic-api-key",
                      "Category": "Generic",
                      "Severity": "HIGH",
                      "StartLine": 28,
                      "EndLine": 30,
                      "Match": "{{Canary}}"
                    }
                  ]
                }
              ]
            }
            """);

        var decoded = TrivyDecoder.DecodeSecrets(payload, "trivy:secrets");
        Assert.True(decoded.Ok);
        Assert.Equal(2, decoded.Findings.Count); // duplicate on line 14 deduplicated

        var first = decoded.Findings[0];
        Assert.Equal(Severities.Critical, first.Severity);
        Assert.Equal("CRITICAL", first.OriginalSeverity);
        Assert.Equal("aws-access-key-id", first.RuleId);
        Assert.Equal("AWS", first.DetectorCategory);
        Assert.Equal("src/Api/appsettings.json", first.Target);
        Assert.Equal(14, first.StartLine);
        Assert.Equal(14, first.EndLine);
        Assert.Equal("AWS secret detected (aws-access-key-id)", first.Title);

        var second = decoded.Findings[1];
        Assert.Equal(Severities.High, second.Severity);
        Assert.Equal(28, second.StartLine);
        Assert.Equal(30, second.EndLine);

        // Canary must NEVER survive into the serialized report JSON or any decoded field.
        var report = new AssessmentReport
        {
            Metadata = new ReportMetadata
            {
                SchemaVersion = ToolInfo.SchemaVersion,
                ToolVersion = ToolInfo.Version,
                ScanTimestamp = "2026-01-02T03:04:05Z",
                TargetPath = "/repo",
                EffectiveOptions = new EffectiveOptions { Ecosystem = "all", Format = "json", FailOn = "high", TimeoutSeconds = 30 },
                ScopeDisclaimer = "scope",
                AssessmentBoundary = "boundary",
            },
            Managed = new ManagedScanSection
            {
                Findings = [.. decoded.Findings],
                Metrics = ManagedMetrics.Compute(decoded.Findings, decoded.Findings.Count),
            },
        };
        var json = JsonReport.SerializeToString(report);
        Assert.DoesNotContain(Canary, json, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, decoded.CoverageNote ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public void M03_secret_decoder_handles_clean_omitted_results_and_rejects_malformed_or_unsupported_envelopes()
    {
        // Valid clean scan with omitted Results.
        var clean = TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem"}"""), "trivy:secrets");
        Assert.True(clean.Ok);
        Assert.Empty(clean.Findings);
        Assert.Contains("no secrets reported", clean.CoverageNote, StringComparison.OrdinalIgnoreCase);

        // Unsupported schema version.
        var badSchema = TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":99,"ArtifactType":"filesystem"}"""), "trivy:secrets");
        Assert.False(badSchema.Ok);
        Assert.Equal("TRIVY_UNSUPPORTED_SCHEMA", badSchema.ProblemCode);

        // Wrong artifact type.
        var wrongArt = TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":2,"ArtifactType":"container_image"}"""), "trivy:secrets");
        Assert.False(wrongArt.Ok);
        Assert.Equal("TRIVY_UNEXPECTED_ARTIFACT", wrongArt.ProblemCode);

        // Malformed JSON / wrong field types / missing RuleID.
        Assert.Equal("TRIVY_OUTPUT_MALFORMED", TrivyDecoder.DecodeSecrets(Utf8("{not-json"), "trivy:secrets").ProblemCode);
        Assert.Equal("TRIVY_OUTPUT_MALFORMED", TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem","Results":"oops"}"""), "trivy:secrets").ProblemCode);
        Assert.Equal("TRIVY_OUTPUT_MALFORMED", TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"a.txt","Secrets":"oops"}]}"""), "trivy:secrets").ProblemCode);
        Assert.Equal("TRIVY_OUTPUT_MALFORMED", TrivyDecoder.DecodeSecrets(Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"a.txt","Secrets":[{"Category":"AWS"}]}]}"""), "trivy:secrets").ProblemCode);
    }

    [Theory]
    [InlineData("filesystem", true)]
    [InlineData("repository", true)] // What `trivy fs` reports for the root of a git repository.
    [InlineData("container_image", false)]
    public void Folder_scans_keep_their_findings_when_the_folder_is_a_git_repository(string artifactType, bool accepted)
    {
        var secrets = TrivyDecoder.DecodeSecrets(Utf8($$"""{"SchemaVersion":2,"ArtifactType":"{{artifactType}}","Results":[{"Target":"a.txt","Secrets":[{"RuleID":"aws-access-key-id","Severity":"CRITICAL","StartLine":1,"EndLine":1}]}]}"""), "trivy:secrets");
        var iac = TrivyDecoder.DecodeIac(Utf8($$"""{"SchemaVersion":2,"ArtifactType":"{{artifactType}}","Results":[{"Target":"Dockerfile","Type":"dockerfile","MisconfSummary":{"Successes":1,"Failures":1},"Misconfigurations":[{"ID":"DS-0002","Severity":"HIGH","Status":"FAIL"}]}]}"""), "trivy:iac", hasCandidateFiles: true);

        Assert.Equal((accepted, accepted), (secrets.Ok, iac.Ok));
        Assert.Equal(accepted ? (1, 1) : (0, 0), (secrets.Findings.Count, iac.Findings.Count));
        Assert.Equal(accepted ? null : "TRIVY_UNEXPECTED_ARTIFACT", secrets.ProblemCode);
    }

    [Fact]
    public void Image_scans_refuse_the_result_of_a_folder()
    {
        var image = TrivyDecoder.DecodeImage(Utf8("""{"SchemaVersion":2,"ArtifactType":"repository"}"""), "trivy:containers:1", "reg/app:1");
        Assert.Equal("TRIVY_UNEXPECTED_ARTIFACT", image.ProblemCode);
    }

    // ------------------------------------------------------------------ M04: CLI secrets scan, policy, JSON & table

    private static ScanDependencies ManagedDeps(IManagedScanner scanner) => new()
    {
        Clock = () => TestSupport.FixedNow,
        HttpHandler = TestSupport.Deps.HttpHandler,
        Delay = TestSupport.Deps.Delay,
        RestoreRunnerFactory = TestSupport.Deps.RestoreRunnerFactory,
        ToolRunnerFactory = TestSupport.Deps.ToolRunnerFactory,
        ManagedScannerFactory = (_, _) => scanner,
    };

    private static async Task<TestSupport.CliResult> RunWith(ScanDependencies deps, params string[] args)
    {
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private sealed class StubManagedScanner(Func<ManagedScanRequest, CancellationToken, ManagedScanResult> handler) : IManagedScanner
    {
        public int Calls { get; private set; }

        public Task<ManagedScanResult> ExecuteAsync(ManagedScanRequest request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Calls++;
            return Task.FromResult(handler(request, ct));
        }
    }

    [Fact]
    public async Task M04_cli_secrets_reconciles_exit_codes_json_and_table_across_clean_blocked_partial_and_required_cases()
    {
        var emptyAdv = Path.Combine(TestSupport.NewTempDir(), "empty.json");
        File.WriteAllText(emptyAdv, "[]");
        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var repo = CleanRepo();
        const string Canary = "CANARY-CLI-SECRET-777888";

        // 1. Clean native + clean secrets -> exit 0.
        var cleanScanner = new StubManagedScanner((req, _) => new ManagedScanResult(
            new ManagedRun { Id = "trivy:secrets", Engine = ManagedEngines.Trivy, EngineVersion = "0.77.0", Category = req.Category, Target = ".", Status = ManagedRunStatuses.Complete, CoverageNote = "no secrets reported" },
            []));
        var cleanJson = await RunWith(ManagedDeps(cleanScanner), "scan", repo, "--no-tui", "--source", "local:" + emptyAdv, "--enrich", "none", "--trivy", "secrets", "--format", "json");
        Assert.Equal(ExitCodes.Ok, cleanJson.ExitCode);
        Assert.Equal(1, cleanScanner.Calls);
        using (var doc = JsonDocument.Parse(cleanJson.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Complete, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(PolicyStatuses.Pass, doc.RootElement.GetProperty("policyStatus").GetString());
            Assert.Equal(0, doc.RootElement.GetProperty("managed").GetProperty("metrics").GetProperty("totalFindings").GetInt32());
        }

        // 2. Clean native + high secret with --fail-on high -> exit 1; table and JSON reconcile; canary absent.
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), "trivy.exe");
        File.WriteAllText(trustedBin, "");
        var secretPayload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [{
                "Target": "src/Api/appsettings.json",
                "Secrets": [{
                  "RuleID": "generic-api-key",
                  "Category": "Generic",
                  "Severity": "HIGH",
                  "Title": "{{Canary}}",
                  "StartLine": 9,
                  "EndLine": 9,
                  "Match": "{{Canary}}"
                }]
              }]
            }
            """);
        var secretRunner = new FakeProcessRunner((spec, _) =>
            spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, secretPayload, Canary, TimeSpan.FromMilliseconds(5)));
        var realAdapter = new TrivyScanner(secretRunner, fileExists: p => p == trustedBin, controlledWorkingDir: TestSupport.NewTempDir());

        var blockedJson = await RunWith(ManagedDeps(realAdapter), "scan", repo, "--no-tui", "--source", "local:" + emptyAdv, "--enrich", "none", "--trivy", "secrets", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, blockedJson.ExitCode);
        Assert.DoesNotContain(Canary, blockedJson.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, blockedJson.Stderr, StringComparison.Ordinal);
        using (var doc = JsonDocument.Parse(blockedJson.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Complete, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(PolicyStatuses.Fail, doc.RootElement.GetProperty("policyStatus").GetString());
            Assert.Equal(1, doc.RootElement.GetProperty("managed").GetProperty("metrics").GetProperty("totalFindings").GetInt32());
            Assert.Contains(doc.RootElement.GetProperty("metadata").GetProperty("policyDecision").GetProperty("reasons").EnumerateArray(),
                x => x.GetProperty("code").GetString() == "managed-secrets" && x.GetProperty("effect").GetString() == "block");
        }

        var blockedTable = await RunWith(ManagedDeps(realAdapter), "scan", repo, "--no-tui", "--source", "local:" + emptyAdv, "--enrich", "none", "--trivy", "secrets", "--trivy-path", trustedBin, "--format", "table");
        Assert.Equal(ExitCodes.PolicyFailure, blockedTable.ExitCode);
        Assert.Contains("Managed:", blockedTable.Stdout, StringComparison.Ordinal);
        Assert.Contains("generic-api-key", blockedTable.Stdout, StringComparison.Ordinal);
        Assert.Contains("src/Api/appsettings.json:9", blockedTable.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, blockedTable.Stdout, StringComparison.Ordinal);

        // 3. Missing Trivy + native blocker -> exit 2 (incomplete), with all 8 native findings retained!
        var missingScanner = new TrivyScanner(new FakeProcessRunner((_, _) => throw new InvalidOperationException()), getEnv: _ => "", fileExists: _ => false);
        var missingRes = await RunWith(ManagedDeps(missingScanner), "scan", repo, "--no-tui", "--source", Src, "--enrich", "none", "--trivy", "secrets", "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, missingRes.ExitCode);
        using (var doc = JsonDocument.Parse(missingRes.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Partial, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(8, doc.RootElement.GetProperty("findings").GetArrayLength());
            Assert.Equal(ManagedRunStatuses.Failed, doc.RootElement.GetProperty("managed").GetProperty("runs")[0].GetProperty("status").GetString());
            Assert.Equal("TRIVY_NOT_FOUND", doc.RootElement.GetProperty("managed").GetProperty("runs")[0].GetProperty("problemCode").GetString());
        }

        // 4. Failed native advisory source + clean secrets -> exit 2 (never a clean managed-only pass).
        var nativeFailRes = await RunWith(ManagedDeps(cleanScanner), "scan", repo, "--no-tui", "--source", "local:" + missingAdv, "--enrich", "none", "--trivy", "secrets", "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, nativeFailRes.ExitCode);
        using (var doc = JsonDocument.Parse(nativeFailRes.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Partial, doc.RootElement.GetProperty("assessmentStatus").GetString());
        }

        // 5. Secrets-only repo (0 native manifests) + high secret -> exit 1 (no spurious NO_ASSESSABLE_PROJECTS).
        var secretsOnlyRepo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(secretsOnlyRepo, "config.txt"), "hello");
        var secretsOnlyRes = await RunWith(ManagedDeps(realAdapter), "scan", secretsOnlyRepo, "--no-tui", "--source", "local:" + emptyAdv, "--enrich", "none", "--trivy", "secrets", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, secretsOnlyRes.ExitCode);
        using (var doc = JsonDocument.Parse(secretsOnlyRes.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Complete, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(PolicyStatuses.Fail, doc.RootElement.GetProperty("policyStatus").GetString());
            Assert.Empty(doc.RootElement.GetProperty("operationalErrors").EnumerateArray());
        }

        // 6. integrations.trivy.required without --trivy -> exit 2 with ZERO managed invocations; fix & licenses still work without invoking Trivy!
        var reqRepo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(reqRepo), """
            integrations:
              trivy:
                required: [secrets]
            """);
        var neverCalled = new CountingFakeScanner();
        var reqFail = await RunWith(ManagedDeps(neverCalled), "scan", reqRepo, "--no-tui", "--source", "local:" + emptyAdv, "--enrich", "none", "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, reqFail.ExitCode);
        Assert.Equal(0, neverCalled.Calls);
        Assert.Contains("--trivy secrets", reqFail.Stderr, StringComparison.Ordinal);

        var fixRun = await RunWith(ManagedDeps(neverCalled), "fix", reqRepo, "--source", "local:" + emptyAdv);
        Assert.Equal(ExitCodes.Ok, fixRun.ExitCode);
        Assert.Equal(0, neverCalled.Calls);

        var licRun = await RunWith(ManagedDeps(neverCalled), "licenses", reqRepo, "--format", "json");
        Assert.Equal(ExitCodes.Ok, licRun.ExitCode);
        Assert.Equal(0, neverCalled.Calls);

        // 7. Preflight usage rejections (exit 2, 0 invocations).
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "scan", repo, "--no-tui", "--trivy", "")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "scan", repo, "--no-tui", "--trivy", "bogus")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "scan", repo, "--no-tui", "--trivy-path", trustedBin)).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "scan", repo, "--no-tui", "--trivy", "secrets", "--split-by", "service", "--output-dir", TestSupport.NewTempDir())).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "scan", repo, "--no-tui", "--trivy", "secrets", "--baseline", emptyAdv)).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "fix", repo, "--trivy", "secrets")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(neverCalled), "org", repo, "--output-dir", TestSupport.NewTempDir(), "--trivy", "containers", "--image", "registry.example/a:1")).ExitCode);
        Assert.Equal(0, neverCalled.Calls);
    }

    // ------------------------------------------------------------------ M05: IaC and container images

    [Fact]
    public async Task M05_iac_distinguishes_failing_clean_empty_and_unevaluated_repos_and_preserves_helm_types()
    {
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), "trivy.exe");
        File.WriteAllText(trustedBin, "");
        var cwd = TestSupport.NewTempDir();
        const string Canary = "CANARY-IAC-CODE-LINE-555";

        // 1. IaC-only repo with Dockerfile + Helm template: only FAIL checks emitted, PASS/EXCEPTION excluded, canary absent.
        var iacRepo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(iacRepo, "Dockerfile"), "FROM mcr.microsoft.com/dotnet/aspnet:10.0\n");
        var iacPayload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 4, "Failures": 1, "Exceptions": 1},
                  "Misconfigurations": [
                    {"ID": "DS001", "Status": "PASS", "Severity": "LOW", "Title": "Passed check"},
                    {"ID": "DS099", "Status": "EXCEPTION", "Severity": "MEDIUM", "Title": "Skipped check"},
                    {
                      "ID": "DS002",
                      "Status": "FAIL",
                      "Severity": "HIGH",
                      "Title": "Image user should not be root",
                      "Resolution": "Add USER nonroot",
                      "CauseMetadata": {
                        "Resource": "Dockerfile",
                        "StartLine": 1,
                        "EndLine": 1,
                        "Code": {"Lines": [{"Number": 1, "Content": "{{Canary}}"}]}
                      }
                    }
                  ]
                },
                {
                  "Target": "charts/api/templates/deploy.yaml",
                  "Class": "config",
                  "Type": "helm",
                  "MisconfSummary": {"Successes": 2, "Failures": 1, "Exceptions": 0},
                  "Misconfigurations": [
                    {
                      "ID": "KSV001",
                      "Status": "FAIL",
                      "Severity": "MEDIUM",
                      "Title": "Process can elevate its own privileges",
                      "Resolution": "Set allowPrivilegeEscalation: false",
                      "CauseMetadata": {"Resource": "Deployment/api", "StartLine": 18, "EndLine": 20}
                    }
                  ]
                }
              ]
            }
            """);

        var iacRunner = new FakeProcessRunner((spec, _) =>
            spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, iacPayload, "", TimeSpan.FromMilliseconds(5)));
        var iacScanner = new TrivyScanner(iacRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        var iacFail = await RunWith(ManagedDeps(iacScanner), "scan", iacRepo, "--no-tui", "--enrich", "none", "--trivy", "iac", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, iacFail.ExitCode);
        Assert.DoesNotContain(Canary, iacFail.Stdout, StringComparison.Ordinal);
        using (var doc = JsonDocument.Parse(iacFail.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Complete, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(PolicyStatuses.Fail, doc.RootElement.GetProperty("policyStatus").GetString());
            var managed = doc.RootElement.GetProperty("managed");
            Assert.Equal(8, managed.GetProperty("runs")[0].GetProperty("evaluatedChecks").GetInt32()); // 4+1 + 2+1; exception not counted as pass
            var findings = managed.GetProperty("findings").EnumerateArray().ToList();
            Assert.Equal(2, findings.Count);
            Assert.Equal("dockerfile", findings[0].GetProperty("artifactType").GetString());
            Assert.Equal("helm-template", findings[1].GetProperty("artifactType").GetString());
            Assert.Equal("Deployment/api", findings[1].GetProperty("resource").GetString());
        }

        // 2. Clean IaC repo with successful checks -> exit 0.
        var cleanIacPayload = Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"Dockerfile","Type":"dockerfile","MisconfSummary":{"Successes":5,"Failures":0,"Exceptions":0},"Misconfigurations":[]}]}""");
        var cleanIacRunner = new FakeProcessRunner((spec, _) =>
            spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, cleanIacPayload, "", TimeSpan.FromMilliseconds(5)));
        var cleanIac = await RunWith(ManagedDeps(new TrivyScanner(cleanIacRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd)),
            "scan", iacRepo, "--no-tui", "--enrich", "none", "--trivy", "iac", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.Ok, cleanIac.ExitCode);

        // 3. Candidate Dockerfile exists, but Trivy omits Results -> fails honestly (TRIVY_IAC_NO_EVALUATION, exit 2).
        var emptyEnvelope = Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem"}""");
        var omittedRunner = new FakeProcessRunner((spec, _) =>
            spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, emptyEnvelope, "", TimeSpan.FromMilliseconds(5)));
        var uneval = await RunWith(ManagedDeps(new TrivyScanner(omittedRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd)),
            "scan", iacRepo, "--no-tui", "--enrich", "none", "--trivy", "iac", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, uneval.ExitCode);
        using (var doc = JsonDocument.Parse(uneval.Stdout))
        {
            Assert.Equal("TRIVY_IAC_NO_EVALUATION", doc.RootElement.GetProperty("managed").GetProperty("runs")[0].GetProperty("problemCode").GetString());
        }

        // 4. Completely empty directory (no native manifests, no IaC files) -> Inapplicable + NO_ASSESSABLE_PROJECTS (exit 2).
        var emptyDir = TestSupport.NewTempDir();
        var emptyRes = await RunWith(ManagedDeps(new TrivyScanner(omittedRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd)),
            "scan", emptyDir, "--no-tui", "--enrich", "none", "--trivy", "iac", "--trivy-path", trustedBin, "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, emptyRes.ExitCode);
        using (var doc = JsonDocument.Parse(emptyRes.Stdout))
        {
            Assert.Equal(ManagedRunStatuses.Inapplicable, doc.RootElement.GetProperty("managed").GetProperty("runs")[0].GetProperty("status").GetString());
            Assert.Contains(doc.RootElement.GetProperty("operationalErrors").EnumerateArray(), e => e.GetProperty("code").GetString() == "NO_ASSESSABLE_PROJECTS");
        }
    }

    [Fact]
    public async Task M05_containers_deduplicate_preserve_partial_results_support_tar_and_keep_shared_cves_distinct()
    {
        var repo = CleanRepo();
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), "trivy.exe");
        File.WriteAllText(trustedBin, "");
        var cwd = TestSupport.NewTempDir();

        // Image 1 has CVE-2021-23337 (same CVE as lodash in source repo!) + unfixed OS vuln; Image 2 fails.
        var img1Payload = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "container_image",
              "Metadata": {
                "OS": {"Family": "debian", "Name": "12.8"},
                "ImageConfig": {"os": "linux", "architecture": "amd64"},
                "RepoDigests": ["registry.example/team/api@sha256:111111"]
              },
              "Results": [
                {
                  "Target": "debian 12.8",
                  "Type": "debian",
                  "Packages": [{"Name": "openssl", "Version": "3.0.1"}, {"Name": "zlib", "Version": "1.2.13"}],
                  "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-9001", "PkgName": "openssl", "InstalledVersion": "3.0.1", "Severity": "HIGH", "Title": "Unfixed OpenSSL issue"}
                  ]
                },
                {
                  "Target": "app/package-lock.json",
                  "Type": "npm",
                  "Packages": [{"Name": "lodash", "Version": "4.17.20"}],
                  "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21", "Severity": "HIGH", "Title": "Command injection in lodash"}
                  ]
                }
              ]
            }
            """);

        var imageCalls = new List<string>();
        var runner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            var inputIdx = -1;
            for (var i = 0; i < spec.Arguments.Count; i++)
            {
                if (spec.Arguments[i] == "--input")
                {
                    inputIdx = i;
                    break;
                }
            }

            var targetArg = inputIdx >= 0
                ? spec.Arguments[inputIdx + 1]
                : spec.Arguments[^1];
            imageCalls.Add(targetArg);

            if (targetArg.Contains("broken", StringComparison.Ordinal))
            {
                return new ManagedProcessResult(false, false, false, false, false, 1, [], "denied", TimeSpan.FromMilliseconds(5));
            }

            return new ManagedProcessResult(false, false, false, false, false, 0, img1Payload, "", TimeSpan.FromMilliseconds(12));
        });

        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        // Pass img1 TWICE (deduplicated -> runs once) + broken img2 -> exit 2 (partial), img1 evidence & native findings intact!
        var partial = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "containers", "--trivy-path", trustedBin,
            "--image", "registry.example/team/api:1.0",
            "--image", "registry.example/team/api:1.0",
            "--image", "registry.example/team/broken:1.0",
            "--format", "json");

        Assert.Equal(ExitCodes.OperationalError, partial.ExitCode);
        Assert.Equal(2, imageCalls.Count); // deduplicated!
        using (var doc = JsonDocument.Parse(partial.Stdout))
        {
            Assert.Equal(AssessmentStatuses.Partial, doc.RootElement.GetProperty("assessmentStatus").GetString());
            Assert.Equal(8, doc.RootElement.GetProperty("findings").GetArrayLength()); // native source findings intact
            var runs = doc.RootElement.GetProperty("managed").GetProperty("runs").EnumerateArray().ToList();
            Assert.Equal(2, runs.Count);
            Assert.Equal(ManagedRunStatuses.Complete, runs[0].GetProperty("status").GetString());
            Assert.Equal("debian 12.8", runs[0].GetProperty("os").GetString());
            Assert.Equal("linux/amd64", runs[0].GetProperty("platform").GetString());
            Assert.Equal("registry.example/team/api@sha256:111111", runs[0].GetProperty("resolvedTarget").GetString());
            Assert.Equal(3, runs[0].GetProperty("evaluatedPackages").GetInt32());
            Assert.Equal(ManagedRunStatuses.Failed, runs[1].GetProperty("status").GetString());

            var mFindings = doc.RootElement.GetProperty("managed").GetProperty("findings").EnumerateArray().ToList();
            Assert.Equal(2, mFindings.Count);
            Assert.Contains(mFindings, f => f.GetProperty("ruleId").GetString() == "CVE-2021-23337" && f.GetProperty("fixedVersion").GetString() == "4.17.21");
            Assert.Contains(mFindings, f => f.GetProperty("ruleId").GetString() == "CVE-2024-9001" && !f.TryGetProperty("fixedVersion", out _));
        }

        // Pre-push OCI tar archive (--image-tar) passes --input <absTar> without --image-src remote.
        var tarPath = Path.Combine(TestSupport.NewTempDir(), "api.tar");
        File.WriteAllText(tarPath, "fake-tar");
        imageCalls.Clear();
        var tarRes = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "containers", "--trivy-path", trustedBin,
            "--image-tar", tarPath, "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, tarRes.ExitCode);
        Assert.Single(imageCalls);
        Assert.Equal(Path.GetFullPath(tarPath), imageCalls[0]);

        // Image reference validation & flag preflight checks.
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(scanner), "scan", repo, "--no-tui", "--trivy", "containers")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(scanner), "scan", repo, "--no-tui", "--image", "registry.example/a:1")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(scanner), "scan", repo, "--no-tui", "--trivy", "containers", "--image", "--evil")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(scanner), "scan", repo, "--no-tui", "--trivy", "containers", "--image", "https://user:pass@reg/img:1")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(scanner), "scan", repo, "--no-tui", "--trivy", "containers", "--image", "user:pass@reg/img:1")).ExitCode);

        // Two distinct images sharing the same CVE keep distinct finding IDs alongside the native source project,
        // and a changed digest behind the same tag is reflected in resolvedTarget.
        var img2Payload = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "container_image",
              "Metadata": {
                "OS": {"Family": "debian", "Name": "12.8"},
                "ImageConfig": {"os": "linux", "architecture": "amd64"},
                "RepoDigests": ["registry.example/team/api@sha256:222222"]
              },
              "Results": [
                {
                  "Target": "app/package-lock.json",
                  "Class": "lang-pkgs",
                  "Type": "npm",
                  "Packages": [{"Name": "lodash", "Version": "4.17.20"}],
                  "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21", "Severity": "HIGH"}
                  ]
                }
              ]
            }
            """);
        var twoImgRunner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            var payload = spec.Arguments[^1].Contains("worker", StringComparison.Ordinal) ? img2Payload : img1Payload;
            return new ManagedProcessResult(false, false, false, false, false, 0, payload, "", TimeSpan.FromMilliseconds(10));
        });
        var twoImgScanner = new TrivyScanner(twoImgRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var twoImgRes = await RunWith(ManagedDeps(twoImgScanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "containers", "--trivy-path", trustedBin,
            "--image", "registry.example/team/api:1.0",
            "--image", "registry.example/team/worker:1.0",
            "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, twoImgRes.ExitCode);
        using (var doc = JsonDocument.Parse(twoImgRes.Stdout))
        {
            var lodashManaged = doc.RootElement.GetProperty("managed").GetProperty("findings").EnumerateArray()
                .Where(f => f.GetProperty("ruleId").GetString() == "CVE-2021-23337").ToList();
            Assert.Equal(2, lodashManaged.Count);
            Assert.NotEqual(lodashManaged[0].GetProperty("id").GetString(), lodashManaged[1].GetProperty("id").GetString());
        }

        var changedDigestScanner = new TrivyScanner(
            new FakeProcessRunner((spec, _) => spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, img2Payload, "", TimeSpan.FromMilliseconds(10))),
            fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var changedDigest = await RunWith(ManagedDeps(changedDigestScanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "containers", "--trivy-path", trustedBin,
            "--image", "registry.example/team/api:1.0",
            "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, changedDigest.ExitCode);
        using (var doc = JsonDocument.Parse(changedDigest.Stdout))
        {
            Assert.Equal("registry.example/team/api@sha256:222222",
                doc.RootElement.GetProperty("managed").GetProperty("runs")[0].GetProperty("resolvedTarget").GetString());
        }

        // Unsupported/empty image with 0 packages fails honestly (TRIVY_IMAGE_NO_PACKAGES).
        var emptyImg = TrivyDecoder.DecodeImage(Utf8("""{"SchemaVersion":2,"ArtifactType":"container_image"}"""), "trivy:containers:1", "reg/scratch:1");
        Assert.False(emptyImg.Ok);
        Assert.Equal("TRIVY_IMAGE_NO_PACKAGES", emptyImg.ProblemCode);
    }

    [Fact]
    public async Task M06_managed_suppressions_isolation_expiry_unknown_severity_and_native_filter_safety()
    {
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "Dockerfile"), "FROM ubuntu:latest\n");
        var trustedDir = TestSupport.NewTempDir();
        var trustedBin = Path.Combine(trustedDir, OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();

        // Reject raw secret material / unknown keys in trivy.suppressions.
        Assert.Throws<ConfigException>(() => RepoConfig.ParseSuppressions("""
            trivy:
              suppressions:
                - category: secrets
                  rule: aws-access-key-id
                  target: app.env
                  match: AKIA_FORBIDDEN
                  reason: nope
                  expires: 2026-12-31
            """).Validate());

        // Fixed clock is 2026-01-02T03:04:05Z.
        // Native suppression for CVE-2021-23337 must NEVER suppress the container finding with the same CVE ID!
        // Managed suppression expiring TODAY (2026-01-02) stays active; expiring YESTERDAY (2026-01-01) expires and warns.
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: CVE-2021-23337
                package: npm:lodash
                reason: native-only exception
                expires: 2026-12-31
            trivy:
              suppressions:
                - category: iac
                  rule: DS-0002
                  target: Dockerfile
                  kind: risk-accepted
                  reason: expires today inclusive
                  author: sec@example.com
                  expires: 2026-01-02
                - category: iac
                  rule: DS-0017
                  target: Dockerfile
                  reason: expired yesterday
                  expires: 2026-01-01
            """);

        var iacPayload = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 5, "Failures": 2, "Exceptions": 0},
                  "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Root user", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}},
                    {"ID": "DS-0017", "Title": "Unknown sev check", "Severity": "UNKNOWN", "Status": "FAIL", "CauseMetadata": {"StartLine": 2}}
                  ]
                }
              ]
            }
            """);

        var imgPayload = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "container_image",
              "Metadata": {"OS": {"Family": "debian", "Name": "12.8"}, "ImageConfig": {"os": "linux", "architecture": "amd64"}},
              "Results": [
                {
                  "Target": "app/package-lock.json",
                  "Class": "lang-pkgs",
                  "Type": "npm",
                  "Packages": [{"Name": "lodash", "Version": "4.17.20"}],
                  "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "Severity": "HIGH"}
                  ]
                }
              ]
            }
            """);

        var runner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            var payload = spec.Arguments[0] == "image" ? imgPayload : iacPayload;
            return new ManagedProcessResult(false, false, false, false, false, 0, payload, "", TimeSpan.FromMilliseconds(10));
        });
        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        // Native-only filters (--prod-only --fixable-only --filter-affects-policy) must NEVER drop managed blockers!
        var res = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac,containers", "--image", "registry.example/app:1.0", "--trivy-path", trustedBin,
            "--prod-only", "--fixable-only", "--filter-affects-policy", "--fail-on-unknown",
            "--format", "json");

        Assert.Equal(ExitCodes.PolicyFailure, res.ExitCode);
        Assert.Contains("expired on 2026-01-01", res.Stderr);

        using var doc = JsonDocument.Parse(res.Stdout);
        var root = doc.RootElement;
        var managed = root.GetProperty("managed");

        // DS-0002 (expires today) is suppressed; DS-0017 (expired yesterday) + CVE-2021-23337 (container, NOT suppressed by native rule) stay active!
        Assert.Single(managed.GetProperty("suppressedFindings").EnumerateArray());
        Assert.Equal("DS-0002", managed.GetProperty("suppressedFindings")[0].GetProperty("ruleId").GetString());
        Assert.Single(managed.GetProperty("expiredSuppressions").EnumerateArray());
        Assert.Equal("DS-0017", managed.GetProperty("expiredSuppressions")[0].GetProperty("ruleId").GetString());

        var activeFindings = managed.GetProperty("findings").EnumerateArray().ToList();
        Assert.Equal(2, activeFindings.Count);
        Assert.Contains(activeFindings, f => f.GetProperty("ruleId").GetString() == "DS-0017" && f.GetProperty("severity").GetString() == "unknown");
        Assert.Contains(activeFindings, f => f.GetProperty("ruleId").GetString() == "CVE-2021-23337" && f.GetProperty("category").GetString() == "containers");

        // Policy counts each blocking managed finding once (DS-0017 unknown + CVE-2021-23337 high = 2 blockers).
        var decision = root.GetProperty("metadata").GetProperty("policyDecision");
        Assert.Equal(2, decision.GetProperty("blockingFindings").GetInt32());
        var reasonCodes = decision.GetProperty("reasons").EnumerateArray().Select(r => r.GetProperty("code").GetString()).ToList();
        Assert.Contains("managed-iac-unknown", reasonCodes);
        Assert.Contains("managed-containers", reasonCodes);

        // Without --fail-on-unknown, only CVE-2021-23337 blocks (1 blocker); repeated projection preserves gate & counts.
        var outcome = await ScanPipeline.ExecuteAsync(new ScanOptions
        {
            Target = repo,
            Sources = [Src],
            Enrichments = [],
            Trivy = [ManagedCategories.Iac, ManagedCategories.Containers],
            Images = ["registry.example/app:1.0"],
            TrivyPath = trustedBin,
            FailOn = "high",
            FailOnUnknown = false,
            MinSeverity = "high",
            ProdOnly = true,
            FilterAffectsPolicy = true,
        }, ManagedDeps(scanner), _ => { }, CancellationToken.None);
        Assert.Equal(PolicyStatuses.Fail, outcome.Report.PolicyStatus);
        Assert.Equal(1, outcome.Report.Metadata.PolicyDecision!.BlockingFindings);
        Assert.Single(outcome.Report.Managed!.Findings); // display filtered to >= high (DS-0017 unknown hidden from display)
        Assert.Equal(2, outcome.Report.Managed.Metrics.TotalFindings);
        Assert.Equal(1, outcome.Report.Managed.Metrics.FilteredOutFindings);

        var proj1 = ReportViews.Project(outcome.Report, [], 0, ["min-severity=critical"], visibleManaged: [], totalManaged: 2);
        var proj2 = outcome.FullReport();
        Assert.Equal(PolicyStatuses.Fail, proj1.PolicyStatus);
        Assert.Equal(1, proj1.Metadata.PolicyDecision!.BlockingFindings);
        Assert.Empty(proj1.Managed!.Findings);
        Assert.Equal(2, proj2.Managed!.Findings.Count);
        Assert.Equal(0, proj2.Managed.Metrics.FilteredOutFindings);
    }

    [Fact]
    public async Task M06_managed_baselines_handle_comparable_new_only_suppressed_legacy_incomparable_and_partial_runs()
    {
        var repo = CleanRepo();
        File.WriteAllText(Path.Combine(repo, "Dockerfile"), "FROM ubuntu:latest\n");
        var trustedDir = TestSupport.NewTempDir();
        var trustedBin = Path.Combine(trustedDir, OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();

        // 1) Create a legacy native-only complete baseline (no managed section).
        var nativeBasePath = Path.Combine(TestSupport.NewTempDir(), "native-baseline.json");
        var nativeRun = await RunWith(ManagedDeps(new TrivyScanner(new FakeProcessRunner((_, _) => throw new InvalidOperationException("must not invoke")), fileExists: _ => false, controlledWorkingDir: cwd)),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none", "--format", "json", "--output", nativeBasePath);
        Assert.Equal(ExitCodes.PolicyFailure, nativeRun.ExitCode);

        var iacV1 = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 4, "Failures": 2, "Exceptions": 0},
                  "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Root user", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}},
                    {"ID": "DS-0017", "Title": "Pin tag", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 2}}
                  ]
                }
              ]
            }
            """);

        var iacV2 = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 5, "Failures": 1, "Exceptions": 0},
                  "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Root user", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}}
                  ]
                }
              ]
            }
            """);

        var invoked = 0;
        var mode = "v1";
        var runner = new FakeProcessRunner((spec, _) =>
        {
            invoked++;
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            if (mode == "fail")
            {
                return new ManagedProcessResult(false, false, false, false, false, 1, [], "engine failed", TimeSpan.FromMilliseconds(5));
            }

            return new ManagedProcessResult(false, false, false, false, false, 0, mode == "v1" ? iacV1 : iacV2, "", TimeSpan.FromMilliseconds(10));
        });
        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        // 2) Legacy native-only baseline + --trivy iac + --fail-on-new-only -> exit 2 with ZERO Trivy invocations!
        var legacyNewOnly = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin,
            "--baseline", nativeBasePath, "--fail-on-new-only", "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, legacyNewOnly.ExitCode);
        Assert.Equal(0, invoked);
        Assert.Contains("lacks comparable complete run", legacyNewOnly.Stderr);

        // 3) Legacy native-only baseline WITHOUT --fail-on-new-only -> runs, marks managed baseline incomparable, native counts preserved!
        var legacyInfo = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin,
            "--baseline", nativeBasePath, "--format", "json");
        Assert.Equal(ExitCodes.PolicyFailure, legacyInfo.ExitCode);
        using (var doc = JsonDocument.Parse(legacyInfo.Stdout))
        {
            Assert.Equal(0, doc.RootElement.GetProperty("baselineSummary").GetProperty("new").GetInt32());
            Assert.Equal(8, doc.RootElement.GetProperty("baselineSummary").GetProperty("existing").GetInt32());
            var mb = doc.RootElement.GetProperty("managed").GetProperty("baselineSummary");
            Assert.False(mb.GetProperty("comparable").GetBoolean());
        }

        // 4) Save a complete baseline WITH managed iac (v1: DS-0002 + DS-0017).
        var managedBasePath = Path.Combine(TestSupport.NewTempDir(), "managed-baseline.json");
        var baseRes = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin, "--format", "json", "--output", managedBasePath);
        Assert.Equal(ExitCodes.PolicyFailure, baseRes.ExitCode);

        // 5) Comparable run (v2: DS-0017 fixed, DS-0002 still existing) with --fail-on-new-only -> PASS (exit 0)!
        mode = "v2";
        var cmpPass = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin,
            "--baseline", managedBasePath, "--fail-on-new-only", "--format", "json");
        Assert.Equal(ExitCodes.Ok, cmpPass.ExitCode);
        using (var doc = JsonDocument.Parse(cmpPass.Stdout))
        {
            var mb = doc.RootElement.GetProperty("managed").GetProperty("baselineSummary");
            Assert.True(mb.GetProperty("comparable").GetBoolean());
            Assert.Equal(0, mb.GetProperty("new").GetInt32());
            Assert.Equal(1, mb.GetProperty("existing").GetInt32());
            Assert.Equal(1, mb.GetProperty("resolved").GetInt32());
            Assert.Equal("DS-0017", mb.GetProperty("resolvedFindings")[0].GetProperty("ruleId").GetString());
        }

        // 6) Newly suppressing DS-0002 counts it as suppressed, NOT resolved!
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            trivy:
              suppressions:
                - category: iac
                  rule: DS-0002
                  target: Dockerfile
                  reason: accepted for now
                  expires: 2026-12-31
            """);
        var cmpSup = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin,
            "--baseline", managedBasePath, "--fail-on-new-only", "--format", "json");
        Assert.Equal(ExitCodes.Ok, cmpSup.ExitCode);
        using (var doc = JsonDocument.Parse(cmpSup.Stdout))
        {
            var mb = doc.RootElement.GetProperty("managed").GetProperty("baselineSummary");
            Assert.Equal(1, mb.GetProperty("suppressed").GetInt32());
            Assert.Equal(1, mb.GetProperty("resolved").GetInt32()); // only DS-0017 resolved, DS-0002 suppressed!
        }

        // 7) Partial/failed managed run NEVER claims baseline findings were resolved (counted as unconfirmed, exit 2)!
        mode = "fail";
        var cmpFail = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin,
            "--baseline", managedBasePath, "--format", "json");
        Assert.Equal(ExitCodes.OperationalError, cmpFail.ExitCode);
        using (var doc = JsonDocument.Parse(cmpFail.Stdout))
        {
            var mb = doc.RootElement.GetProperty("managed").GetProperty("baselineSummary");
            Assert.Equal(0, mb.GetProperty("resolved").GetInt32());
            Assert.Equal(2, mb.GetProperty("unconfirmed").GetInt32());
        }

        // 8) Scope change (scanning secrets instead of iac) counts removed iac baseline findings as unconfirmed, NOT resolved!
        mode = "v2";
        var scopeChanged = await RunWith(ManagedDeps(new TrivyScanner(new FakeProcessRunner((spec, _) =>
            spec.Arguments[0] == "--version"
                ? new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2))
                : new ManagedProcessResult(false, false, false, false, false, 0, Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem"}"""), "", TimeSpan.FromMilliseconds(5))),
            fileExists: p => p == trustedBin, controlledWorkingDir: cwd)),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "secrets", "--trivy-path", trustedBin,
            "--baseline", managedBasePath, "--format", "json");
        using (var doc = JsonDocument.Parse(scopeChanged.Stdout))
        {
            var mb = doc.RootElement.GetProperty("managed").GetProperty("baselineSummary");
            Assert.False(mb.GetProperty("comparable").GetBoolean());
            Assert.Equal(0, mb.GetProperty("resolved").GetInt32());
            Assert.Equal(2, mb.GetProperty("unconfirmed").GetInt32());
        }
    }

    [Fact]
    public async Task M07_all_renderers_agree_emit_does_not_rescan_canary_absent_and_formats_valid()
    {
        const string Canary = "CANARY_M07_SECRET_TOKEN_999";
        var repo = CleanRepo();
        File.WriteAllText(Path.Combine(repo, "Dockerfile"), "FROM ubuntu:latest\n");
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            trivy:
              suppressions:
                - category: iac
                  rule: DS-0099
                  target: Dockerfile
                  kind: risk-accepted
                  reason: accepted test rule
                  author: sec@example.com
                  expires: 2026-12-31
            """);

        var trustedDir = TestSupport.NewTempDir();
        var trustedBin = Path.Combine(trustedDir, OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();

        var secretPayload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "config/app.env",
                  "Class": "secret",
                  "Secrets": [
                    {
                      "RuleID": "aws-access-key-id",
                      "Category": "AWS",
                      "Severity": "CRITICAL",
                      "Title": "Leaked {{Canary}}",
                      "StartLine": 4,
                      "EndLine": 4,
                      "Match": "{{Canary}}",
                      "Code": {"Lines": [{"Number": 4, "Content": "KEY={{Canary}}"}]}
                    }
                  ]
                }
              ]
            }
            """);

        var iacPayload = Utf8($$$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 3, "Failures": 2, "Exceptions": 0},
                  "Misconfigurations": [
                    {
                      "ID": "DS-0002",
                      "Title": "=HYPERLINK(\"http://bad\") Root user",
                      "Resolution": "Add non-root USER instruction",
                      "Severity": "HIGH",
                      "Status": "FAIL",
                      "CauseMetadata": {"StartLine": 1, "Code": {"Lines": [{"Content": "{{{Canary}}}"}]}}
                    },
                    {
                      "ID": "DS-0099",
                      "Title": "Suppressed IaC rule",
                      "Severity": "MEDIUM",
                      "Status": "FAIL",
                      "CauseMetadata": {"StartLine": 2}
                    }
                  ]
                }
              ]
            }
            """);

        var imgPayload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "container_image",
              "Metadata": {
                "OS": {"Family": "debian", "Name": "12.8"},
                "ImageConfig": {"os": "linux", "architecture": "amd64"},
                "RepoDigests": ["registry.example/team/api@sha256:abcdef"]
              },
              "Results": [
                {
                  "Target": "debian 12.8",
                  "Class": "os-pkgs",
                  "Type": "debian",
                  "Packages": [{"Name": "openssl", "Version": "3.0.11"}],
                  "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-5555", "PkgName": "openssl", "InstalledVersion": "3.0.11", "FixedVersion": "3.0.12", "Severity": "HIGH", "Title": "OpenSSL vuln"}
                  ]
                }
              ]
            }
            """);

        var scanInvocations = 0;
        var runner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            scanInvocations++;
            if (spec.Arguments[0] == "image")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, imgPayload, Canary, TimeSpan.FromMilliseconds(8));
            }

            var isSecret = spec.Arguments.Contains("secret");
            return new ManagedProcessResult(false, false, false, false, false, 0, isSecret ? secretPayload : iacPayload, Canary, TimeSpan.FromMilliseconds(8));
        });
        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        var outDir = TestSupport.NewTempDir();
        var fTable = Path.Combine(outDir, "r.txt");
        var fHtml = Path.Combine(outDir, "r.html");
        var fMd = Path.Combine(outDir, "r.md");
        var fAction = Path.Combine(outDir, "action.md");
        var fPr = Path.Combine(outDir, "pr.md");
        var fSarif = Path.Combine(outDir, "r.sarif");
        var fCsv = Path.Combine(outDir, "r.csv");
        var fCdx = Path.Combine(outDir, "r.cdx.json");
        var fSup = Path.Combine(outDir, "sup.html");

        var res = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "secrets,iac,containers", "--image", "registry.example/team/api:1.0", "--trivy-path", trustedBin,
            "--format", "json",
            "--emit", $"table={fTable}",
            "--emit", $"html={fHtml}",
            "--emit", $"markdown={fMd}",
            "--emit", $"action-md={fAction}",
            "--emit", $"pr-comment={fPr}",
            "--emit", $"sarif={fSarif}",
            "--emit", $"csv={fCsv}",
            "--emit", $"cyclonedx-json={fCdx}",
            "--emit", $"suppressions-html={fSup}");

        Assert.Equal(ExitCodes.PolicyFailure, res.ExitCode);
        Assert.Equal(3, scanInvocations); // secrets + iac + containers ONCE; --emit never rescans!

        // Synthetic canary must NEVER appear in stdout, stderr, or ANY emitted file!
        Assert.DoesNotContain(Canary, res.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, res.Stderr, StringComparison.Ordinal);
        foreach (var path in new[] { fTable, fHtml, fMd, fAction, fPr, fSarif, fCsv, fCdx, fSup })
        {
            var text = File.ReadAllText(path);
            Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        }

        // Static HTML: script-free, has managed sections and findings, no misleading green empty banner.
        var staticHtml = File.ReadAllText(fHtml);
        Assert.DoesNotContain("<script>", staticHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Managed Scanners", staticHtml);
        Assert.Contains("Managed Secrets", staticHtml);
        Assert.Contains("Managed IaC Misconfigurations", staticHtml);
        Assert.Contains("Managed Container Vulnerabilities", staticHtml);
        Assert.Contains("aws-access-key-id", staticHtml);
        Assert.Contains("DS-0002", staticHtml);
        Assert.Contains("CVE-2024-5555", staticHtml);

        // Interactive HTML includes script + engine/category filter facts while keeping policy unchanged.
        var fInteractive = Path.Combine(outDir, "r-interactive.html");
        var interRes = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none",
            "--trivy", "secrets,iac,containers", "--image", "registry.example/team/api:1.0", "--trivy-path", trustedBin,
            "--format", "html", "--html-interactive", "--output", fInteractive);
        Assert.Equal(ExitCodes.PolicyFailure, interRes.ExitCode);
        var interHtml = File.ReadAllText(fInteractive);
        Assert.Contains("<script>", interHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("data-engine='trivy'", interHtml);
        Assert.Contains("data-category='secrets'", interHtml);
        Assert.Contains("data-category='iac'", interHtml);
        Assert.Contains("data-category='containers'", interHtml);
        Assert.DoesNotContain(Canary, interHtml, StringComparison.Ordinal);

        // SARIF 2.1.0: namespaced rules, real physical locations for secrets/IaC, logicalLocations (no fake physicalLocation) for containers.
        using (var sarifDoc = JsonDocument.Parse(File.ReadAllText(fSarif)))
        {
            var run = sarifDoc.RootElement.GetProperty("runs")[0];
            var ruleIds = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray()
                .Select(x => x.GetProperty("id").GetString()).ToList();
            Assert.Contains("trivy/secrets/aws-access-key-id", ruleIds);
            Assert.Contains("trivy/iac/DS-0002", ruleIds);
            Assert.Contains("trivy/containers/CVE-2024-5555", ruleIds);

            var results = run.GetProperty("results").EnumerateArray().ToList();
            var secResult = results.Single(x => x.GetProperty("ruleId").GetString() == "trivy/secrets/aws-access-key-id");
            Assert.Equal("config/app.env", secResult.GetProperty("locations")[0].GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString());
            Assert.Equal(4, secResult.GetProperty("locations")[0].GetProperty("physicalLocation").GetProperty("region").GetProperty("startLine").GetInt32());

            var imgResult = results.Single(x => x.GetProperty("ruleId").GetString() == "trivy/containers/CVE-2024-5555");
            Assert.False(imgResult.GetProperty("locations")[0].TryGetProperty("physicalLocation", out _));
            Assert.True(imgResult.GetProperty("locations")[0].TryGetProperty("logicalLocations", out _));
        }

        // CSV: managed mode adds category,target and neutralizes spreadsheet formulas ('=HYPERLINK...).
        var managedCsv = File.ReadAllText(fCsv);
        Assert.Contains(",category,target\r\n", managedCsv);
        Assert.Contains("'=HYPERLINK", managedCsv);
        Assert.Contains(",secrets,config/app.env\r\n", managedCsv);

        // Native-only CSV must stay unchanged (no category/target columns).
        var nativeCsvRes = await RunWith(ManagedDeps(new TrivyScanner(new FakeProcessRunner((_, _) => throw new InvalidOperationException("never")), fileExists: _ => false, controlledWorkingDir: cwd)),
            "scan", repo, "--no-tui", "--source", Src, "--enrich", "none", "--format", "csv");
        Assert.DoesNotContain(",category,target", nativeCsvRes.Stdout);

        // CycloneDX: native SBOM only, explicit scope note, no invented secret/IaC components.
        using (var cdxDoc = JsonDocument.Parse(File.ReadAllText(fCdx)))
        {
            var props = cdxDoc.RootElement.GetProperty("metadata").GetProperty("properties").EnumerateArray().ToList();
            Assert.Contains(props, p => p.GetProperty("name").GetString() == "tromba:managed-scope-note");
            var compNames = cdxDoc.RootElement.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ToList();
            Assert.DoesNotContain("Dockerfile", compNames);
            Assert.DoesNotContain("config/app.env", compNames);
        }

        // Markdown / action-md / PR comment / suppressions-html all include managed context cleanly.
        Assert.Contains("## Managed Scanners", File.ReadAllText(fMd));
        Assert.Contains("## Managed Scanners", File.ReadAllText(fAction));
        Assert.Contains("Managed scanners:", File.ReadAllText(fPr));
        Assert.Contains("DS-0099", File.ReadAllText(fSup));
        Assert.Contains("Managed Applied rules", File.ReadAllText(fSup));

        // --split-by with --trivy is rejected clearly.
        var splitReject = await RunWith(ManagedDeps(scanner),
            "scan", repo, "--no-tui", "--trivy", "secrets", "--split-by", "service", "--output-dir", outDir);
        Assert.Equal(ExitCodes.OperationalError, splitReject.ExitCode);
        Assert.Contains("--split-by", splitReject.Stderr);
    }

    // ------------------------------------------------------------------ M08: doctor, TUI, and org

    [Fact]
    public async Task M08_doctor_trivy_probes_version_only_reports_unknowns_and_handles_failures()
    {
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();
        var calls = new List<IReadOnlyList<string>>();

        var okRunner = new FakeProcessRunner((spec, _) =>
        {
            calls.Add(spec.Arguments);
            return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(3));
        });
        var okScanner = new TrivyScanner(okRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        var okText = await RunWith(ManagedDeps(okScanner), "doctor", "--trivy", "--trivy-path", trustedBin);
        Assert.Equal(ExitCodes.Ok, okText.ExitCode);
        Assert.Single(calls);
        Assert.Equal("--version", calls[0][0]); // never runs fs or image!
        Assert.Contains("0.77.0", okText.Stdout);
        Assert.Contains("Registry reachability and DB freshness", okText.Stdout);

        var okJson = await RunWith(ManagedDeps(okScanner), "doctor", "--trivy", "--trivy-path", trustedBin, "--json");
        Assert.Equal(ExitCodes.Ok, okJson.ExitCode);
        using (var doc = JsonDocument.Parse(okJson.Stdout))
        {
            Assert.Equal("ok", doc.RootElement.GetProperty("status").GetString());
            Assert.Equal("0.77.0", doc.RootElement.GetProperty("version").GetString());
            Assert.Contains("registryAccess", doc.RootElement.GetProperty("unknowns").EnumerateArray().Select(x => x.GetString()));
        }

        // Missing binary -> exit 2 with actionable guidance.
        var missingScanner = new TrivyScanner(okRunner, fileExists: _ => false, controlledWorkingDir: cwd);
        var missingRes = await RunWith(ManagedDeps(missingScanner), "doctor", "--trivy");
        Assert.Equal(ExitCodes.OperationalError, missingRes.ExitCode);
        Assert.Contains("TRIVY_NOT_FOUND", missingRes.Stdout);
        Assert.Contains("Install Trivy", missingRes.Stdout);

        // Incompatible old version -> exit 2.
        var oldRunner = new FakeProcessRunner((_, _) => new ManagedProcessResult(false, false, false, false, false, 0,
            Utf8("""{"Version":"0.50.0"}"""), "", TimeSpan.FromMilliseconds(2)));
        var oldScanner = new TrivyScanner(oldRunner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var oldRes = await RunWith(ManagedDeps(oldScanner), "doctor", "--trivy", "--trivy-path", trustedBin);
        Assert.Equal(ExitCodes.OperationalError, oldRes.ExitCode);
        Assert.Contains("TRIVY_UNSUPPORTED_VERSION", oldRes.Stdout);

        // Unknown flag -> usage error exit 2.
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(ManagedDeps(okScanner), "doctor", "--unknown-flag")).ExitCode);
    }

    [Fact]
    public async Task M08_tui_preserves_managed_flags_never_saves_binary_path_renders_at_80x24_and_exports_without_rescanning()
    {
        const string Canary = "CANARY_TUI_SECRET_888";
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "Dockerfile"), "FROM ubuntu:latest\n");
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            integrations:
              trivy:
                required: [secrets]
            """);

        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();

        // 1) Explicit flags survive ConfigForm reconstruction; Form.Save() NEVER writes trivy or trivy-path to YAML.
        var (formWithFlags, err1, _) = Tromba.Cli.Tui.ConfigForm.Create(
            ["scan", repo, "--source", Src, "--enrich", "none", "--trivy", "secrets", "--trivy-path", trustedBin], _ => null);
        Assert.Null(err1);
        var built = formWithFlags.BuildOptions();
        Assert.Equal(["secrets"], built.Trivy);
        Assert.Equal(trustedBin, built.TrivyPath);
        var savedPath = formWithFlags.Save();
        var savedYaml = File.ReadAllText(savedPath);
        Assert.DoesNotContain(trustedBin, savedYaml, StringComparison.Ordinal);
        Assert.DoesNotContain("trivy-path", savedYaml, StringComparison.Ordinal);

        // 2) Compact setup surfaces required Trivy categories and 'm' opts in for the run.
        var scanCalls = 0;
        var secretPayload = Utf8($$"""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "app.env",
                  "Class": "secret",
                  "Secrets": [
                    {"RuleID": "aws-access-key-id", "Category": "AWS", "Severity": "CRITICAL", "StartLine": 2, "EndLine": 2, "Match": "{{Canary}}"}
                  ]
                }
              ]
            }
            """);
        var runner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            scanCalls++;
            return new ManagedProcessResult(false, false, false, false, false, 0, secretPayload, "", TimeSpan.FromMilliseconds(5));
        });
        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);
        var deps = ManagedDeps(scanner);

        var (form, _, _) = Tromba.Cli.Tui.ConfigForm.Create(["scan", repo, "--source", Src, "--enrich", "none", "--no-cache"], _ => null);
        var app = new Tromba.Cli.Tui.TuiApp(form, (o, ct) =>
        {
            o.TrivyPath = trustedBin;
            return ScanPipeline.ExecuteAsync(o, deps, _ => { }, ct);
        }, () => TestSupport.FixedNow, color: false);

        var setupFrame = string.Join("\n", app.Render(80, 24));
        Assert.Contains("required: secrets", setupFrame);
        Assert.Contains("press m to opt in", setupFrame);

        // Move off Target row and press 'm' to opt in for this run, then start scan.
        app.HandleKey(new ConsoleKeyInfo('\t', ConsoleKey.Tab, false, false, false));
        app.HandleKey(new ConsoleKeyInfo('m', ConsoleKey.M, false, false, false));
        Assert.Equal("secrets", app.Form["trivy"]);

        app.StartScan();
        await app.PendingScan!;
        app.Poll();

        Assert.Equal(1, scanCalls);
        Assert.Equal(ExitCodes.PolicyFailure, app.ExitCode);
        Assert.Equal(Tromba.Cli.Tui.TuiScreen.Results, app.Screen);
        Assert.Equal(Tromba.Cli.Tui.ResultsTab.Managed, app.Tab);

        // 80x24 rendering: managed row visible, canary absent, package-only actions disabled.
        var resultsFrame = string.Join("\n", app.Render(80, 24));
        Assert.Contains("6 Managed (1)", resultsFrame);
        Assert.Contains("aws-access-key-id", resultsFrame);
        Assert.DoesNotContain(Canary, resultsFrame, StringComparison.Ordinal);

        // Open detail and verify 'y' and 's' refuse package-only actions cleanly.
        app.HandleKey(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false));
        Assert.Equal(Tromba.Cli.Tui.TuiScreen.Detail, app.Screen);
        var detailFrame = string.Join("\n", app.Render(80, 24));
        Assert.Contains("aws-access-key-id", detailFrame);
        Assert.DoesNotContain(Canary, detailFrame, StringComparison.Ordinal);

        Assert.False(app.OpenWhy(app.DetailItem, Tromba.Cli.Tui.TuiScreen.Detail));
        Assert.False(app.OpenSuppress());
        Assert.Contains("trivy.suppressions", app.Toast);

        // Export from TUI writes JSON with managed evidence and NEVER rescans!
        var exportFile = Path.Combine(TestSupport.NewTempDir(), "tui-export.json");
        app.HandleKey(new ConsoleKeyInfo('e', ConsoleKey.E, false, false, false));
        Assert.Equal(Tromba.Cli.Tui.TuiScreen.Export, app.Screen);
        // Switch format to json and set path
        while (Tromba.Cli.Tui.TuiApp.ExportFormats[app.ExportFormatIndex] != ReportFormats.Json)
        {
            app.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.DownArrow, false, false, false));
        }
        // Clear path and type exportFile
        app.HandleKey(new ConsoleKeyInfo('\u0015', ConsoleKey.U, false, false, true));
        foreach (var ch in exportFile) app.HandleKey(new ConsoleKeyInfo(ch, ConsoleKey.A, false, false, false));
        app.PerformExport();
        Assert.Equal(1, scanCalls); // export never relaunched Trivy!
        Assert.True(File.Exists(exportFile));
        var exportedText = File.ReadAllText(exportFile);
        Assert.Contains("aws-access-key-id", exportedText);
        Assert.DoesNotContain(Canary, exportedText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task M08_org_supports_filesystem_managed_checks_fails_iac_only_repo_and_preserves_last_complete_baseline()
    {
        var reposRoot = TestSupport.NewTempDir();
        var nativeRepo = Path.Combine(reposRoot, "app-native");
        Directory.CreateDirectory(nativeRepo);
        var cleanSrc = CleanRepo();
        foreach (var f in Directory.GetFiles(cleanSrc, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(cleanSrc, f);
            var dst = Path.Combine(nativeRepo, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
            File.Copy(f, dst, overwrite: true);
        }

        // Infrastructure-only repo (0 native manifests, only Dockerfile).
        var infraRepo = Path.Combine(reposRoot, "infra-only");
        Directory.CreateDirectory(infraRepo);
        File.WriteAllText(Path.Combine(infraRepo, "Dockerfile"), "FROM ubuntu:latest\n");

        var outDir = TestSupport.NewTempDir();
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var cwd = TestSupport.NewTempDir();

        var iacFailPayload = Utf8("""
            {
              "SchemaVersion": 2,
              "ArtifactType": "filesystem",
              "Results": [
                {
                  "Target": "Dockerfile",
                  "Class": "config",
                  "Type": "dockerfile",
                  "MisconfSummary": {"Successes": 3, "Failures": 1, "Exceptions": 0},
                  "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Root user", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}}
                  ]
                }
              ]
            }
            """);

        var failInfra = false;
        var runner = new FakeProcessRunner((spec, _) =>
        {
            if (spec.Arguments[0] == "--version")
            {
                return new ManagedProcessResult(false, false, false, false, false, 0, Utf8(Trivy077VersionJson), "", TimeSpan.FromMilliseconds(2));
            }

            var target = spec.Arguments[^1];
            if (target.EndsWith("infra-only", StringComparison.OrdinalIgnoreCase))
            {
                if (failInfra)
                {
                    return new ManagedProcessResult(false, false, false, false, false, 1, [], "engine error", TimeSpan.FromMilliseconds(5));
                }

                return new ManagedProcessResult(false, false, false, false, false, 0, iacFailPayload, "", TimeSpan.FromMilliseconds(8));
            }

            return new ManagedProcessResult(false, false, false, false, false, 0, Utf8("""{"SchemaVersion":2,"ArtifactType":"filesystem"}"""), "", TimeSpan.FromMilliseconds(5));
        });
        var scanner = new TrivyScanner(runner, fileExists: p => p == trustedBin, controlledWorkingDir: cwd);

        // Run 1: infra-only repo has HIGH IaC finding -> org fails with PolicyFailure (exit 1), NOT treated as empty!
        var run1 = await RunWith(ManagedDeps(scanner),
            "org", reposRoot, "--output-dir", outDir, "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin, "--fail-on", "high");
        Assert.Equal(ExitCodes.PolicyFailure, run1.ExitCode);

        var infraLastComplete = Path.Combine(outDir, "repos", "infra-only", Tromba.Org.OrgRunner.LastCompleteReportFile);
        Assert.True(File.Exists(infraLastComplete));
        var savedCompleteBytes = File.ReadAllBytes(infraLastComplete);

        using (var sumDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, Tromba.Org.OrgRunner.SummaryFile))))
        {
            var infra = sumDoc.RootElement.GetProperty("repos").EnumerateArray().Single(r => r.GetProperty("name").GetString() == "infra-only");
            Assert.Equal("fail", infra.GetProperty("status").GetString());
            Assert.Equal(ExitCodes.PolicyFailure, infra.GetProperty("exitCode").GetInt32());
            Assert.Equal(1, infra.GetProperty("managed").GetProperty("findings").GetInt32());
            Assert.Equal(1, infra.GetProperty("managed").GetProperty("blocking").GetInt32());
        }

        var indexHtml = File.ReadAllText(Path.Combine(outDir, Tromba.Org.OrgRunner.IndexFile));
        Assert.Contains("<th>Managed</th>", indexHtml);
        Assert.Contains("1 blocking", indexHtml);
        Assert.Contains("native dependency findings only", indexHtml);

        // Run 2: managed check fails in infra-only -> overall org exit 2 AND last-complete-report.json is preserved!
        failInfra = true;
        var run2 = await RunWith(ManagedDeps(scanner),
            "org", reposRoot, "--output-dir", outDir, "--source", Src, "--enrich", "none",
            "--trivy", "iac", "--trivy-path", trustedBin, "--fail-on", "high");
        Assert.Equal(ExitCodes.OperationalError, run2.ExitCode);
        Assert.Equal(savedCompleteBytes, File.ReadAllBytes(infraLastComplete));
    }

    // ------------------------------------------------------------------ M09: opt-in real process termination smoke test

    [Fact]
    public async Task M09_opt_in_real_process_termination_kills_timed_out_child_promptly()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("TROMBA_RUN_PROCESS_SMOKE"), "1", StringComparison.Ordinal))
        {
            return; // Ordinary test suite never starts a child process.
        }

        var runner = new SystemManagedProcessRunner();
        var (exe, args) = OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
               (IReadOnlyList<string>)["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"])
            : ("/bin/sleep", (IReadOnlyList<string>)["30"]);

        var spec = new ManagedProcessSpec(
            exe,
            args,
            Path.GetTempPath(),
            ManagedProcessDefaults.CurrentScrubbedEnvironment(),
            TimeSpan.FromMilliseconds(400),
            MaxStdoutBytes: 64 * 1024,
            MaxStderrBytes: 4 * 1024);

        var res = await runner.RunAsync(spec, TestContext.Current.CancellationToken);
        Assert.True(res.TimedOut);
        Assert.True(res.Duration < TimeSpan.FromSeconds(10), $"expected prompt termination, took {res.Duration}");
    }
}
