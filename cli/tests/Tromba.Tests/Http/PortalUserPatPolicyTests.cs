using System.Net;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>IDE-01: CLI read-only policy and package permission reads accept TROMBA_USER_TOKEN without uploading scans.</summary>
public sealed class PortalUserPatPolicyTests
{
    private const string ValidPat = "tromba_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";

    [Fact]
    public void Resolve_UsesUserPatOnlyWhenAllowedAndApiKeyAbsent()
    {
        var opts = new ScanOptions { PortalUrl = "https://portal.test", PortalCreateProject = true };

        // Default (allowUserPat: false) ignores TROMBA_USER_TOKEN so CI-only commands never accept PATs.
        var ciWarnings = new List<string>();
        var ciCtx = PortalContext.Resolve(opts, TestSupport.Mixed, null,
            k => k == "TROMBA_USER_TOKEN" ? ValidPat : null, ciWarnings);
        Assert.Null(ciCtx);
        Assert.Single(ciWarnings);

        // allowUserPat: true resolves PAT and forces CreateProject = false.
        var patWarnings = new List<string>();
        var patCtx = PortalContext.Resolve(opts, TestSupport.Mixed, null,
            k => k == "TROMBA_USER_TOKEN" ? ValidPat : null, patWarnings, allowUserPat: true);
        Assert.NotNull(patCtx);
        Assert.True(patCtx.UsesUserPat);
        Assert.False(patCtx.CreateProject);
        Assert.Equal(ValidPat, patCtx.ApiKey);
        Assert.Empty(patWarnings);

        // TROMBA_API_KEY always wins over TROMBA_USER_TOKEN when both are set.
        var bothCtx = PortalContext.Resolve(opts, TestSupport.Mixed, null, k => k switch
        {
            "TROMBA_API_KEY" => "trmb_pipeline_key",
            "TROMBA_USER_TOKEN" => ValidPat,
            _ => null,
        }, [], allowUserPat: true);
        Assert.NotNull(bothCtx);
        Assert.False(bothCtx.UsesUserPat);
        Assert.Equal("trmb_pipeline_key", bothCtx.ApiKey);

        // Malformed TROMBA_USER_TOKEN warns and falls back cleanly.
        var badWarnings = new List<string>();
        var badCtx = PortalContext.Resolve(opts, TestSupport.Mixed, null,
            k => k == "TROMBA_USER_TOKEN" ? "not-a-pat" : null, badWarnings, allowUserPat: true);
        Assert.Null(badCtx);
        Assert.Contains(badWarnings, w => w.Contains("TROMBA_USER_TOKEN", StringComparison.Ordinal));
    }

    [Fact]
    public async Task FetchPolicyAndCheckPackages_UseBearerAuth_AndPushScanNeverCallsNetwork()
    {
        var seen = new List<MockHttpHandler.Request>();
        using var handler = new MockHttpHandler(req =>
        {
            seen.Add(req);
            if (req.Path == "/api/v1/policy")
            {
                return MockHttpHandler.Json("""{"projectSlug":"demo","licenseRules":[{"spdxId":"MIT","decision":"Approved","scope":"Global","updatedAt":"2027-01-01T00:00:00Z"}],"suppressions":[]}""");
            }
            if (req.Path == "/api/v1/policy/packages")
            {
                return MockHttpHandler.Json("""{"projectSlug":"demo","packages":[{"ecosystem":"nuget","name":"Newtonsoft.Json","version":"13.0.3","decision":"Approved","needsReview":false,"effectiveLicense":"MIT","decidedBy":"License","reason":"License MIT is approved."}]}""");
            }
            return MockHttpHandler.Status(HttpStatusCode.InternalServerError);
        });
        using var http = new HttpClient(handler);

        var ctx = new PortalContext(
            new Uri("https://portal.test/"),
            ValidPat,
            "demo",
            "Demo",
            "main",
            "main",
            "abc123",
            null,
            UsesUserPat: true);

        var policy = await PortalClient.FetchPolicyAsync(ctx, http, TimeSpan.FromSeconds(5), null, _ => { }, CancellationToken.None);
        Assert.False(policy.Degraded);
        Assert.NotNull(policy.Policy);
        Assert.Single(policy.Policy.LicenseRules);

        var pkg = await PortalClient.CheckPackagesAsync(
            ctx,
            [new PortalPackageQuestion("nuget", "Newtonsoft.Json", "13.0.3", "MIT")],
            projectMissing: false,
            http,
            TimeSpan.FromSeconds(5),
            _ => { },
            CancellationToken.None);
        Assert.Null(pkg.Warning);
        Assert.NotNull(pkg.Answers);
        Assert.Single(pkg.Answers);

        // Both read-only requests used Authorization: Bearer <PAT> and NEVER sent X-Api-Key.
        Assert.Equal(2, seen.Count);
        foreach (var req in seen)
        {
            Assert.Equal($"Bearer {ValidPat}", req.Headers["Authorization"]);
            Assert.False(req.Headers.ContainsKey("X-Api-Key"));
        }

        // PushScanAsync must refuse without sending any network request.
        var payload = new PortalScanUploadRequest("demo", "Demo", "main", null, "main", "abc123", "CI", DateTimeOffset.UtcNow, [], []);
        var upload = await PortalClient.PushScanAsync(ctx, payload, http, TimeSpan.FromSeconds(5), _ => { }, CancellationToken.None);
        Assert.True(upload.Degraded);
        Assert.Null(upload.Response);
        Assert.Contains("TROMBA_USER_TOKEN", upload.Warning, StringComparison.Ordinal);
        Assert.Equal(2, seen.Count);
    }

    [Fact]
    public async Task ScanPipeline_WithUserPat_FetchesPolicyAndSkipsScanUpload()
    {
        var seenPaths = new List<string>();
        using var handler = new MockHttpHandler(req =>
        {
            seenPaths.Add(req.Path);
            if (req.Path == "/api/v1/policy")
            {
                Assert.Equal($"Bearer {ValidPat}", req.Headers["Authorization"]);
                Assert.False(req.Headers.ContainsKey("X-Api-Key"));
                return MockHttpHandler.Json("""{"projectSlug":"demo","licenseRules":[{"spdxId":"MIT","decision":"Approved","scope":"Global","updatedAt":"2027-01-01T00:00:00Z"}],"suppressions":[]}""");
            }
            if (req.Path == "/api/v1/policy/packages")
            {
                Assert.Equal($"Bearer {ValidPat}", req.Headers["Authorization"]);
                Assert.False(req.Headers.ContainsKey("X-Api-Key"));
                using var doc = System.Text.Json.JsonDocument.Parse(req.Body ?? "{}");
                var answers = doc.RootElement.GetProperty("packages").EnumerateArray().Select(p => new
                {
                    ecosystem = p.GetProperty("ecosystem").GetString(),
                    name = p.GetProperty("name").GetString(),
                    version = p.GetProperty("version").GetString(),
                    decision = "Approved",
                    needsReview = false,
                    effectiveLicense = "MIT",
                    decidedBy = "License",
                    reason = "License MIT is approved."
                });
                return MockHttpHandler.Json(System.Text.Json.JsonSerializer.Serialize(new { projectSlug = "demo", packages = answers }));
            }
            return MockHttpHandler.Status(HttpStatusCode.NotFound);
        });

        var opts = new ScanOptions
        {
            Target = TestSupport.Mixed,
            Sources = ["local:" + TestSupport.Advisories],
            CacheDir = null,
            PortalUrl = "https://portal.test",
            PortalProject = "demo",
            PortalStrict = true,
        };
        var deps = new ScanDependencies
        {
            HttpHandler = handler,
            GetEnvironmentVariable = k => k == "TROMBA_USER_TOKEN" ? ValidPat : null,
        };

        var outcome = await ScanPipeline.ExecuteAsync(opts, deps, _ => { }, CancellationToken.None);
        Assert.Null(outcome.FatalError);
        Assert.Null(outcome.PortalUpload);
        Assert.Contains("/api/v1/policy", seenPaths);
        Assert.Contains("/api/v1/policy/packages", seenPaths);
        Assert.DoesNotContain("/api/v1/scans", seenPaths);
    }
}
